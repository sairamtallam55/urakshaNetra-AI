import crypto from 'node:crypto';
import {
  extractUrls,
  maskSensitiveData,
  sanitizeControlChars,
  type ExtractedUrlInfo,
} from '../security/sanitizer.ts';
import {
  calculateRiskScore,
  type RiskLevel,
  type ScamDnaProfile,
  type ScoringSignal,
} from '../scoring/riskEngine.ts';
import { runTextAnalysisAgent } from '../agents/textAnalysisAgent.ts';
import { runUrlIntelligenceAgent } from '../agents/urlIntelligenceAgent.ts';
import { runSenderIdentityAgent, type SenderAnalysisResult } from '../agents/senderIdentityAgent.ts';
import { runSafetyAdvisorAgent } from '../agents/safetyAdvisorAgent.ts';
import { runReviewVerificationAgent } from '../agents/reviewVerificationAgent.ts';
import { isGeminiConfigured } from '../gemini.ts';
import { isSafeBrowsingConfigured, isVirusTotalConfigured, type ThreatIntelResult } from '../tools/threatIntel.ts';
import type { RetrievedGuidance } from '../rag/knowledgeBase.ts';

export interface AgentTraceEntry {
  agentName: string;
  phase: 'Reason' | 'Analyze' | 'Tool Call' | 'Advise' | 'Verify';
  status: 'completed' | 'partial' | 'failed' | 'skipped';
  executionTimeMs: number;
  summary: string;
  toolsCalled: string[];
  timestamp: string;
}

export interface InvestigationReport {
  scanId: string;
  inputType: 'message' | 'email' | 'url' | 'screenshot';
  language: 'en' | 'te' | 'hi';
  contentMasked: string;
  redactedTypes: string[];
  extractedUrls: string[];
  urlAnalysis: ExtractedUrlInfo[];
  reputationResults: ThreatIntelResult[];
  senderAnalysis: SenderAnalysisResult;
  riskLevel: RiskLevel;
  score: number;
  confidence: 'low' | 'medium' | 'high';
  reputationStatus:
    | 'confirmed_malicious'
    | 'suspicious_indicator'
    | 'unknown'
    | 'unavailable'
    | 'no_known_threat';
  categoryBreakdown: Record<string, { points: number; maxPoints: number }>;
  signals: Array<ScoringSignal & { weight: number }>;
  suspiciousPhrases: string[];
  scamDna: ScamDnaProfile;
  explanation: string;
  uncertaintyNote: string;
  recommendations: string[];
  ragSources: RetrievedGuidance[];
  retrievalMode: 'semantic_vector' | 'lexical_fallback';
  reviewWarnings: string[];
  agentTrace: AgentTraceEntry[];
  toolStatuses: {
    gemini: 'configured' | 'unconfigured';
    safeBrowsing: 'configured' | 'unconfigured';
    virusTotal: 'configured' | 'unconfigured';
    mcp: 'active_in_process' | 'external_http';
  };
  totalDurationMs: number;
  createdAt: string;
}

export async function runInvestigationPipeline(opts: {
  inputType: 'message' | 'email' | 'url' | 'screenshot';
  content: string;
  language?: 'en' | 'te' | 'hi';
}): Promise<InvestigationReport> {
  const startedAt = Date.now();
  const scanId = `sn_${crypto.randomBytes(6).toString('hex')}`;
  const language: 'en' | 'te' | 'hi' =
    opts.language === 'te' || opts.language === 'hi' ? opts.language : 'en';

  // Step 1–3: Validate, sanitize, mask sensitive PII
  const cleanText = sanitizeControlChars(opts.content).slice(0, 8000);
  const { masked: contentMasked, redactedTypes } = maskSensitiveData(cleanText);
  const extractedUrls = extractUrls(cleanText);

  const agentTrace: AgentTraceEntry[] = [];

  // Step 7–8: Execute all three independent analysis agents concurrently
  const [urlResult, senderResult, textResult] = await Promise.all([
    (async () => {
      const t0 = Date.now();
      const res = await runUrlIntelligenceAgent(extractedUrls);
      agentTrace.push({
        agentName: 'URL Intelligence Agent',
        phase: 'Tool Call',
        status: extractedUrls.length === 0 ? 'skipped' : res.reputationStatuses.includes('unavailable') ? 'partial' : 'completed',
        executionTimeMs: Date.now() - t0,
        summary: res.summary,
        toolsCalled: res.toolsCalled,
        timestamp: new Date().toISOString(),
      });
      return res;
    })(),
    (async () => {
      const t0 = Date.now();
      const res = await runSenderIdentityAgent(contentMasked);
      agentTrace.push({
        agentName: 'Sender & Identity Agent',
        phase: 'Analyze',
        status: 'completed',
        executionTimeMs: Date.now() - t0,
        summary: res.summary,
        toolsCalled: [],
        timestamp: new Date().toISOString(),
      });
      return res;
    })(),
    (async () => {
      const t0 = Date.now();
      const res = await runTextAnalysisAgent(contentMasked, extractedUrls.length, 0);
      agentTrace.push({
        agentName: 'Text Analysis Agent',
        phase: 'Analyze',
        status: 'completed',
        executionTimeMs: Date.now() - t0,
        summary: `${res.summary} (${res.usedModel ? 'Gemini + heuristics' : 'local heuristics'})`,
        toolsCalled: res.usedModel ? ['gemini_helium_structured'] : [],
        timestamp: new Date().toISOString(),
      });
      return res;
    })(),
  ]);

  // Reflect static URL warning count on Scam DNA after parallel agent completion
  const totalUrlWarnings = urlResult.urlAnalysis.reduce((acc, u) => acc + u.warnings.length, 0);
  if (urlResult.urlAnalysis.length > 0) {
    textResult.scamDna.suspiciousLinkUsage = Math.max(
      textResult.scamDna.suspiciousLinkUsage,
      Math.min(100, 30 + totalUrlWarnings * 22)
    );
  }

  // Step 9–10: Combine & score deduplicated evidence
  const combinedSignals: ScoringSignal[] = [
    ...urlResult.signals,
    ...senderResult.signals,
    ...textResult.signals,
  ];

  const assessment = calculateRiskScore(combinedSignals, urlResult.reputationStatuses);

  // Step 11: Retrieve RAG cybersecurity guidance & generate multilingual advisory
  const advisorStart = Date.now();
  const advisorResult = await runSafetyAdvisorAgent({
    maskedText: contentMasked,
    assessment,
    language,
  });
  agentTrace.push({
    agentName: 'Safety Advisor Agent',
    phase: 'Advise',
    status: 'completed',
    executionTimeMs: Date.now() - advisorStart,
    summary: advisorResult.summary,
    toolsCalled: advisorResult.toolsCalled,
    timestamp: new Date().toISOString(),
  });

  // Step 12: Review and Verification Agent
  const reviewStart = Date.now();
  const reviewResult = runReviewVerificationAgent({
    assessment,
    hasUrls: extractedUrls.length > 0,
    explanation: advisorResult.explanation,
    recommendationsCount: advisorResult.recommendations.length,
  });
  agentTrace.push({
    agentName: 'Review & Verification Agent',
    phase: 'Verify',
    status: reviewResult.passedConsistencyCheck ? 'completed' : 'partial',
    executionTimeMs: Date.now() - reviewStart,
    summary: reviewResult.summary,
    toolsCalled: [],
    timestamp: new Date().toISOString(),
  });

  return {
    scanId,
    inputType: opts.inputType,
    language,
    contentMasked,
    redactedTypes,
    extractedUrls,
    urlAnalysis: urlResult.urlAnalysis,
    reputationResults: urlResult.reputationResults,
    senderAnalysis: senderResult.senderAnalysis,
    riskLevel: assessment.riskLevel,
    score: assessment.score,
    confidence: reviewResult.adjustedConfidence,
    reputationStatus: assessment.reputationStatus,
    categoryBreakdown: assessment.categoryBreakdown,
    signals: assessment.signals,
    suspiciousPhrases: textResult.suspiciousPhrases,
    scamDna: textResult.scamDna,
    explanation: advisorResult.explanation,
    uncertaintyNote: assessment.uncertaintyNote,
    recommendations: advisorResult.recommendations,
    ragSources: advisorResult.ragSources,
    retrievalMode: advisorResult.retrievalMode,
    reviewWarnings: reviewResult.warnings,
    agentTrace,
    toolStatuses: {
      gemini: isGeminiConfigured() ? 'configured' : 'unconfigured',
      safeBrowsing: isSafeBrowsingConfigured() ? 'configured' : 'unconfigured',
      virusTotal: isVirusTotalConfigured() ? 'configured' : 'unconfigured',
      mcp: process.env.MCP_SERVER_URL?.trim() ? 'external_http' : 'active_in_process',
    },
    totalDurationMs: Date.now() - startedAt,
    createdAt: new Date().toISOString(),
  };
}
