export type AppLanguage = 'en' | 'te' | 'hi';
export type ThemeMode = 'light' | 'dark' | 'system';
export type RiskLevel = 'Low' | 'Medium' | 'High';
export type InputType = 'message' | 'email' | 'url' | 'screenshot';

export interface ScamDnaProfile {
  urgencyManipulation: number;
  fearAndThreats: number;
  rewardManipulation: number;
  authorityImpersonation: number;
  credentialHarvesting: number;
  financialPressure: number;
  emotionalManipulation: number;
  suspiciousLinkUsage: number;
}

export interface UrlInspectionItem {
  raw: string;
  normalized: string;
  protocol: string;
  hostname: string;
  port: string;
  pathname: string;
  search: string;
  hasIpHost: boolean;
  hasPunycode: boolean;
  hasAtSymbol: boolean;
  hasSuspiciousTld: boolean;
  hasExcessiveSubdomains: boolean;
  hasEncodedBypass: boolean;
  hasShortener: boolean;
  subdomainCount: number;
  warnings: string[];
}

export interface ThreatIntelResult {
  provider: 'google_safe_browsing' | 'virustotal';
  url: string;
  status: 'confirmed_malicious' | 'no_known_threat' | 'unknown' | 'unavailable' | 'unconfigured';
  evidence: string;
  checkedAt: string;
  stats?: {
    malicious?: number;
    suspicious?: number;
    harmless?: number;
    undetected?: number;
    threatTypes?: string[];
  };
}

export interface SignalItem {
  id?: string;
  category: 'reputation' | 'credential_request' | 'urgency_threat' | 'impersonation' | 'url_structure' | 'prompt_injection' | 'general';
  evidenceClass: 'confirmed_malicious' | 'suspicious_indicator' | 'unknown' | 'unavailable';
  title: string;
  detail: string;
  weight: number;
  confidence: 'low' | 'medium' | 'high';
}

export interface RagSource {
  id: string;
  title: string;
  source: string;
  url: string;
  category: string;
  excerpt: string;
  relevanceScore: number;
  retrievalMode?: 'semantic_vector' | 'lexical_fallback';
}

export interface AgentTraceEntry {
  agentName: string;
  phase?: 'Reason' | 'Analyze' | 'Tool Call' | 'Advise' | 'Verify';
  status: 'completed' | 'partial' | 'failed' | 'skipped';
  executionTimeMs: number;
  summary: string;
  toolsCalled: string[];
  timestamp?: string;
}

export interface SenderAnalysis {
  emails: string[];
  claimedOrganizations: string[];
  hasFreeMailMismatch: boolean;
  authenticityStatus: 'unverified' | 'suspicious_impersonation';
  explanation: string;
}

export interface InvestigationReport {
  scanId: string;
  userId?: string;
  inputType: InputType;
  language: AppLanguage;
  contentMasked: string;
  redactedTypes?: string[];
  extractedUrls: string[];
  urlAnalysis: UrlInspectionItem[];
  reputationResults?: ThreatIntelResult[];
  senderAnalysis: SenderAnalysis;
  riskLevel: RiskLevel;
  score: number;
  confidence: 'low' | 'medium' | 'high';
  reputationStatus: 'confirmed_malicious' | 'suspicious_indicator' | 'unknown' | 'unavailable' | 'no_known_threat';
  categoryBreakdown?: Record<string, { points: number; maxPoints: number }>;
  signals: SignalItem[];
  suspiciousPhrases: string[];
  scamDna: ScamDnaProfile;
  explanation: string;
  uncertaintyNote?: string;
  recommendations: string[];
  ragSources: RagSource[];
  retrievalMode?: 'semantic_vector' | 'lexical_fallback';
  reviewWarnings?: string[];
  agentTrace: AgentTraceEntry[];
  toolStatuses: {
    gemini: 'configured' | 'unconfigured';
    safeBrowsing: 'configured' | 'unconfigured';
    virusTotal: 'configured' | 'unconfigured';
    mcp: 'active_in_process' | 'external_http';
  };
  totalDurationMs?: number;
  createdAt: string;
}

export interface UserProfile {
  uid: string;
  fullName: string;
  email: string;
  role: 'user' | 'admin';
  accountStatus: 'active' | 'deactivated';
  preferredTheme: ThemeMode;
  preferredLanguage: AppLanguage;
  createdAt: string;
  updatedAt: string;
}

export interface FeedbackRecord {
  id: string;
  scanId: string;
  userId: string;
  feedbackStatus: 'correct' | 'incorrect' | 'uncertain';
  note?: string;
  createdAt: string;
}

export interface AuditLogRecord {
  id: string;
  actorUserId: string;
  action: string;
  targetType: string;
  targetId: string;
  detail?: string;
  createdAt: string;
}

export interface KnowledgeDocRecord {
  id: string;
  title: string;
  source: string;
  url?: string;
  category: 'upi_banking' | 'otp_kyc' | 'job_scam' | 'phishing_links' | 'reporting' | 'general';
  content: string;
  updatedAt: string;
}

export interface AdminEmailRecord {
  email: string;
  grantedByUid: string;
  grantedAt: string;
}

export interface IntegrationsStatus {
  checkedAt: string;
  database: { provider: string; status: string; note: string };
  gemini: { provider: string; status: string; note: string };
  safeBrowsing: { provider: string; status: string; note: string };
  virusTotal: { provider: string; status: string; note: string };
  mcp: {
    mode: string;
    externalServerUrl: string | null;
    status: string;
    lastCheckedAt: string;
    availableTools: string[];
    detail: string;
    registeredTools: Array<{
      name: string;
      provider: string;
      description: string;
      implemented?: boolean;
      status?: 'available' | 'unavailable';
      availabilityNote?: string;
    }>;
  };
  knowledgeBase: { chunkCount: number; sources: string[] };
}

export interface EvaluationResult {
  executedAt: string;
  mode: string;
  totalCases: number;
  metrics: {
    accuracy: number;
    precision: number;
    recall: number;
    falsePositiveRate: number;
    falseNegativeRate: number;
    averageLatencyMs: number;
    totalDurationMs: number;
    confusionMatrix: { tp: number; tn: number; fp: number; fn: number };
  };
  cases: Array<{
    id: string;
    category: string;
    expected: 'scam' | 'benign';
    predicted: 'scam' | 'benign';
    score: number;
    riskLevel: RiskLevel;
    passed: boolean;
    durationMs: number;
  }>;
}
