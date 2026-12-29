import { callMcpTool } from '../mcp/mcpClient.ts';
import { isGeminiConfigured, runStructuredInteraction } from '../gemini.ts';
import type { RetrievedGuidance } from '../rag/knowledgeBase.ts';
import type { RiskAssessmentResult } from '../scoring/riskEngine.ts';

export interface SafetyAdvisorOutput {
  explanation: string;
  recommendations: string[];
  ragSources: RetrievedGuidance[];
  retrievalMode: 'semantic_vector' | 'lexical_fallback';
  toolsCalled: string[];
  summary: string;
}

const LANGUAGE_LABELS: Record<'en' | 'te' | 'hi', string> = {
  en: 'English',
  te: 'Telugu (తెలుగు)',
  hi: 'Hindi (हिन्दी)',
};

function defaultRecommendations(riskLevel: RiskAssessmentResult['riskLevel'], lang: 'en' | 'te' | 'hi'): string[] {
  if (lang === 'te') {
    return riskLevel === 'High'
      ? [
          'ఈ సందేశంలోని ఏ లింక్‌ను క్లిక్ చేయవద్దు మరియు OTP, UPI PIN, లేదా CVV ఎప్పుడూ షేర్ చేయవద్దు.',
          'అధికారిక బ్యాంక్ యాప్ లేదా వెబ్‌సైట్‌ను స్వయంగా టైప్ చేసి మీ ఖాతా స్థితిని తనిఖీ చేయండి.',
          'డబ్బు పోయినట్లయితే వెంటనే నేషనల్ సైబర్ క్రైమ్ హెల్ప్‌లైన్ 1930 కు కాల్ చేసి cybercrime.gov.in లో ఫిర్యాదు చేయండి.',
          'పంపినవారి నంబర్ మరియు స్క్రీన్‌షాట్‌లను ఆధారంగా దాచుకుని ఆ నంబర్‌ను బ్లాక్ చేయండి.',
        ]
      : [
          'ఎలాంటి చెల్లింపు లేదా వ్యక్తిగత వివరాలు ఇచ్చే ముందు పంపినవారిని అధికారిక ఛానెల్ ద్వారా నిర్ధారించుకోండి.',
          'OTP లేదా UPI PIN ఎప్పుడూ ఇతరులతో పంచుకోవద్దు.',
          'అనుమానాస్పద లింక్‌లు ఉంటే వాటిని తెరవకండి.',
        ];
  }

  if (lang === 'hi') {
    return riskLevel === 'High'
      ? [
          'इस संदेश में दिए गए किसी भी लिंक पर क्लिक न करें और OTP, UPI PIN या CVV कभी साझा न करें।',
          'अपने बैंक या संस्था के आधिकारिक ऐप/वेबसाइट को स्वयं खोलकर पुष्टि करें।',
          'यदि धन की हानि हुई है, तो तुरंत राष्ट्रीय साइबर अपराध हेल्पलाइन 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत दर्ज करें।',
          'संदेश के स्क्रीनशॉट सुरक्षित रखें और प्रेषक को ब्लॉक करें।',
        ]
      : [
          'कोई भी भुगतान या व्यक्तिगत जानकारी देने से पहले प्रेषक की पहचान आधिकारिक स्रोत से जांचें।',
          'OTP, पासवर्ड या UPI PIN किसी के साथ साझा न करें।',
          'अज्ञात लिंक खोलने से बचें।',
        ];
  }

  return riskLevel === 'High'
    ? [
        'Do not click any links, download files, or share OTP, UPI PIN, CVV, or banking passwords.',
        'Verify the claim independently by typing the official website address or calling your bank’s verified number.',
        'If money was lost or credentials were shared, call India’s National Cyber Crime Helpline 1930 immediately and report at cybercrime.gov.in.',
        'Preserve screenshots, sender IDs, and transaction references as evidence before blocking the sender.',
      ]
    : riskLevel === 'Medium'
      ? [
          'Pause before replying, paying, or clicking any embedded links.',
          'Independently confirm the sender’s identity using an official phone number or portal.',
          'Never share OTPs, UPI PINs, or remote screen-sharing access (e.g., AnyDesk/TeamViewer).',
        ]
      : [
          'No major scam indicators were confirmed, but absence of flags does not guarantee safety.',
          'Independently verify any unexpected financial, KYC, or credential requests.',
          'Report suspected cyber fraud anytime via cybercrime.gov.in or helpline 1930.',
        ];
}

export async function runSafetyAdvisorAgent(opts: {
  maskedText: string;
  assessment: RiskAssessmentResult;
  language: 'en' | 'te' | 'hi';
}): Promise<SafetyAdvisorOutput> {
  const toolsCalled: string[] = ['retrieve_security_guidance'];
  const mcpRes = await callMcpTool('retrieve_security_guidance', {
    query: `${opts.maskedText.slice(0, 600)} ${opts.assessment.signals.map((s) => s.title).join(' ')}`,
    topK: 3,
  });

  let ragSources: RetrievedGuidance[] = [];
  let retrievalMode: 'semantic_vector' | 'lexical_fallback' = 'lexical_fallback';
  if (mcpRes.status === 'ok' && mcpRes.data) {
    const d = mcpRes.data as { results?: RetrievedGuidance[]; retrievalMode?: 'semantic_vector' | 'lexical_fallback' };
    ragSources = d.results ?? [];
    retrievalMode = d.retrievalMode ?? 'lexical_fallback';
  }

  const fallbackRecs = defaultRecommendations(opts.assessment.riskLevel, opts.language);
  const fallbackExplanation =
    opts.language === 'te'
      ? `రిస్క్ స్కోర్ ${opts.assessment.score}/100 (${opts.assessment.riskLevel}). ${opts.assessment.signals.length} హెచ్చరిక సంకేతాలు గుర్తించబడ్డాయి. ${opts.assessment.uncertaintyNote}`
      : opts.language === 'hi'
        ? `जोखिम स्कोर ${opts.assessment.score}/100 (${opts.assessment.riskLevel}). कुल ${opts.assessment.signals.length} संदिग्ध संकेत पाए गए। ${opts.assessment.uncertaintyNote}`
        : `Overall risk is assessed as ${opts.assessment.riskLevel} (${opts.assessment.score}/100) based on ${opts.assessment.signals.filter((s) => s.weight > 0).length} weighted indicator(s). ${opts.assessment.uncertaintyNote}`;

  if (!isGeminiConfigured()) {
    return {
      explanation: fallbackExplanation,
      recommendations: fallbackRecs,
      ragSources,
      retrievalMode,
      toolsCalled,
      summary: `Retrieved ${ragSources.length} RAG passage(s) via ${retrievalMode}; generated local ${LANGUAGE_LABELS[opts.language]} advisory.`,
    };
  }

  try {
    const contextText =
      ragSources.length > 0
        ? ragSources.map((s) => `[Source: ${s.source}] ${s.title}: ${s.excerpt}`).join('\n\n')
        : 'No directly matching official passage was retrieved from the knowledge base.';

    const signalList = opts.assessment.signals
      .slice(0, 10)
      .map((s) => `- [${s.evidenceClass}] ${s.title} (+${s.weight}): ${s.detail}`)
      .join('\n');

    const aiRes = await runStructuredInteraction<{
      explanation: string;
      recommendations: string[];
    }>({
      systemInstruction:
        `You are the Safety Advisor Agent of SurakshaNetra AI. Respond strictly in ${LANGUAGE_LABELS[opts.language]}. ` +
        'Clearly distinguish retrieved official facts from general safety advice. ' +
        'Never invent official laws or guidelines not present in the retrieved context. ' +
        'Never claim content is "100% safe". Keep explanation concise (2–4 clear sentences) and return 3–5 actionable recommendations.',
      input:
        `Risk Level: ${opts.assessment.riskLevel} (${opts.assessment.score}/100)\n` +
        `Reputation Status: ${opts.assessment.reputationStatus}\n` +
        `Detected Signals:\n${signalList || 'None'}\n\n` +
        `Uncertainty Note: ${opts.assessment.uncertaintyNote}\n\n` +
        `Retrieved Knowledge Base Context:\n${contextText}`,
      thinkingLevel: 'minimal',
      timeoutMs: 9000,
      schema: {
        type: 'object',
        properties: {
          explanation: { type: 'string' },
          recommendations: { type: 'array', items: { type: 'string' } },
        },
        required: ['explanation', 'recommendations'],
      },
    });

    return {
      explanation: String(aiRes.explanation || fallbackExplanation).slice(0, 3500),
      recommendations:
        Array.isArray(aiRes.recommendations) && aiRes.recommendations.length > 0
          ? aiRes.recommendations.slice(0, 8).map((r) => String(r).slice(0, 400))
          : fallbackRecs,
      ragSources,
      retrievalMode,
      toolsCalled,
      summary: `Generated grounded ${LANGUAGE_LABELS[opts.language]} advisory citing ${ragSources.length} retrieved source(s).`,
    };
  } catch {
    return {
      explanation: fallbackExplanation,
      recommendations: fallbackRecs,
      ragSources,
      retrievalMode,
      toolsCalled,
      summary: `Retrieved ${ragSources.length} RAG passage(s); used fallback ${LANGUAGE_LABELS[opts.language]} guidance.`,
    };
  }
}
