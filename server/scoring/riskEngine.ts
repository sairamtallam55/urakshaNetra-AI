export type EvidenceClass =
  | 'confirmed_malicious'
  | 'suspicious_indicator'
  | 'unknown'
  | 'unavailable';

export type SignalCategory =
  | 'reputation'
  | 'credential_request'
  | 'urgency_threat'
  | 'impersonation'
  | 'url_structure'
  | 'prompt_injection'
  | 'general';

export type ConfidenceLevel = 'low' | 'medium' | 'high';
export type RiskLevel = 'Low' | 'Medium' | 'High';

export interface ScoringSignal {
  id: string;
  category: SignalCategory;
  evidenceClass: EvidenceClass;
  title: string;
  detail: string;
  rawPoints: number;
  confidence: ConfidenceLevel;
}

export interface RiskWeights {
  reputation: number;
  credential_request: number;
  urgency_threat: number;
  impersonation: number;
  url_structure: number;
  prompt_injection: number;
  general: number;
}

export const DEFAULT_RISK_WEIGHTS: RiskWeights = {
  reputation: 35,
  credential_request: 25,
  urgency_threat: 15,
  impersonation: 15,
  url_structure: 10,
  prompt_injection: 10,
  general: 5,
};

export interface RiskAssessmentResult {
  score: number;
  riskLevel: RiskLevel;
  confidence: ConfidenceLevel;
  reputationStatus:
    | 'confirmed_malicious'
    | 'suspicious_indicator'
    | 'unknown'
    | 'unavailable'
    | 'no_known_threat';
  categoryBreakdown: Record<string, { points: number; maxPoints: number }>;
  signals: Array<ScoringSignal & { weight: number }>;
  uncertaintyNote: string;
}

function dedupeKey(sig: ScoringSignal): string {
  return `${sig.category}:${sig.title.toLowerCase().trim().replace(/\s+/g, ' ')}`;
}

export function classifyRiskLevel(score: number): RiskLevel {
  if (score >= 60) return 'High';
  if (score >= 30) return 'Medium';
  return 'Low';
}

export function calculateRiskScore(
  inputSignals: ScoringSignal[],
  reputationChecks: Array<'confirmed_malicious' | 'no_known_threat' | 'unknown' | 'unavailable'>,
  weights: RiskWeights = DEFAULT_RISK_WEIGHTS
): RiskAssessmentResult {
  const seen = new Set<string>();
  const deduped: ScoringSignal[] = [];

  for (const sig of inputSignals) {
    const key = dedupeKey(sig);
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(sig);
    }
  }

  const categoryTotals: Record<string, number> = {};
  const finalSignals: Array<ScoringSignal & { weight: number }> = [];

  for (const sig of deduped) {
    // Unknown or unavailable signals never add risk points — they only record uncertainty.
    if (sig.evidenceClass === 'unknown' || sig.evidenceClass === 'unavailable') {
      finalSignals.push({ ...sig, weight: 0 });
      continue;
    }

    const cap = weights[sig.category] ?? 5;
    const used = categoryTotals[sig.category] ?? 0;
    const remaining = Math.max(0, cap - used);
    const clampedPoints = Math.max(0, Math.min(Math.round(sig.rawPoints), remaining));
    categoryTotals[sig.category] = used + clampedPoints;
    finalSignals.push({ ...sig, weight: clampedPoints });
  }

  const coreCategories: SignalCategory[] = [
    'reputation',
    'credential_request',
    'urgency_threat',
    'impersonation',
    'url_structure',
  ];

  let totalScore = 0;
  const categoryBreakdown: Record<string, { points: number; maxPoints: number }> = {};

  for (const cat of Object.keys(categoryTotals)) {
    totalScore += categoryTotals[cat];
  }
  for (const cat of coreCategories) {
    categoryBreakdown[cat] = {
      points: categoryTotals[cat] ?? 0,
      maxPoints: weights[cat],
    };
  }

  const normalizedScore = Math.max(0, Math.min(100, Math.round(totalScore)));
  const riskLevel = classifyRiskLevel(normalizedScore);

  let reputationStatus: RiskAssessmentResult['reputationStatus'] = 'unknown';
  if (reputationChecks.includes('confirmed_malicious')) {
    reputationStatus = 'confirmed_malicious';
  } else if (reputationChecks.includes('no_known_threat')) {
    reputationStatus =
      deduped.some((s) => s.evidenceClass === 'suspicious_indicator')
        ? 'suspicious_indicator'
        : 'no_known_threat';
  } else if (reputationChecks.length > 0 && reputationChecks.every((r) => r === 'unavailable')) {
    reputationStatus = 'unavailable';
  } else if (deduped.some((s) => s.evidenceClass === 'suspicious_indicator')) {
    reputationStatus = 'suspicious_indicator';
  }

  const hasUnavailable = reputationChecks.includes('unavailable') || reputationChecks.includes('unknown');
  const activeEvidenceCount = finalSignals.filter((s) => s.weight > 0).length;

  let confidence: ConfidenceLevel = 'medium';
  if (reputationStatus === 'confirmed_malicious' || (activeEvidenceCount >= 3 && !hasUnavailable)) {
    confidence = 'high';
  } else if (hasUnavailable && activeEvidenceCount === 0) {
    confidence = 'low';
  }

  const uncertaintyNote = hasUnavailable
    ? 'One or more external reputation checks were unavailable or returned unknown results. Absence of a known threat listing is NOT proof that content is safe.'
    : activeEvidenceCount === 0
      ? 'No strong suspicious indicators were detected in this inspection. Still verify sender identity independently before sharing money, OTPs, or credentials.'
      : 'Score reflects weighted, deduplicated evidence across reputation, credential, urgency, impersonation, and URL signals.';

  return {
    score: normalizedScore,
    riskLevel,
    confidence,
    reputationStatus,
    categoryBreakdown,
    signals: finalSignals,
    uncertaintyNote,
  };
}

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

export function computeHeuristicScamDna(text: string, urlCount: number, urlWarningsCount: number): ScamDnaProfile {
  const clamp = (n: number) => Math.max(0, Math.min(100, Math.round(n)));
  const countMatches = (rx: RegExp) => (text.match(rx) ?? []).length;

  return {
    urgencyManipulation: clamp(countMatches(/\b(urgent|immediately|right now|within \d+ (?:hour|min|hr)|today only|expires?|last warning|suspended|blocked|act now)\b/gi) * 30),
    fearAndThreats: clamp(countMatches(/\b(arrest|legal action|police|penalty|fine|freeze|frozen|terminated|deactivated|court|warrant|account will be closed|blocked|digital arrest|customs)\b/gi) * 32),
    rewardManipulation: clamp(countMatches(/\b(won|winner|lottery|prize|cashback|bonus|free gift|selected|congratulations|jackpot|guaranteed return|double your money|earn \₹?\d+)\b/gi) * 32),
    authorityImpersonation: clamp(countMatches(/\b(rbi|sbi|hdfc|icici|income tax|uidai|aadhaar|npci|cyber cell|police|cbi|ministry|govt|government|official|customs|trai)\b/gi) * 28),
    credentialHarvesting: clamp(countMatches(/\b(otp|pin|mpin|cvv|password|passcode|login|verify kyc|update kyc|netbanking|card number|upi pin|share code)\b/gi) * 34),
    financialPressure: clamp(countMatches(/\b(pay|transfer|send money|upi|fee|deposit|registration fee|refund|claim|tax due|electricity bill|overdue|loan approval)\b/gi) * 26),
    emotionalManipulation: clamp(countMatches(/\b(help me|emergency|hospital|accident|family|please urgent|trust me|limited time|don't tell anyone|secret|keep confidential)\b/gi) * 32),
    suspiciousLinkUsage: clamp(urlCount > 0 ? 30 + urlWarningsCount * 22 : 0),
  };
}
