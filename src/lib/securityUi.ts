import type { InvestigationReport, ScamDnaProfile } from '../types';

export type PasswordStrengthLevel = 'empty' | 'weak' | 'medium' | 'strong';

export interface PasswordEvaluation {
  score: number; // 0..100
  level: PasswordStrengthLevel;
  label: string;
  checks: {
    minLength: boolean;
    hasUpper: boolean;
    hasLower: boolean;
    hasNumber: boolean;
    hasSymbol: boolean;
  };
}

export function evaluatePasswordStrength(password: string): PasswordEvaluation {
  if (!password) {
    return {
      score: 0,
      level: 'empty',
      label: '',
      checks: {
        minLength: false,
        hasUpper: false,
        hasLower: false,
        hasNumber: false,
        hasSymbol: false,
      },
    };
  }

  const checks = {
    minLength: password.length >= 8,
    hasUpper: /[A-Z]/.test(password),
    hasLower: /[a-z]/.test(password),
    hasNumber: /\d/.test(password),
    hasSymbol: /[^A-Za-z0-9]/.test(password),
  };

  let passed = 0;
  if (checks.minLength) passed += 1;
  if (checks.hasUpper) passed += 1;
  if (checks.hasLower) passed += 1;
  if (checks.hasNumber) passed += 1;
  if (checks.hasSymbol) passed += 1;

  const lengthBonus = password.length >= 12 ? 15 : password.length >= 10 ? 8 : 0;
  const score = Math.min(100, passed * 17 + lengthBonus);

  if (!checks.minLength || score < 50) {
    return { score: Math.max(20, score), level: 'weak', label: 'Weak', checks };
  }
  if (passed >= 4 && score >= 80) {
    return { score, level: 'strong', label: 'Strong', checks };
  }
  return { score, level: 'medium', label: 'Medium', checks };
}

export interface DashboardMetrics {
  totalScans: number;
  lowRiskScans: number;
  mediumRiskScans: number;
  highRiskScans: number;
  totalUrlsInspected: number;
  lowRiskUrls: number;
  suspiciousUrls: number;
  averageRiskScore: number | null;
  averageScamDna: ScamDnaProfile | null;
  dayLabels: string[];
  dayCounts: number[];
  patternCounts: Array<{ label: string; count: number }>;
}

const EMPTY_DNA: ScamDnaProfile = {
  urgencyManipulation: 0,
  fearAndThreats: 0,
  rewardManipulation: 0,
  authorityImpersonation: 0,
  credentialHarvesting: 0,
  financialPressure: 0,
  emotionalManipulation: 0,
  suspiciousLinkUsage: 0,
};

const DNA_LABELS: Record<keyof ScamDnaProfile, string> = {
  urgencyManipulation: 'Urgency',
  fearAndThreats: 'Fear-Based',
  rewardManipulation: 'Fake Rewards',
  authorityImpersonation: 'Impersonation',
  credentialHarvesting: 'Sensitive Info',
  financialPressure: 'Financial Pressure',
  emotionalManipulation: 'Emotional Lures',
  suspiciousLinkUsage: 'Suspicious URLs',
};

export function computeDashboardMetrics(scans: InvestigationReport[]): DashboardMetrics {
  if (scans.length === 0) {
    return {
      totalScans: 0,
      lowRiskScans: 0,
      mediumRiskScans: 0,
      highRiskScans: 0,
      totalUrlsInspected: 0,
      lowRiskUrls: 0,
      suspiciousUrls: 0,
      averageRiskScore: null,
      averageScamDna: null,
      dayLabels: [],
      dayCounts: [],
      patternCounts: [],
    };
  }

  let lowRiskScans = 0;
  let mediumRiskScans = 0;
  let highRiskScans = 0;
  let totalUrlsInspected = 0;
  let lowRiskUrls = 0;
  let suspiciousUrls = 0;
  let scoreSum = 0;
  const dnaSum: ScamDnaProfile = { ...EMPTY_DNA };
  const patternHits: Record<keyof ScamDnaProfile, number> = {
    urgencyManipulation: 0,
    fearAndThreats: 0,
    rewardManipulation: 0,
    authorityImpersonation: 0,
    credentialHarvesting: 0,
    financialPressure: 0,
    emotionalManipulation: 0,
    suspiciousLinkUsage: 0,
  };
  const byDay: Record<string, number> = {};

  for (const s of scans) {
    if (s.riskLevel === 'Low') lowRiskScans += 1;
    else if (s.riskLevel === 'Medium') mediumRiskScans += 1;
    else highRiskScans += 1;

    scoreSum += s.score ?? 0;

    const urlList = s.urlAnalysis ?? [];
    if (urlList.length > 0) {
      totalUrlsInspected += urlList.length;
      for (const u of urlList) {
        if ((u.warnings?.length ?? 0) > 0) {
          suspiciousUrls += 1;
        } else {
          lowRiskUrls += 1;
        }
      }
    } else if ((s.extractedUrls?.length ?? 0) > 0) {
      totalUrlsInspected += s.extractedUrls.length;
      if (s.riskLevel === 'Low') lowRiskUrls += s.extractedUrls.length;
      else suspiciousUrls += s.extractedUrls.length;
    }

    const day = (s.createdAt || '').slice(0, 10);
    if (day) {
      byDay[day] = (byDay[day] ?? 0) + 1;
    }

    for (const key of Object.keys(EMPTY_DNA) as Array<keyof ScamDnaProfile>) {
      const value = Number(s.scamDna?.[key] ?? 0);
      dnaSum[key] += value;
      if (value >= 30) {
        patternHits[key] += 1;
      }
    }
  }

  const averageScamDna: ScamDnaProfile = { ...EMPTY_DNA };
  for (const key of Object.keys(EMPTY_DNA) as Array<keyof ScamDnaProfile>) {
    averageScamDna[key] = Math.round(dnaSum[key] / scans.length);
  }

  const sortedDays = Object.keys(byDay).sort();
  const patternCounts = (Object.keys(patternHits) as Array<keyof ScamDnaProfile>)
    .map((key) => ({ label: DNA_LABELS[key], count: patternHits[key] }))
    .filter((entry) => entry.count > 0)
    .sort((a, b) => b.count - a.count);

  return {
    totalScans: scans.length,
    lowRiskScans,
    mediumRiskScans,
    highRiskScans,
    totalUrlsInspected,
    lowRiskUrls,
    suspiciousUrls,
    averageRiskScore: Math.round(scoreSum / scans.length),
    averageScamDna,
    dayLabels: sortedDays,
    dayCounts: sortedDays.map((d) => byDay[d]),
    patternCounts,
  };
}
