import test from 'node:test';
import assert from 'node:assert/strict';
import { computeDashboardMetrics, evaluatePasswordStrength } from './securityUi';
import type { InvestigationReport } from '../types';

function makeScan(overrides: Partial<InvestigationReport> = {}): InvestigationReport {
  return {
    scanId: 'sn_1',
    inputType: 'message',
    language: 'en',
    contentMasked: 'Sample message',
    extractedUrls: [],
    urlAnalysis: [],
    senderAnalysis: {
      emails: [],
      claimedOrganizations: [],
      hasFreeMailMismatch: false,
      authenticityStatus: 'unverified',
      explanation: '',
    },
    riskLevel: 'Low',
    score: 10,
    confidence: 'medium',
    reputationStatus: 'unknown',
    signals: [],
    suspiciousPhrases: [],
    scamDna: {
      urgencyManipulation: 0,
      fearAndThreats: 0,
      rewardManipulation: 0,
      authorityImpersonation: 0,
      credentialHarvesting: 0,
      financialPressure: 0,
      emotionalManipulation: 0,
      suspiciousLinkUsage: 0,
    },
    explanation: '',
    recommendations: [],
    ragSources: [],
    agentTrace: [],
    toolStatuses: {
      gemini: 'unconfigured',
      safeBrowsing: 'unconfigured',
      virusTotal: 'unconfigured',
      mcp: 'active_in_process',
    },
    createdAt: '2026-12-20T10:00:00.000Z',
    ...overrides,
  };
}

test('evaluatePasswordStrength returns empty, weak, medium, and strong accurately', () => {
  assert.equal(evaluatePasswordStrength('').level, 'empty');
  assert.equal(evaluatePasswordStrength('abc').level, 'weak');
  assert.equal(evaluatePasswordStrength('abcdefgh').level, 'weak');
  assert.equal(evaluatePasswordStrength('Password1').level, 'medium');
  assert.equal(evaluatePasswordStrength('Suraksha@2026!').level, 'strong');
  assert.equal(evaluatePasswordStrength('Suraksha@2026!').checks.hasSymbol, true);
});

test('computeDashboardMetrics handles empty history honestly without fake averages', () => {
  const m = computeDashboardMetrics([]);
  assert.equal(m.totalScans, 0);
  assert.equal(m.averageScamDna, null);
  assert.equal(m.averageRiskScore, null);
  assert.deepEqual(m.patternCounts, []);
});

test('computeDashboardMetrics computes real URL, risk, and Average Scam DNA metrics', () => {
  const s1 = makeScan({
    scanId: 'sn_1',
    riskLevel: 'High',
    score: 80,
    urlAnalysis: [
      {
        raw: 'http://bad.xyz',
        normalized: 'http://bad.xyz/',
        protocol: 'http:',
        hostname: 'bad.xyz',
        port: '',
        pathname: '/',
        search: '',
        hasIpHost: false,
        hasPunycode: false,
        hasAtSymbol: false,
        hasSuspiciousTld: true,
        hasExcessiveSubdomains: false,
        hasEncodedBypass: false,
        hasShortener: false,
        subdomainCount: 0,
        warnings: ['Suspicious TLD'],
      },
    ],
    scamDna: {
      urgencyManipulation: 80,
      fearAndThreats: 60,
      rewardManipulation: 0,
      authorityImpersonation: 40,
      credentialHarvesting: 70,
      financialPressure: 20,
      emotionalManipulation: 0,
      suspiciousLinkUsage: 90,
    },
  });

  const s2 = makeScan({
    scanId: 'sn_2',
    riskLevel: 'Low',
    score: 20,
    createdAt: '2026-12-21T10:00:00.000Z',
    urlAnalysis: [
      {
        raw: 'https://cybercrime.gov.in',
        normalized: 'https://cybercrime.gov.in/',
        protocol: 'https:',
        hostname: 'cybercrime.gov.in',
        port: '',
        pathname: '/',
        search: '',
        hasIpHost: false,
        hasPunycode: false,
        hasAtSymbol: false,
        hasSuspiciousTld: false,
        hasExcessiveSubdomains: false,
        hasEncodedBypass: false,
        hasShortener: false,
        subdomainCount: 0,
        warnings: [],
      },
    ],
    scamDna: {
      urgencyManipulation: 20,
      fearAndThreats: 0,
      rewardManipulation: 0,
      authorityImpersonation: 0,
      credentialHarvesting: 10,
      financialPressure: 0,
      emotionalManipulation: 0,
      suspiciousLinkUsage: 10,
    },
  });

  const m = computeDashboardMetrics([s1, s2]);
  assert.equal(m.totalScans, 2);
  assert.equal(m.highRiskScans, 1);
  assert.equal(m.lowRiskScans, 1);
  assert.equal(m.suspiciousUrls, 1);
  assert.equal(m.lowRiskUrls, 1);
  assert.equal(m.averageRiskScore, 50);
  assert.equal(m.averageScamDna?.urgencyManipulation, 50);
  assert.equal(m.averageScamDna?.credentialHarvesting, 40);
  assert.equal(m.averageScamDna?.suspiciousLinkUsage, 50);
  assert.equal(m.patternCounts[0]?.label, 'Urgency');
  assert.equal(m.dayLabels.length, 2);
});
