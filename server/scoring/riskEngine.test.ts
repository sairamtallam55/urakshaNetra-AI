import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateRiskScore, classifyRiskLevel, computeHeuristicScamDna } from './riskEngine.ts';

test('classifyRiskLevel maps thresholds accurately', () => {
  assert.equal(classifyRiskLevel(0), 'Low');
  assert.equal(classifyRiskLevel(29), 'Low');
  assert.equal(classifyRiskLevel(30), 'Medium');
  assert.equal(classifyRiskLevel(59), 'Medium');
  assert.equal(classifyRiskLevel(60), 'High');
  assert.equal(classifyRiskLevel(100), 'High');
});

test('calculateRiskScore deduplicates identical signals and caps category weights', () => {
  const result = calculateRiskScore(
    [
      {
        id: '1',
        category: 'credential_request',
        evidenceClass: 'suspicious_indicator',
        title: 'OTP request',
        detail: 'Asks for OTP',
        rawPoints: 20,
        confidence: 'high',
      },
      {
        id: '2',
        category: 'credential_request',
        evidenceClass: 'suspicious_indicator',
        title: 'OTP request',
        detail: 'Duplicate OTP signal',
        rawPoints: 20,
        confidence: 'high',
      },
      {
        id: '3',
        category: 'reputation',
        evidenceClass: 'confirmed_malicious',
        title: 'Safe Browsing hit',
        detail: 'Flagged phishing',
        rawPoints: 50, // capped at 35
        confidence: 'high',
      },
    ],
    ['confirmed_malicious']
  );

  assert.equal(result.score, 55);
  assert.equal(result.riskLevel, 'Medium');
  assert.equal(result.reputationStatus, 'confirmed_malicious');
  assert.equal(result.categoryBreakdown.reputation.points, 35);
  assert.equal(result.categoryBreakdown.credential_request.points, 20);
  assert.equal(result.signals.length, 2);
});

test('unavailable reputation adds zero risk points and flags uncertainty note', () => {
  const result = calculateRiskScore(
    [
      {
        id: 'u1',
        category: 'reputation',
        evidenceClass: 'unavailable',
        title: 'Safe Browsing unavailable',
        detail: 'Key not set',
        rawPoints: 35,
        confidence: 'low',
      },
    ],
    ['unavailable']
  );

  assert.equal(result.score, 0);
  assert.equal(result.reputationStatus, 'unavailable');
  assert.match(result.uncertaintyNote, /NOT proof that content is safe/i);
});

test('computeHeuristicScamDna detects urgency, threats, and credentials', () => {
  const dna = computeHeuristicScamDna(
    'URGENT: Your account will be blocked immediately! Share your OTP to avoid legal action.',
    1,
    2
  );
  assert.ok(dna.urgencyManipulation > 0);
  assert.ok(dna.fearAndThreats > 0);
  assert.ok(dna.credentialHarvesting > 0);
  assert.ok(dna.suspiciousLinkUsage >= 70);
});
