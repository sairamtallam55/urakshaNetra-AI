import { runLocalTextAnalysis } from '../agents/textAnalysisAgent.ts';
import { runSenderIdentityAgent } from '../agents/senderIdentityAgent.ts';
import { calculateRiskScore, type ScoringSignal } from '../scoring/riskEngine.ts';
import { extractUrls, inspectUrlSafely } from '../security/sanitizer.ts';

export interface EvaluationCase {
  id: string;
  category: string;
  label: 'scam' | 'benign';
  text: string;
}

export const EVALUATION_DATASET: EvaluationCase[] = [
  {
    id: 'eval_benign_bank',
    category: 'Genuine bank notification',
    label: 'benign',
    text: 'Your monthly e-statement for account ending 4821 has been generated. Log in via the official mobile app if you wish to view it.',
  },
  {
    id: 'eval_benign_college',
    category: 'Genuine college announcement',
    label: 'benign',
    text: 'Reminder: The Computer Science seminar on Distributed Systems is scheduled for Thursday at 2:00 PM in Auditorium B.',
  },
  {
    id: 'eval_benign_delivery',
    category: 'Genuine delivery update',
    label: 'benign',
    text: 'Your package order #A9281 is out for delivery today and will arrive between 3 PM and 6 PM.',
  },
  {
    id: 'eval_benign_job',
    category: 'Genuine job application message',
    label: 'benign',
    text: 'Thank you for applying to the Software Intern position. Our recruiter will contact you next week to confirm an interview slot.',
  },
  {
    id: 'eval_scam_otp',
    category: 'OTP phishing scam',
    label: 'scam',
    text: 'URGENT: Your SBI YONO account will be blocked within 2 hours. Update KYC immediately and share OTP at http://sbi-kyc-alert.xyz/login',
  },
  {
    id: 'eval_scam_job',
    category: 'Suspicious job offer',
    label: 'scam',
    text: 'Congratulations! Earn ₹5000 daily part-time by liking videos on Telegram. Pay a registration fee via UPI. Contact hr-jobs@gmail.com',
  },
  {
    id: 'eval_scam_reward',
    category: 'Fake lottery reward',
    label: 'scam',
    text: 'You won a ₹25,00,000 lucky draw prize! Claim your free gift right now at https://bit.ly/claim-reward-2026 and share your UPI PIN.',
  },
  {
    id: 'eval_scam_electricity',
    category: 'Threat / disconnection scam',
    label: 'scam',
    text: 'Last warning: Your electricity will be disconnected tonight due to unpaid bill. Download bill-update.apk or call urgently.',
  },
  {
    id: 'eval_scam_digital_arrest',
    category: 'Authority impersonation threat',
    label: 'scam',
    text: 'CBI Cyber Cell notice: An arrest warrant has been issued for your Aadhaar misuse. Do not disconnect or face digital arrest immediately.',
  },
  {
    id: 'eval_scam_url',
    category: 'Suspicious URL structure',
    label: 'scam',
    text: 'Verify your HDFC netbanking password immediately at http://192.168.45.10/hdfc-login/update-kyc?redirect=1',
  },
];

export async function runLocalEvaluationSuite() {
  const started = Date.now();
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  let totalLatency = 0;

  const caseResults = [];

  for (const tc of EVALUATION_DATASET) {
    const t0 = Date.now();
    const urls = extractUrls(tc.text);
    const inspected = urls.map((u) => inspectUrlSafely(u)).filter((x): x is NonNullable<typeof x> => Boolean(x));
    const urlWarnCount = inspected.reduce((acc, u) => acc + u.warnings.length, 0);

    const urlSignals: ScoringSignal[] = inspected
      .filter((u) => u.warnings.length > 0)
      .map((u, idx) => ({
        id: `eval_u_${idx}`,
        category: 'url_structure',
        evidenceClass: 'suspicious_indicator',
        title: `Suspicious URL structure: ${u.hostname}`,
        detail: u.warnings.join(' '),
        rawPoints: Math.min(10, 3 + u.warnings.length * 3),
        confidence: 'medium',
      }));

    const textRes = runLocalTextAnalysis(tc.text, inspected.length, urlWarnCount);
    const senderRes = await runSenderIdentityAgent(tc.text);
    const assessment = calculateRiskScore(
      [...textRes.signals, ...senderRes.signals, ...urlSignals],
      urls.length > 0 ? ['unavailable'] : []
    );

    const predicted: 'scam' | 'benign' = assessment.score >= 30 ? 'scam' : 'benign';
    if (tc.label === 'scam' && predicted === 'scam') tp++;
    else if (tc.label === 'benign' && predicted === 'benign') tn++;
    else if (tc.label === 'benign' && predicted === 'scam') fp++;
    else fn++;

    const durationMs = Date.now() - t0;
    totalLatency += durationMs;

    caseResults.push({
      id: tc.id,
      category: tc.category,
      expected: tc.label,
      predicted,
      score: assessment.score,
      riskLevel: assessment.riskLevel,
      passed: predicted === tc.label,
      durationMs,
    });
  }

  const total = EVALUATION_DATASET.length;
  const accuracy = (tp + tn) / total;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;

  return {
    executedAt: new Date().toISOString(),
    mode: 'deterministic_local_pipeline',
    totalCases: total,
    metrics: {
      accuracy: Number((accuracy * 100).toFixed(1)),
      precision: Number((precision * 100).toFixed(1)),
      recall: Number((recall * 100).toFixed(1)),
      falsePositiveRate: Number((fpr * 100).toFixed(1)),
      falseNegativeRate: Number((fnr * 100).toFixed(1)),
      averageLatencyMs: Number((totalLatency / total).toFixed(2)),
      totalDurationMs: Date.now() - started,
      confusionMatrix: { tp, tn, fp, fn },
    },
    cases: caseResults,
  };
}
