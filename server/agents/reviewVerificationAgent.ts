import type { RiskAssessmentResult } from '../scoring/riskEngine.ts';

export interface ReviewAgentOutput {
  passedConsistencyCheck: boolean;
  warnings: string[];
  adjustedConfidence: RiskAssessmentResult['confidence'];
  summary: string;
}

export function runReviewVerificationAgent(opts: {
  assessment: RiskAssessmentResult;
  hasUrls: boolean;
  explanation: string;
  recommendationsCount: number;
}): ReviewAgentOutput {
  const warnings: string[] = [];

  if (opts.assessment.reputationStatus === 'unavailable' && opts.hasUrls) {
    warnings.push('External URL reputation APIs were unavailable or unconfigured; reputation was NOT treated as safe.');
  }

  if (opts.assessment.reputationStatus === 'unknown' && opts.hasUrls) {
    warnings.push('Submitted URL had unknown reputation status; unknown results were kept separate from confirmed findings.');
  }

  // Guard against absolute safety claims
  const unsafeGuarantee = /\b(100%\s*safe|completely safe|guaranteed safe|definitely legitimate)\b/i;
  if (unsafeGuarantee.test(opts.explanation)) {
    warnings.push('Flagged overconfident wording in explanation; absence of indicators does not prove safety.');
  }

  if (opts.assessment.score >= 60 && opts.assessment.signals.filter((s) => s.weight > 0).length === 0) {
    warnings.push('High risk score lacked supporting weighted evidence.');
  }

  if (opts.recommendationsCount === 0) {
    warnings.push('No safety recommendations were produced.');
  }

  const adjustedConfidence: RiskAssessmentResult['confidence'] =
    warnings.length >= 2 && opts.assessment.confidence === 'high' ? 'medium' : opts.assessment.confidence;

  return {
    passedConsistencyCheck: warnings.length === 0,
    warnings,
    adjustedConfidence,
    summary:
      warnings.length === 0
        ? 'Verified score, evidence classifications, uncertainty notes, and recommendations are consistent.'
        : `Completed consistency review with ${warnings.length} verification flag(s).`,
  };
}
