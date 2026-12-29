import { extractSenderDetails } from '../security/sanitizer.ts';
import type { ScoringSignal } from '../scoring/riskEngine.ts';

export interface SenderAnalysisResult {
  emails: string[];
  claimedOrganizations: string[];
  hasFreeMailMismatch: boolean;
  authenticityStatus: 'unverified' | 'suspicious_impersonation';
  explanation: string;
}

export interface SenderAgentOutput {
  senderAnalysis: SenderAnalysisResult;
  signals: ScoringSignal[];
  summary: string;
}

export async function runSenderIdentityAgent(text: string): Promise<SenderAgentOutput> {
  const details = extractSenderDetails(text);
  const signals: ScoringSignal[] = [];

  if (details.hasFreeMailMismatch) {
    signals.push({
      id: 'sender_freemail_mismatch',
      category: 'impersonation',
      evidenceClass: 'suspicious_indicator',
      title: 'Claimed organization paired with free webmail address',
      detail: `Message references ${details.claimedOrganizations.join(', ')} alongside a personal/free email address (${details.emails.join(', ')}).`,
      rawPoints: 14,
      confidence: 'high',
    });
  } else if (details.claimedOrganizations.length > 0) {
    signals.push({
      id: 'sender_org_unverified',
      category: 'impersonation',
      evidenceClass: 'suspicious_indicator',
      title: `References trusted organization: ${details.claimedOrganizations[0]}`,
      detail: 'No verified cryptographic sender identity (SPF/DKIM/DMARC header) is available. Confirm directly through official channels.',
      rawPoints: 6,
      confidence: 'low',
    });
  }

  const authenticityStatus: SenderAnalysisResult['authenticityStatus'] = details.hasFreeMailMismatch
    ? 'suspicious_impersonation'
    : 'unverified';

  const explanation = details.hasFreeMailMismatch
    ? 'Strong impersonation indicator: official banks and government departments do not operate through free webmail accounts.'
    : details.claimedOrganizations.length > 0
      ? `Mentions ${details.claimedOrganizations.join(', ')}. Sender authenticity cannot be confirmed without email authentication headers or independent verification.`
      : 'No sender identity could be verified from the provided content. Treat unsolicited requests with caution.';

  return {
    senderAnalysis: {
      emails: details.emails,
      claimedOrganizations: details.claimedOrganizations,
      hasFreeMailMismatch: details.hasFreeMailMismatch,
      authenticityStatus,
      explanation,
    },
    signals,
    summary:
      details.claimedOrganizations.length > 0
        ? `Detected ${details.claimedOrganizations.length} claimed organization(s); status: ${authenticityStatus}.`
        : 'No explicit organization impersonation markers extracted.',
  };
}
