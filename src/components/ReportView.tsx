import { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Download,
  ExternalLink,
  FileJson,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { ScamDnaRadarChart } from './ChartPanel';
import { ScamDnaBars } from './ScamDnaBars';
import { AnimatedCounter } from './MotionPrimitives';
import { copyReportText, exportReportJson, exportReportPdf } from '../lib/pdfExport';
import { submitFeedbackToFirestore } from '../lib/firestoreService';
import type { InvestigationReport } from '../types';

interface ReportViewProps {
  report: InvestigationReport;
  isDark: boolean;
  userId?: string | null;
  onAskCopilot?: (report: InvestigationReport) => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
  onClose?: () => void;
}

export function riskLabelStyle(level: InvestigationReport['riskLevel']) {
  if (level === 'High') return 'text-[#C83249] dark:text-[#F0687C]';
  if (level === 'Medium') return 'text-[#B27416] dark:text-[#F0B44C]';
  return 'text-[#128A63] dark:text-[#33C997]';
}

export function ReportView({ report, isDark, userId, onAskCopilot, onNotify, onClose }: ReportViewProps) {
  const [copied, setCopied] = useState(false);
  const [feedbackStatus, setFeedbackStatus] = useState<'correct' | 'incorrect' | 'uncertain' | null>(null);
  const [feedbackNote, setFeedbackNote] = useState('');
  const [submittingFb, setSubmittingFb] = useState(false);

  const handleCopy = async () => {
    const ok = await copyReportText(report);
    if (ok) {
      setCopied(true);
      onNotify('Investigation report copied to clipboard.', 'success');
      setTimeout(() => setCopied(false), 1800);
    }
  };

  const handleFeedback = async (status: 'correct' | 'incorrect' | 'uncertain') => {
    if (!userId) {
      onNotify('Sign in to save detection feedback to Firebase.', 'info');
      return;
    }
    setSubmittingFb(true);
    try {
      await submitFeedbackToFirestore({
        scanId: report.scanId,
        userId,
        feedbackStatus: status,
        note: feedbackNote,
      });
      setFeedbackStatus(status);
      onNotify('Feedback saved for evaluation review.', 'success');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Could not save feedback.', 'error');
    } finally {
      setSubmittingFb(false);
    }
  };

  const RiskIcon =
    report.riskLevel === 'High' ? ShieldAlert : report.riskLevel === 'Medium' ? AlertTriangle : ShieldCheck;

  const meterColor =
    report.riskLevel === 'High'
      ? '#E34F64'
      : report.riskLevel === 'Medium'
        ? '#E6A23C'
        : '#16A879';

  return (
    <div className="space-y-6 animate-sn-in">
      {/* Header Summary */}
      <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 sm:p-7 shadow-xs">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs text-[#586F78] dark:text-[#8FAAB3] font-mono">
              <span className="font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{report.scanId}</span>
              <span aria-hidden="true">·</span>
              <span className="capitalize">{report.inputType}</span>
              <span aria-hidden="true">·</span>
              <span>{new Date(report.createdAt).toLocaleString()}</span>
            </div>
            <div className="flex items-center gap-3.5">
              <div
                className="w-12 h-12 rounded-xl flex items-center justify-center shrink-0"
                style={{
                  backgroundColor: `${meterColor}1A`,
                  border: `1px solid ${meterColor}40`,
                }}
              >
                <RiskIcon className={`w-6 h-6 ${riskLabelStyle(report.riskLevel)}`} />
              </div>
              <div>
                <h2 className="font-display text-2xl sm:text-3xl font-bold text-[#172F3A] dark:text-[#EAF6F7] flex flex-wrap items-baseline gap-x-3">
                  <span className={riskLabelStyle(report.riskLevel)}>{report.riskLevel} Risk</span>
                  <span className="font-mono tabular-nums text-xl sm:text-2xl text-[#172F3A] dark:text-[#EAF6F7]">
                    <AnimatedCounter value={report.score} />
                    <span className="text-sm font-normal text-[#586F78] dark:text-[#8FAAB3]">/100</span>
                  </span>
                </h2>
                <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
                  Confidence: {report.confidence} · Reputation: {report.reputationStatus.replace(/_/g, ' ')}
                  {report.totalDurationMs ? ` · Completed in ${report.totalDurationMs} ms` : ''}
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {onAskCopilot && (
              <button
                type="button"
                onClick={() => onAskCopilot(report)}
                className="sn-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold whitespace-nowrap shrink-0 cursor-pointer"
              >
                <MessageSquare className="w-3.5 h-3.5" />
                <span>Ask AI Safety Gemini</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-[#16A879]" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copied ? 'Copied' : 'Copy'}</span>
            </button>
            <button
              type="button"
              onClick={() => exportReportPdf(report)}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>PDF</span>
            </button>
            <button
              type="button"
              onClick={() => exportReportJson(report)}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileJson className="w-3.5 h-3.5" />
              <span>JSON</span>
            </button>
            {onClose && (
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-2 rounded-lg text-xs font-medium text-[#586F78] dark:text-[#8FAAB3] hover:text-[#172F3A] dark:hover:text-[#EAF6F7] cursor-pointer"
              >
                Close
              </button>
            )}
          </div>
        </div>

        {/* Score Meter */}
        <div className="mt-5 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-[#586F78] dark:text-[#8FAAB3]">
            <span>0 · Low</span>
            <span>35 · Medium</span>
            <span>70 · High</span>
            <span>100</span>
          </div>
          <div className="h-2.5 rounded-full bg-[#EFF6F8] dark:bg-[#19313E] overflow-hidden">
            <div
              className="h-full rounded-full transition-all duration-700"
              style={{
                width: `${Math.max(3, Math.min(100, report.score))}%`,
                backgroundColor: meterColor,
                boxShadow: `0 0 14px ${meterColor}66`,
              }}
            />
          </div>
        </div>

        <p className="mt-5 text-sm sm:text-[15px] text-[#172F3A] dark:text-[#EAF6F7] leading-relaxed">
          {report.explanation}
        </p>
        {report.uncertaintyNote && (
          <p className="mt-2.5 text-xs text-[#586F78] dark:text-[#8FAAB3] bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A] rounded-lg px-3 py-2">
            {report.uncertaintyNote}
          </p>
        )}
      </div>

      {/* Evidence + Scam DNA */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
              Detected Evidence &amp; Signals
            </h3>
            <span className="font-mono text-xs tabular-nums text-[#586F78] dark:text-[#8FAAB3]">
              {report.signals.length} found
            </span>
          </div>

          {report.signals.length === 0 ? (
            <div className="p-4 rounded-xl bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A] text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
              No explicit phishing indicators fired. Absence of flags is never proof of safety—verify sender identity independently before taking action.
            </div>
          ) : (
            <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
              {report.signals.map((sig, i) => (
                <div key={sig.id || i} className="py-3.5 first:pt-1 space-y-1.5">
                  <div className="flex items-start justify-between gap-4">
                    <p className="text-sm font-semibold text-[#172F3A] dark:text-[#EAF6F7]">{sig.title}</p>
                    <span className="font-mono text-xs tabular-nums font-semibold text-[#0E8E85] dark:text-[#16CFC2] whitespace-nowrap shrink-0">
                      +{sig.weight} pts
                    </span>
                  </div>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">{sig.detail}</p>
                  <p className="text-[11px] font-mono text-[#71858D] dark:text-[#69848F]">
                    {sig.evidenceClass.replace(/_/g, ' ')} · {sig.category.replace(/_/g, ' ')} · {sig.confidence} confidence
                  </p>
                </div>
              ))}
            </div>
          )}

          {report.suspiciousPhrases.length > 0 && (
            <div className="pt-3 border-t border-[#E2ECEF] dark:border-[#25414A]">
              <p className="text-xs font-semibold text-[#172F3A] dark:text-[#EAF6F7] mb-1.5">Flagged phrases</p>
              <p className="text-xs font-mono text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
                {report.suspiciousPhrases.join(' · ')}
              </p>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-5">
          <div>
            <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
              Scam DNA Profile
            </h3>
            <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
              Hover or tap info icons to inspect each manipulation signal.
            </p>
          </div>
          <ScamDnaBars dna={report.scamDna} />
          <div className="pt-3 border-t border-[#E2ECEF] dark:border-[#25414A]">
            <ScamDnaRadarChart dna={report.scamDna} isDark={isDark} />
          </div>
        </div>
      </div>

      {/* URL & Sender Analysis */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
            Static URL Analysis (never visited)
          </h3>
          {report.urlAnalysis.length === 0 ? (
            <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">No URLs extracted from this input.</p>
          ) : (
            <div className="space-y-3">
              {report.urlAnalysis.map((u, idx) => (
                <div
                  key={idx}
                  className="p-3.5 rounded-xl bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A] space-y-1.5"
                >
                  <p className="font-mono text-xs break-all text-[#172F3A] dark:text-[#EAF6F7]">{u.normalized}</p>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                    Host: <span className="font-mono">{u.hostname}</span> · Subdomains: {u.subdomainCount}
                  </p>
                  {u.warnings.length > 0 ? (
                    <ul className="list-disc pl-4 text-xs text-[#B27416] dark:text-[#F0B44C] space-y-0.5 pt-1">
                      {u.warnings.map((w, j) => (
                        <li key={j}>{w}</li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                      No structural anomalies detected; verify destination before opening.
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
            Sender &amp; Identity Assessment
          </h3>
          <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
            {report.senderAnalysis.explanation}
          </p>
          <div className="text-xs space-y-1 text-[#586F78] dark:text-[#8FAAB3] pt-1">
            <p>
              Status:{' '}
              <span className="font-mono text-[#172F3A] dark:text-[#EAF6F7]">
                {report.senderAnalysis.authenticityStatus.replace(/_/g, ' ')}
              </span>
            </p>
            {report.senderAnalysis.claimedOrganizations.length > 0 && (
              <p>Claimed entities: {report.senderAnalysis.claimedOrganizations.join(', ')}</p>
            )}
            {report.senderAnalysis.emails.length > 0 && (
              <p className="font-mono">Emails seen: {report.senderAnalysis.emails.join(', ')}</p>
            )}
          </div>
          <div className="pt-3 border-t border-[#E2ECEF] dark:border-[#25414A]">
            <p className="text-xs font-semibold text-[#172F3A] dark:text-[#EAF6F7] mb-1">Masked Content Preview</p>
            <p className="text-xs font-mono text-[#586F78] dark:text-[#8FAAB3] whitespace-pre-wrap break-words max-h-32 overflow-y-auto bg-[#F7FBFC] dark:bg-[#0B1720] p-3 rounded-lg border border-[#E2ECEF] dark:border-[#25414A]">
              {report.contentMasked}
            </p>
          </div>
        </div>
      </div>

      {/* Recommendations & RAG Citations */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
            Recommended Safety Actions
          </h3>
          <ol className="space-y-2.5 text-sm text-[#172F3A] dark:text-[#EAF6F7]">
            {report.recommendations.map((rec, i) => (
              <li key={i} className="flex items-start gap-3 leading-relaxed">
                <span className="font-mono text-xs font-semibold text-[#0E8E85] dark:text-[#16CFC2] bg-[#DDF9F7] dark:bg-[#16CFC2]/15 w-6 h-6 rounded-md flex items-center justify-center shrink-0 mt-0.5">
                  {i + 1}
                </span>
                <span>{rec}</span>
              </li>
            ))}
          </ol>
        </div>

        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
            Retrieved Cybersecurity Sources (RAG)
          </h3>
          {report.ragSources.length === 0 ? (
            <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
              No directly matching passage was retrieved from the local knowledge base. Always verify with official bank channels or cybercrime.gov.in.
            </p>
          ) : (
            <div className="space-y-3">
              {report.ragSources.map((src) => (
                <div
                  key={src.id}
                  className="space-y-1 border-b border-[#E2ECEF] dark:border-[#25414A] last:border-b-0 pb-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-sm font-medium text-[#172F3A] dark:text-[#EAF6F7]">{src.title}</p>
                    {src.url && src.url.startsWith('https://') && (
                      <a
                        href={src.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#0E8E85] dark:text-[#16CFC2] hover:underline shrink-0"
                      >
                        <span>Source</span>
                        <ExternalLink className="w-3 h-3" />
                      </a>
                    )}
                  </div>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">{src.source}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Agent Trace */}
      {report.agentTrace.length > 0 && (
        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
            Agent Execution Trace
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#E2ECEF] dark:border-[#25414A] text-[#586F78] dark:text-[#8FAAB3]">
                  <th className="py-2 pr-4 font-medium">Agent</th>
                  <th className="py-2 pr-4 font-medium">Status</th>
                  <th className="py-2 pr-4 font-medium">Tools Called</th>
                  <th className="py-2 pr-4 font-medium">Summary</th>
                  <th className="py-2 text-right font-medium">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                {report.agentTrace.map((t, i) => (
                  <tr key={i}>
                    <td className="py-2.5 pr-4 font-semibold text-[#172F3A] dark:text-[#EAF6F7] whitespace-nowrap">
                      {t.agentName}
                    </td>
                    <td className="py-2.5 pr-4 capitalize text-[#586F78] dark:text-[#8FAAB3]">{t.status}</td>
                    <td className="py-2.5 pr-4 font-mono text-[#586F78] dark:text-[#8FAAB3]">
                      {t.toolsCalled.length > 0 ? t.toolsCalled.join(', ') : '—'}
                    </td>
                    <td className="py-2.5 pr-4 text-[#586F78] dark:text-[#8FAAB3]">{t.summary}</td>
                    <td className="py-2.5 text-right font-mono tabular-nums text-[#172F3A] dark:text-[#EAF6F7] whitespace-nowrap">
                      {t.executionTimeMs} ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-[11px] text-[#71858D] dark:text-[#69848F] pt-1 font-mono">
            Tools: Gemini {report.toolStatuses.gemini} · Safe Browsing {report.toolStatuses.safeBrowsing} · VirusTotal{' '}
            {report.toolStatuses.virusTotal} · MCP {report.toolStatuses.mcp}
          </p>
        </div>
      )}

      {/* Feedback */}
      <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
        <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
          Was this assessment accurate?
        </h3>
        <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
          Feedback is stored for evaluation only and is not automatically treated as verified threat intelligence.
        </p>
        <div className="flex flex-wrap items-center gap-2">
          {(['correct', 'incorrect', 'uncertain'] as const).map((st) => (
            <button
              key={st}
              type="button"
              disabled={submittingFb}
              onClick={() => handleFeedback(st)}
              className={`px-3.5 py-2 rounded-lg text-xs font-semibold border transition-all capitalize cursor-pointer ${
                feedbackStatus === st
                  ? 'bg-[#102A35] text-white border-[#102A35] dark:bg-[#16CFC2] dark:text-[#0B1720] dark:border-[#16CFC2]'
                  : 'border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2]'
              }`}
            >
              {st}
            </button>
          ))}
          <input
            type="text"
            value={feedbackNote}
            onChange={(e) => setFeedbackNote(e.target.value)}
            placeholder="Optional note..."
            className="flex-1 min-w-[180px] px-3 py-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs text-[#172F3A] dark:text-[#EAF6F7] focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
          />
        </div>
      </div>
    </div>
  );
}
