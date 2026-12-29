import React, { useState } from 'react';
import { ExternalLink, Send } from 'lucide-react';
import { LANG_LABELS, UI_COPY } from '../lib/i18n';
import type { AppLanguage, InvestigationReport, RagSource } from '../types';

interface ChatTurn {
  role: 'user' | 'assistant';
  text: string;
  sources?: RagSource[];
  note?: string;
}

export function CopilotView({
  language,
  onLanguageChange,
  attachedReport,
  onClearAttached,
}: {
  language: AppLanguage;
  onLanguageChange: (lang: AppLanguage) => void;
  attachedReport?: InvestigationReport | null;
  onClearAttached?: () => void;
}) {
  const copy = UI_COPY[language];
  const [question, setQuestion] = useState('');
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [busy, setBusy] = useState(false);

  const sendQuestion = async (overrideText?: string) => {
    const q = (overrideText ?? question).trim();
    if (!q || busy) return;
    setQuestion('');
    setTurns((prev) => [...prev, { role: 'user', text: q }]);
    setBusy(true);

    try {
      const res = await fetch('/api/copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: q,
          language,
          reportContext: attachedReport
            ? {
                scanId: attachedReport.scanId,
                riskLevel: attachedReport.riskLevel,
                score: attachedReport.score,
                explanation: attachedReport.explanation,
                suspiciousPhrases: attachedReport.suspiciousPhrases,
              }
            : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Gemini request failed.');
      setTurns((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: data.answer,
          sources: data.sources ?? [],
          note: data.note,
        },
      ]);
    } catch (err) {
      setTurns((prev) => [
        ...prev,
        {
          role: 'assistant',
          text: err instanceof Error ? err.message : 'Unable to reach AI Safety Gemini.',
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  const quickPrompts = [
    'How do I report a UPI fraud in India?',
    'Is it safe to enter my UPI PIN to receive money?',
    'How can I spot a fake Telegram part-time job offer?',
    'What is a digital arrest scam?',
  ];

  return (
    <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-5 animate-sn-in">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-[#E2ECEF] dark:border-[#25414A] pb-4">
        <div>
          <h2 className="font-display text-xl font-bold text-[#172F3A] dark:text-[#EAF6F7]">AI Safety Gemini</h2>
          <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
            Grounded in official I4C, NCRP 1930, CERT-In, and RBI advisories.
          </p>
        </div>
        <div className="flex items-center gap-1 p-1 rounded-xl bg-[#EFF6F8] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A]">
          {(['en', 'te', 'hi'] as AppLanguage[]).map((lang) => (
            <button
              key={lang}
              type="button"
              onClick={() => onLanguageChange(lang)}
              className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                language === lang
                  ? 'bg-[#102A35] text-white dark:bg-[#16CFC2] dark:text-[#0B1720]'
                  : 'text-[#586F78] dark:text-[#8FAAB3]'
              }`}
            >
              {LANG_LABELS[lang].split(' ')[0]}
            </button>
          ))}
        </div>
      </div>

      {attachedReport && (
        <div className="p-3.5 rounded-xl bg-[#DDF9F7]/45 dark:bg-[#16CFC2]/10 border border-[#16CFC2]/35 flex items-center justify-between gap-3 text-xs">
          <span className="text-[#102A35] dark:text-[#EAF6F7] font-medium">
            Attached report: <span className="font-mono">{attachedReport.scanId}</span> · {attachedReport.riskLevel} Risk ({attachedReport.score}/100)
          </span>
          {onClearAttached && (
            <button
              type="button"
              onClick={onClearAttached}
              className="text-[#0E8E85] dark:text-[#16CFC2] font-semibold hover:underline cursor-pointer"
            >
              Remove
            </button>
          )}
        </div>
      )}

      <div className="space-y-4 min-h-[260px] max-h-[460px] overflow-y-auto pr-1">
        {turns.length === 0 ? (
          <div className="space-y-4 py-4">
            <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">{copy.copilotGreeting}</p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {quickPrompts.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => sendQuestion(p)}
                  className="text-left p-3.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs font-medium text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] hover:bg-[#DDF9F7]/40 dark:hover:bg-[#16CFC2]/10 transition-colors cursor-pointer"
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        ) : (
          turns.map((turn, idx) => (
            <div
              key={idx}
              className={`p-4 rounded-xl text-sm leading-relaxed space-y-2 ${
                turn.role === 'user'
                  ? 'bg-[#102A35] text-white dark:bg-[#16CFC2]/20 dark:text-[#EAF6F7] ml-auto max-w-2xl'
                  : 'bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A] text-[#172F3A] dark:text-[#EAF6F7] max-w-3xl'
              }`}
            >
              <p className="whitespace-pre-wrap">{turn.text}</p>
              {turn.note && <p className="text-[11px] text-[#586F78] dark:text-[#8FAAB3]">{turn.note}</p>}
              {turn.sources && turn.sources.length > 0 && (
                <div className="pt-2 border-t border-[#E2ECEF] dark:border-[#25414A] space-y-1">
                  <p className="text-[11px] font-semibold text-[#586F78] dark:text-[#8FAAB3]">Retrieved Sources</p>
                  {turn.sources.map((s) => (
                    <div key={s.id} className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-[#586F78] dark:text-[#8FAAB3]">
                        {s.title} — {s.source}
                      </span>
                      {s.url?.startsWith('https://') && (
                        <a
                          href={s.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 font-semibold text-[#0E8E85] dark:text-[#16CFC2] hover:underline shrink-0"
                        >
                          <span>Open</span>
                          <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
        {busy && <p className="text-xs text-[#0E8E85] dark:text-[#16CFC2] font-medium">Retrieving safety guidance...</p>}
      </div>

      <form
        onSubmit={(e: React.FormEvent) => {
          e.preventDefault();
          sendQuestion();
        }}
        className="flex items-center gap-2 pt-3 border-t border-[#E2ECEF] dark:border-[#25414A]"
      >
        <label htmlFor="copilot-input" className="sr-only">
          Ask AI Safety Gemini
        </label>
        <input
          id="copilot-input"
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder={copy.copilotPlaceholder}
          className="flex-1 px-4 py-2.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
        />
        <button
          type="submit"
          disabled={busy}
          aria-label="Send question"
          className="sn-btn-primary px-4 py-2.5 rounded-xl text-sm font-bold disabled:opacity-60 inline-flex items-center gap-1.5 cursor-pointer"
        >
          <Send className="w-4 h-4" />
          <span>Send</span>
        </button>
      </form>
    </div>
  );
}
