import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  ImageUp,
  Link2,
  Loader2,
  Lock,
  Mail,
  MessageSquareWarning,
  ScanSearch,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { SAMPLE_SCANS, UI_COPY } from '../lib/i18n';
import { ReportView } from './ReportView';
import type { AppLanguage, InputType, InvestigationReport } from '../types';

interface SmartScanCenterProps {
  initialMode?: InputType;
  initialValue?: string;
  language: AppLanguage;
  isDark: boolean;
  userId?: string | null;
  onScanComplete: (report: InvestigationReport) => Promise<void> | void;
  onAskCopilot: (report: InvestigationReport) => void;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}

const SCAN_STAGES = [
  { id: 'static', label: 'Static parsing' },
  { id: 'agents', label: 'AI agent review' },
  { id: 'mcp', label: 'MCP threat checks' },
  { id: 'report', label: 'Risk scoring' },
];

export function SmartScanCenter({
  initialMode = 'message',
  initialValue = '',
  language,
  isDark,
  userId,
  onScanComplete,
  onAskCopilot,
  onNotify,
}: SmartScanCenterProps) {
  const [mode, setMode] = useState<InputType>(initialMode);
  const [textInput, setTextInput] = useState(initialMode === 'url' ? '' : initialValue);
  const [urlInput, setUrlInput] = useState(initialMode === 'url' ? initialValue : '');
  const [imagePreview, setImagePreview] = useState<string | null>(null);
  const [imageMime, setImageMime] = useState<'image/png' | 'image/jpeg'>('image/png');
  const [extractedText, setExtractedText] = useState('');
  const [running, setRunning] = useState(false);
  const [activeStageIdx, setActiveStageIdx] = useState(0);
  const [progressStage, setProgressStage] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<InvestigationReport | null>(null);

  const copy = UI_COPY[language];

  useEffect(() => {
    setMode(initialMode);
  }, [initialMode]);

  useEffect(() => {
    if (!initialValue) return;
    if (initialMode === 'url') {
      setUrlInput(initialValue);
    } else {
      setTextInput(initialValue);
    }
  }, [initialMode, initialValue]);

  useEffect(() => {
    if (!running) {
      setActiveStageIdx(0);
      return;
    }
    const timer = window.setInterval(() => {
      setActiveStageIdx((prev) => (prev < SCAN_STAGES.length - 1 ? prev + 1 : prev));
    }, 950);
    return () => window.clearInterval(timer);
  }, [running]);

  const handleAnalyzeText = async () => {
    setErrorMsg(null);
    const payloadText =
      mode === 'url' ? urlInput.trim() : mode === 'screenshot' ? extractedText.trim() : textInput.trim();
    if (payloadText.length < 3) {
      setErrorMsg(
        mode === 'url'
          ? 'Please enter a valid http:// or https:// URL.'
          : 'Please paste or enter content to investigate.'
      );
      return;
    }

    setRunning(true);
    setActiveStageIdx(0);
    setProgressStage(
      mode === 'url'
        ? 'Parsing URL statically and querying MCP reputation tools...'
        : 'Running Text, URL, Sender, Safety Advisor, and Review agents...'
    );

    try {
      const endpoint = mode === 'url' ? '/api/scan/url' : '/api/scan';
      const body =
        mode === 'url'
          ? { url: payloadText, language }
          : { inputType: mode, content: payloadText, language };

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Investigation failed.');
      }
      setReport(data);
      await onScanComplete(data);
      onNotify(`Investigation complete: ${data.riskLevel} Risk (${data.score}/100).`, 'success');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Investigation failed.');
    } finally {
      setRunning(false);
      setProgressStage('');
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setErrorMsg(null);
    const file = e.target.files?.[0];
    if (!file) return;
    if (!['image/png', 'image/jpeg', 'image/jpg'].includes(file.type)) {
      setErrorMsg('Only PNG, JPG, and JPEG images are accepted.');
      return;
    }
    if (file.size > 6 * 1024 * 1024) {
      setErrorMsg('Image must be 6 MB or smaller.');
      return;
    }
    setImageMime(file.type === 'image/png' ? 'image/png' : 'image/jpeg');
    const reader = new FileReader();
    reader.onload = () => {
      setImagePreview(String(reader.result));
      setExtractedText('');
      setReport(null);
    };
    reader.readAsDataURL(file);
  };

  const handleExtractOcr = async () => {
    if (!imagePreview) {
      setErrorMsg('Upload a screenshot image first.');
      return;
    }
    setErrorMsg(null);
    setRunning(true);
    setActiveStageIdx(0);
    setProgressStage('Extracting text from screenshot using Gemini Vision OCR...');
    try {
      const res = await fetch('/api/scan/screenshot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          imageBase64: imagePreview,
          mimeType: imageMime,
          language,
          analyzeImmediately: false,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Screenshot extraction failed.');
      }
      setExtractedText(data.extractedText || '');
      if (!data.extractedText) {
        onNotify('No readable text detected in the uploaded image.', 'info');
      } else {
        onNotify('Text extracted. Review it below and click Run Investigation.', 'success');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Screenshot OCR failed.');
    } finally {
      setRunning(false);
      setProgressStage('');
    }
  };

  const modes: Array<{ id: InputType; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'message', label: 'Message', icon: MessageSquareWarning },
    { id: 'email', label: 'Email', icon: Mail },
    { id: 'url', label: 'URL', icon: Link2 },
    { id: 'screenshot', label: 'Screenshot', icon: ImageUp },
  ];

  return (
    <div className="space-y-6">
      <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 sm:p-7 space-y-6 shadow-xs relative overflow-hidden">
        {running && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-x-0 top-0 h-1 bg-[#EFF6F8] dark:bg-[#19313E] overflow-hidden"
          >
            <div className="h-full w-1/3 bg-[#16CFC2] animate-sn-skeleton" />
          </div>
        )}

        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <h2 className="font-display text-xl sm:text-2xl font-bold text-[#172F3A] dark:text-[#EAF6F7] tracking-tight">
                Smart Scan Center
              </h2>
            </div>
            <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-[#0E8E85] dark:text-[#16CFC2] shrink-0" />
              <span>URLs are inspected strictly as static text and are never visited or crawled.</span>
            </p>
          </div>

          <div className="grid grid-cols-2 sm:flex sm:items-center gap-1 p-1 rounded-xl bg-[#EFF6F8] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A]">
            {modes.map((m) => {
              const Icon = m.icon;
              const active = mode === m.id;
              return (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => {
                    setMode(m.id);
                    setErrorMsg(null);
                  }}
                  className={`inline-flex items-center justify-center sm:justify-start gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold transition-all whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-[#102A35] text-[#FFFFFF] dark:bg-[#16CFC2] dark:text-[#0B1720] shadow-xs'
                      : 'text-[#586F78] dark:text-[#8FAAB3] hover:text-[#172F3A] dark:hover:text-[#EAF6F7]'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{m.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {(mode === 'message' || mode === 'email') && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-medium text-[#586F78] dark:text-[#8FAAB3]">Try sample:</span>
                {SAMPLE_SCANS.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => {
                      setMode(s.type);
                      setTextInput(s.text);
                      setReport(null);
                      setErrorMsg(null);
                    }}
                    className="px-2.5 py-1 text-xs font-medium rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] hover:border-[#16CFC2] hover:bg-[#DDF9F7]/50 dark:hover:bg-[#16CFC2]/10 transition-colors cursor-pointer"
                  >
                    {s.label}
                  </button>
                ))}
              </div>
              <span className="font-mono text-xs tabular-nums text-[#586F78] dark:text-[#8FAAB3]">
                {textInput.length}/8000
              </span>
            </div>
            <label htmlFor="scan-textarea" className="sr-only">
              Suspicious message or email content
            </label>
            <textarea
              id="scan-textarea"
              rows={7}
              maxLength={8000}
              value={textInput}
              onChange={(e) => setTextInput(e.target.value)}
              placeholder={
                mode === 'email'
                  ? 'Paste the full email text including sender address, subject line, and any links...'
                  : 'Paste a suspicious SMS, WhatsApp, or Telegram message to analyze for scam indicators...'
              }
              className="w-full p-4 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-[15px] leading-relaxed text-[#172F3A] dark:text-[#EAF6F7] placeholder:text-[#71858D] dark:placeholder:text-[#69848F] focus:outline-none focus:ring-2 focus:ring-[#16CFC2] focus:border-[#16CFC2] transition-shadow"
            />
          </div>
        )}

        {mode === 'url' && (
          <div className="space-y-3">
            <label htmlFor="scan-url" className="block text-xs font-semibold text-[#172F3A] dark:text-[#EAF6F7]">
              Paste suspicious URL to inspect statically (http:// or https://)
            </label>
            <div className="relative">
              <Link2 className="w-4 h-4 text-[#0E8E85] dark:text-[#16CFC2] absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="scan-url"
                type="url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="https://example-verification-portal.xyz/login"
                className="w-full pl-11 pr-4 py-4 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-sm sm:text-base font-mono text-[#172F3A] dark:text-[#EAF6F7] placeholder:text-[#71858D] dark:placeholder:text-[#69848F] focus:outline-none focus:ring-2 focus:ring-[#16CFC2] focus:border-[#16CFC2] transition-shadow"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="text-[#586F78] dark:text-[#8FAAB3] font-medium">Samples:</span>
              <button
                type="button"
                onClick={() => {
                  setUrlInput('http://sbi.login.verify.account.example.xyz/kyc?redirect=1');
                  setErrorMsg(null);
                }}
                className="px-2.5 py-1 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] hover:border-[#16CFC2] hover:bg-[#DDF9F7]/50 dark:hover:bg-[#16CFC2]/10 font-mono transition-colors cursor-pointer"
              >
                Lookalike Subdomain URL
              </button>
              <button
                type="button"
                onClick={() => {
                  setUrlInput('https://cybercrime.gov.in');
                  setErrorMsg(null);
                }}
                className="px-2.5 py-1 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] hover:border-[#16CFC2] hover:bg-[#DDF9F7]/50 dark:hover:bg-[#16CFC2]/10 font-mono transition-colors cursor-pointer"
              >
                Official Portal URL
              </button>
            </div>
          </div>
        )}

        {mode === 'screenshot' && (
          <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center gap-3">
              <label className="inline-flex items-center justify-center gap-2 px-5 py-3 rounded-xl border border-dashed border-[#16CFC2] bg-[#DDF9F7]/40 dark:bg-[#16CFC2]/10 text-[#102A35] dark:text-[#EAF6F7] text-sm font-semibold cursor-pointer hover:bg-[#DDF9F7]/70 dark:hover:bg-[#16CFC2]/15 transition-colors">
                <ImageUp className="w-4 h-4 text-[#0E8E85] dark:text-[#16CFC2]" />
                <span>Upload PNG / JPG screenshot</span>
                <input
                  type="file"
                  accept="image/png,image/jpeg,image/jpg"
                  onChange={handleFileChange}
                  className="sr-only"
                />
              </label>
              {imagePreview && (
                <button
                  type="button"
                  disabled={running}
                  onClick={handleExtractOcr}
                  className="sn-btn-navy px-4 py-3 rounded-xl text-sm font-semibold disabled:opacity-60 cursor-pointer"
                >
                  Extract Text (OCR)
                </button>
              )}
            </div>
            {imagePreview && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 animate-sn-in">
                <div className="rounded-xl overflow-hidden border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] p-3">
                  <img
                    src={imagePreview}
                    alt="Uploaded screenshot preview"
                    className="max-h-64 mx-auto object-contain rounded-lg"
                  />
                </div>
                <div className="space-y-2">
                  <label htmlFor="ocr-text" className="block text-xs font-semibold text-[#172F3A] dark:text-[#EAF6F7]">
                    Extracted Content (review before running investigation)
                  </label>
                  <textarea
                    id="ocr-text"
                    rows={8}
                    value={extractedText}
                    onChange={(e) => setExtractedText(e.target.value)}
                    placeholder="Extracted text appears here after OCR. You can also paste or refine text manually."
                    className="w-full p-3.5 rounded-xl border border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC] dark:bg-[#0B1720] text-xs font-mono text-[#172F3A] dark:text-[#EAF6F7] focus:outline-none focus:ring-2 focus:ring-[#16CFC2]"
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {errorMsg && (
          <div
            role="alert"
            className="p-3.5 rounded-xl bg-[#E34F64]/10 border border-[#E34F64]/30 text-sm text-[#B8283E] dark:text-[#F47B8E] animate-sn-in"
          >
            {errorMsg}
          </div>
        )}

        {running && (
          <div className="rounded-xl border border-[#16CFC2]/40 bg-[#DDF9F7]/40 dark:bg-[#0E2630] p-4 space-y-3 animate-sn-in">
            <div className="flex items-center gap-2.5 text-sm font-semibold text-[#102A35] dark:text-[#EAF6F7]">
              <Loader2 className="w-4 h-4 text-[#0E8E85] dark:text-[#16CFC2] animate-spin shrink-0" />
              <span>{progressStage || 'Investigating submitted content...'}</span>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {SCAN_STAGES.map((st, idx) => {
                const done = idx < activeStageIdx;
                const current = idx === activeStageIdx;
                return (
                  <div
                    key={st.id}
                    className={`flex items-center gap-1.5 text-xs font-medium px-2.5 py-1.5 rounded-lg border transition-colors ${
                      done
                        ? 'border-[#16A879]/40 bg-[#16A879]/10 text-[#128A63] dark:text-[#33C997]'
                        : current
                          ? 'border-[#16CFC2]/50 bg-white dark:bg-[#132630] text-[#102A35] dark:text-[#16CFC2]'
                          : 'border-[#E2ECEF] dark:border-[#25414A] text-[#71858D] dark:text-[#69848F]'
                    }`}
                  >
                    {done ? (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    ) : (
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          current ? 'bg-[#16CFC2] animate-pulse' : 'bg-[#CBD8DC] dark:bg-[#2E4B55]'
                        }`}
                      />
                    )}
                    <span className="truncate">{st.label}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[#E2ECEF] dark:border-[#25414A]">
          <div className="flex items-center gap-3">
            <button
              type="button"
              disabled={running}
              onClick={() => {
                setTextInput('');
                setUrlInput('');
                setImagePreview(null);
                setExtractedText('');
                setReport(null);
                setErrorMsg(null);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium text-[#586F78] dark:text-[#8FAAB3] hover:text-[#172F3A] dark:hover:text-[#EAF6F7] hover:bg-[#EFF6F8] dark:hover:bg-[#19313E] transition-colors cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear</span>
            </button>
            <span className="hidden sm:inline-flex items-center gap-1 text-xs text-[#586F78] dark:text-[#8FAAB3]">
              <ShieldCheck className="w-3.5 h-3.5 text-[#16A879]" />
              <span>PII masked before storage</span>
            </span>
          </div>

          <button
            type="button"
            disabled={running}
            onClick={handleAnalyzeText}
            className="sn-btn-primary inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm font-bold disabled:opacity-60 cursor-pointer"
          >
            {running ? <Loader2 className="w-4 h-4 animate-spin" /> : <ScanSearch className="w-4 h-4" />}
            <span>{running ? 'Investigating...' : copy.analyzeBtn}</span>
          </button>
        </div>
      </div>

      {/* Loading skeleton while backend agents execute */}
      {running && (
        <div className="space-y-4 animate-sn-in" aria-label="Loading investigation report">
          <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-4">
              <div className="space-y-2.5 flex-1">
                <div className="h-3 w-40 rounded bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
                <div className="h-7 w-56 rounded bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
                <div className="h-3 w-72 max-w-full rounded bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
              </div>
              <div className="h-12 w-24 rounded-xl bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse hidden sm:block" />
            </div>
            <div className="h-2.5 w-full rounded-full bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-7 bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
              <div className="h-4 w-36 rounded bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
              <div className="h-14 w-full rounded-xl bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
              <div className="h-14 w-full rounded-xl bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
            </div>
            <div className="lg:col-span-5 bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
              <div className="h-4 w-32 rounded bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
              {[1, 2, 3, 4].map((row) => (
                <div key={row} className="space-y-1.5">
                  <div className="h-3 w-28 rounded bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
                  <div className="h-2 w-full rounded-full bg-[#EFF6F8] dark:bg-[#1B3340] animate-pulse" />
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {!running && report && (
        <ReportView
          report={report}
          isDark={isDark}
          userId={userId}
          onAskCopilot={onAskCopilot}
          onNotify={onNotify}
        />
      )}
    </div>
  );
}
