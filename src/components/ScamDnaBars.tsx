import { useEffect, useState } from 'react';
import { Info } from 'lucide-react';
import type { ScamDnaProfile } from '../types';
import { AnimatedCounter } from './MotionPrimitives';

interface DnaItem {
  key: keyof ScamDnaProfile;
  label: string;
  tooltip: string;
}

const DNA_INDICATORS: DnaItem[] = [
  {
    key: 'urgencyManipulation',
    label: 'Urgency',
    tooltip: 'Time-pressure phrases such as "act within 2 hours" or "final warning" designed to rush judgment.',
  },
  {
    key: 'fearAndThreats',
    label: 'Fear-based language',
    tooltip: 'Threats of account suspension, legal action, digital arrest, or financial loss to provoke panic.',
  },
  {
    key: 'rewardManipulation',
    label: 'Fake rewards',
    tooltip: 'Unsolicited prize, lottery, cashback, or guaranteed high-return job offers used as bait.',
  },
  {
    key: 'suspiciousLinkUsage',
    label: 'Suspicious URL patterns',
    tooltip: 'Lookalike subdomains, raw IP addresses, punycode, shorteners, or high-risk TLDs inspected statically.',
  },
  {
    key: 'authorityImpersonation',
    label: 'Impersonation indicators',
    tooltip: 'Unverified claims of representing banks, KYC desks, government agencies, or telecom operators.',
  },
  {
    key: 'credentialHarvesting',
    label: 'Sensitive information requests',
    tooltip: 'Requests for OTPs, UPI PINs, CVV, card details, passwords, or remote-access app installation.',
  },
  {
    key: 'financialPressure',
    label: 'Financial pressure',
    tooltip: 'Instructions to transfer funds, pay release fees, or approve unexpected collect requests.',
  },
  {
    key: 'emotionalManipulation',
    label: 'Emotional manipulation',
    tooltip: 'Social engineering leveraging trust, family emergencies, sympathy, or guilt.',
  },
];

function toneForScore(score: number) {
  if (score >= 65) {
    return {
      bar: 'bg-[#E34F64]',
      glow: '0 0 14px rgba(227, 79, 100, 0.35)',
      text: 'text-[#C83249] dark:text-[#F0687C]',
      label: 'High',
    };
  }
  if (score >= 30) {
    return {
      bar: 'bg-[#E6A23C]',
      glow: '0 0 14px rgba(230, 162, 60, 0.3)',
      text: 'text-[#B27416] dark:text-[#F0B44C]',
      label: 'Moderate',
    };
  }
  return {
    bar: 'bg-[#16CFC2]',
    glow: score > 0 ? '0 0 12px rgba(22, 207, 194, 0.34)' : 'none',
    text: 'text-[#0E8E85] dark:text-[#16CFC2]',
    label: score > 0 ? 'Low' : 'None',
  };
}

export function ScamDnaBars({
  dna,
  title,
  subtitle,
  compact = false,
}: {
  dna: ScamDnaProfile | null;
  title?: string;
  subtitle?: string;
  compact?: boolean;
}) {
  const [mounted, setMounted] = useState(false);
  const [activeTip, setActiveTip] = useState<string | null>(null);

  useEffect(() => {
    const raf = requestAnimationFrame(() => setMounted(true));
    return () => cancelAnimationFrame(raf);
  }, [dna]);

  const items = compact ? DNA_INDICATORS.slice(0, 6) : DNA_INDICATORS;

  if (!dna) {
    return (
      <div className="py-8 text-center space-y-2">
        <p className="text-sm font-medium text-[#172F3A] dark:text-[#EAF6F7]">No Scam DNA data yet</p>
        <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] max-w-sm mx-auto">
          Run your first URL or message scan to calculate real manipulation signal averages across your investigations.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {(title || subtitle) && (
        <div className="space-y-1">
          {title && <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">{title}</h3>}
          {subtitle && <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">{subtitle}</p>}
        </div>
      )}

      <div className="space-y-3.5">
        {items.map((item, idx) => {
          const rawScore = Number(dna[item.key] ?? 0);
          const score = Math.max(0, Math.min(100, Math.round(rawScore)));
          const tone = toneForScore(score);
          const isTipOpen = activeTip === item.key;

          return (
            <div key={item.key} className="space-y-1.5 relative">
              <div className="flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span className="font-medium text-[#172F3A] dark:text-[#EAF6F7] truncate">{item.label}</span>
                  <button
                    type="button"
                    aria-label={`Explain ${item.label}`}
                    aria-expanded={isTipOpen}
                    onMouseEnter={() => setActiveTip(item.key)}
                    onMouseLeave={() => setActiveTip((prev) => (prev === item.key ? null : prev))}
                    onFocus={() => setActiveTip(item.key)}
                    onBlur={() => setActiveTip((prev) => (prev === item.key ? null : prev))}
                    onClick={() => setActiveTip((prev) => (prev === item.key ? null : item.key))}
                    className="text-[#71858D] dark:text-[#8FAAB3] hover:text-[#16CFC2] transition-colors shrink-0 focus:outline-none focus-visible:ring-2 focus-visible:ring-[#16CFC2] rounded-full"
                  >
                    <Info className="w-3.5 h-3.5" />
                  </button>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span className={`text-[11px] font-medium ${tone.text}`}>{tone.label}</span>
                  <AnimatedCounter
                    value={score}
                    suffix="%"
                    className="font-mono font-semibold text-[#172F3A] dark:text-[#EAF6F7] w-9 text-right"
                  />
                </div>
              </div>

              <div
                className="h-2 rounded-full bg-[#EFF6F8] dark:bg-[#19313E] overflow-hidden"
                role="progressbar"
                aria-label={`${item.label} indicator`}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={score}
              >
                <div
                  className={`h-full rounded-full origin-left ${tone.bar}`}
                  style={{
                    transform: `scaleX(${mounted ? Math.max(score / 100, score > 0 ? 0.025 : 0) : 0})`,
                    transition: `transform 620ms cubic-bezier(0.16, 1, 0.3, 1) ${idx * 45}ms`,
                    boxShadow: tone.glow,
                  }}
                />
              </div>

              {isTipOpen && (
                <div
                  role="tooltip"
                  className="z-20 mt-1 p-2.5 rounded-lg bg-[#102A35] text-[#EAF6F7] border border-[#25414A] text-[11px] leading-relaxed shadow-lg animate-sn-in"
                >
                  {item.tooltip}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
