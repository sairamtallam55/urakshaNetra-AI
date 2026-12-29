import { useMemo, useState } from 'react';
import { Download, Play } from 'lucide-react';
import { ActivityLineChart, CategoryBarChart, RiskDoughnutChart } from './ChartPanel';
import type { EvaluationResult, InvestigationReport } from '../types';

export function AnalyticsView({
  scans,
  isDark,
  onNotify,
}: {
  scans: InvestigationReport[];
  isDark: boolean;
  onNotify: (msg: string, tone?: 'info' | 'error' | 'success') => void;
}) {
  const [dateFilter, setDateFilter] = useState<'all' | '7d' | '30d'>('all');
  const [evalResult, setEvalResult] = useState<EvaluationResult | null>(null);
  const [evalBusy, setEvalBusy] = useState(false);

  const filtered = useMemo(() => {
    if (dateFilter === 'all') return scans;
    const days = dateFilter === '7d' ? 7 : 30;
    const cutoff = Date.now() - days * 86_400_000;
    return scans.filter((s) => new Date(s.createdAt).getTime() >= cutoff);
  }, [scans, dateFilter]);

  const counts = useMemo(() => {
    let low = 0;
    let medium = 0;
    let high = 0;
    const byType: Record<string, number> = {};
    const byDay: Record<string, number> = {};
    const byRep: Record<string, number> = {};

    for (const s of filtered) {
      if (s.riskLevel === 'Low') low++;
      else if (s.riskLevel === 'Medium') medium++;
      else high++;
      byType[s.inputType] = (byType[s.inputType] ?? 0) + 1;
      const day = s.createdAt.slice(0, 10);
      byDay[day] = (byDay[day] ?? 0) + 1;
      byRep[s.reputationStatus] = (byRep[s.reputationStatus] ?? 0) + 1;
    }

    const sortedDays = Object.keys(byDay).sort();
    return {
      low,
      medium,
      high,
      typeLabels: Object.keys(byType),
      typeValues: Object.values(byType),
      dayLabels: sortedDays,
      dayCounts: sortedDays.map((d) => byDay[d]),
      repEntries: Object.entries(byRep),
    };
  }, [filtered]);

  const runEvaluation = async () => {
    setEvalBusy(true);
    try {
      const res = await fetch('/api/evaluation/run', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Evaluation failed.');
      setEvalResult(data);
      onNotify(
        `Evaluation complete: ${data.metrics.accuracy}% accuracy on ${data.totalCases} labelled cases.`,
        'success'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Evaluation failed.', 'error');
    } finally {
      setEvalBusy(false);
    }
  };

  const exportCsv = () => {
    const csvCell = (value: unknown) => {
      const str = String(value ?? '');
      const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const header = 'scanId,inputType,riskLevel,score,reputationStatus,createdAt\n';
    const rows = filtered
      .map((s) =>
        [s.scanId, s.inputType, s.riskLevel, s.score, s.reputationStatus, s.createdAt].map(csvCell).join(',')
      )
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'surakshanetra-analytics.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6 animate-sn-in">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="font-display text-xl font-bold text-[#172F3A] dark:text-[#EAF6F7]">Security Analytics</h2>
          <p className="text-sm text-[#586F78] dark:text-[#8FAAB3]">
            Derived strictly from real saved investigation records ({filtered.length} shown).
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-1 p-1 rounded-xl bg-[#EFF6F8] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A]">
            {(['all', '7d', '30d'] as const).map((f) => (
              <button
                key={f}
                type="button"
                onClick={() => setDateFilter(f)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors cursor-pointer ${
                  dateFilter === f
                    ? 'bg-[#102A35] text-white dark:bg-[#16CFC2] dark:text-[#0B1720]'
                    : 'text-[#586F78] dark:text-[#8FAAB3] hover:text-[#172F3A] dark:hover:text-[#EAF6F7]'
                }`}
              >
                {f === 'all' ? 'All time' : f === '7d' ? '7 days' : '30 days'}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={exportCsv}
            disabled={filtered.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold border border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#132630] hover:border-[#16CFC2] disabled:opacity-50 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>CSV</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-sm text-[#172F3A] dark:text-[#EAF6F7]">Risk Distribution</h3>
          <RiskDoughnutChart low={counts.low} medium={counts.medium} high={counts.high} isDark={isDark} />
        </div>
        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-sm text-[#172F3A] dark:text-[#EAF6F7]">Scan Activity Trend</h3>
          <ActivityLineChart labels={counts.dayLabels} counts={counts.dayCounts} isDark={isDark} />
        </div>
        <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-3">
          <h3 className="font-display font-semibold text-sm text-[#172F3A] dark:text-[#EAF6F7]">Input Categories</h3>
          <CategoryBarChart labels={counts.typeLabels} values={counts.typeValues} isDark={isDark} />
        </div>
      </div>

      {/* Live Evaluation Suite */}
      <div className="bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] rounded-2xl p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="font-display font-semibold text-base text-[#172F3A] dark:text-[#EAF6F7]">
              Labelled Evaluation Suite (Live Test Run)
            </h3>
            <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-0.5">
              Measures real accuracy, precision, recall, FPR, and FNR on 10 labelled benign and scam cases. No fabricated percentages.
            </p>
          </div>
          <button
            type="button"
            disabled={evalBusy}
            onClick={runEvaluation}
            className="sn-btn-primary inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-xs font-bold disabled:opacity-60 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{evalBusy ? 'Running...' : 'Run Evaluation'}</span>
          </button>
        </div>

        {evalResult && (
          <div className="space-y-4 pt-3 border-t border-[#E2ECEF] dark:border-[#25414A] animate-sn-in">
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
              {[
                ['Accuracy', `${evalResult.metrics.accuracy}%`],
                ['Precision', `${evalResult.metrics.precision}%`],
                ['Recall', `${evalResult.metrics.recall}%`],
                ['False Positive', `${evalResult.metrics.falsePositiveRate}%`],
                ['False Negative', `${evalResult.metrics.falseNegativeRate}%`],
                ['Avg Latency', `${evalResult.metrics.averageLatencyMs} ms`],
              ].map(([label, val]) => (
                <div
                  key={label}
                  className="p-3 rounded-xl bg-[#F7FBFC] dark:bg-[#0B1720] border border-[#E2ECEF] dark:border-[#25414A]"
                >
                  <p className="text-[11px] text-[#586F78] dark:text-[#8FAAB3]">{label}</p>
                  <p className="font-mono text-lg font-bold tabular-nums text-[#172F3A] dark:text-[#EAF6F7] mt-0.5">
                    {val}
                  </p>
                </div>
              ))}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#E2ECEF] dark:border-[#25414A] text-[#586F78] dark:text-[#8FAAB3]">
                    <th className="py-2 pr-4 font-medium">Case</th>
                    <th className="py-2 pr-4 font-medium">Expected</th>
                    <th className="py-2 pr-4 font-medium">Predicted</th>
                    <th className="py-2 pr-4 font-medium text-right">Score</th>
                    <th className="py-2 text-right font-medium">Result</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#E2ECEF] dark:divide-[#25414A]">
                  {evalResult.cases.map((c) => (
                    <tr key={c.id}>
                      <td className="py-2.5 pr-4 text-[#172F3A] dark:text-[#EAF6F7]">{c.category}</td>
                      <td className="py-2.5 pr-4 capitalize text-[#586F78] dark:text-[#8FAAB3]">{c.expected}</td>
                      <td className="py-2.5 pr-4 capitalize text-[#172F3A] dark:text-[#EAF6F7]">{c.predicted}</td>
                      <td className="py-2.5 pr-4 text-right font-mono tabular-nums">{c.score}</td>
                      <td
                        className={`py-2.5 text-right font-semibold ${
                          c.passed ? 'text-[#128A63] dark:text-[#33C997]' : 'text-[#C83249] dark:text-[#F0687C]'
                        }`}
                      >
                        {c.passed ? 'Pass' : 'Fail'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
