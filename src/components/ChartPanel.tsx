import { useEffect, useRef } from 'react';
import {
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  Chart,
  DoughnutController,
  Filler,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  RadarController,
  RadialLinearScale,
  Tooltip,
} from 'chart.js';
import type { ScamDnaProfile } from '../types';

Chart.register(
  ArcElement,
  BarController,
  BarElement,
  CategoryScale,
  DoughnutController,
  Filler,
  Legend,
  LinearScale,
  LineController,
  LineElement,
  PointElement,
  RadarController,
  RadialLinearScale,
  Tooltip
);

function getThemeColors(isDark: boolean) {
  return {
    text: isDark ? '#EAF6F7' : '#172F3A',
    muted: isDark ? '#8FAAB3' : '#586F78',
    grid: isDark ? 'rgba(234, 246, 247, 0.08)' : 'rgba(16, 42, 53, 0.07)',
    surface: isDark ? '#132630' : '#FFFFFF',
    aqua: '#16CFC2',
    navy: isDark ? '#16CFC2' : '#102A35',
  };
}

export function RiskDoughnutChart({
  low,
  medium,
  high,
  isDark,
}: {
  low: number;
  medium: number;
  high: number;
  isDark: boolean;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);
  const total = low + medium + high;

  useEffect(() => {
    if (!ref.current || total === 0) return;
    const t = getThemeColors(isDark);
    const chart = new Chart(ref.current, {
      type: 'doughnut',
      data: {
        labels: ['Low Risk', 'Medium Risk', 'High Risk'],
        datasets: [
          {
            data: [low, medium, high],
            backgroundColor: ['#16A879', '#E6A23C', '#E34F64'],
            borderColor: t.surface,
            borderWidth: 3,
            hoverOffset: 5,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '68%',
        animation: { duration: 420, easing: 'easeOutQuart' },
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              color: t.muted,
              usePointStyle: true,
              pointStyle: 'circle',
              padding: 16,
              font: { family: 'DM Sans', size: 12 },
            },
          },
        },
      },
    });
    return () => chart.destroy();
  }, [low, medium, high, isDark, total]);

  if (total === 0) {
    return (
      <div className="h-56 flex items-center justify-center text-sm text-[#586F78] dark:text-[#8FAAB3] text-center px-4">
        No scans recorded yet. Threat distribution appears after your first scan.
      </div>
    );
  }

  return (
    <div className="h-56 relative">
      <canvas ref={ref} aria-label="Risk distribution chart" />
    </div>
  );
}

export function ActivityLineChart({
  labels,
  counts,
  isDark,
}: {
  labels: string[];
  counts: number[];
  isDark: boolean;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (!ref.current || labels.length === 0) return;
    const t = getThemeColors(isDark);
    const chart = new Chart(ref.current, {
      type: 'line',
      data: {
        labels,
        datasets: [
          {
            label: 'Investigations',
            data: counts,
            borderColor: t.aqua,
            backgroundColor: isDark ? 'rgba(22, 207, 194, 0.16)' : 'rgba(22, 207, 194, 0.18)',
            tension: 0.36,
            fill: true,
            borderWidth: 2.5,
            pointRadius: 3.5,
            pointHoverRadius: 5,
            pointBackgroundColor: isDark ? '#132630' : '#FFFFFF',
            pointBorderColor: t.aqua,
            pointBorderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 420, easing: 'easeOutQuart' },
        scales: {
          x: { ticks: { color: t.muted, font: { size: 11 } }, grid: { color: t.grid } },
          y: {
            beginAtZero: true,
            ticks: { color: t.muted, stepSize: 1, precision: 0, font: { size: 11 } },
            grid: { color: t.grid },
          },
        },
        plugins: {
          legend: { display: false },
        },
      },
    });
    return () => chart.destroy();
  }, [labels, counts, isDark]);

  if (labels.length === 0) {
    return (
      <div className="h-56 flex items-center justify-center text-sm text-[#586F78] dark:text-[#8FAAB3] text-center px-4">
        Activity trend appears after your first investigation.
      </div>
    );
  }

  return (
    <div className="h-56 relative">
      <canvas ref={ref} aria-label="Scan activity trend chart" />
    </div>
  );
}

export function ScamDnaRadarChart({
  dna,
  isDark,
}: {
  dna: ScamDnaProfile;
  isDark: boolean;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (!ref.current) return;
    const t = getThemeColors(isDark);
    const chart = new Chart(ref.current, {
      type: 'radar',
      data: {
        labels: [
          'Urgency',
          'Fear',
          'Rewards',
          'Impersonation',
          'Sensitive Info',
          'Financial',
          'Emotional',
          'URLs',
        ],
        datasets: [
          {
            label: 'Scam DNA',
            data: [
              dna.urgencyManipulation,
              dna.fearAndThreats,
              dna.rewardManipulation,
              dna.authorityImpersonation,
              dna.credentialHarvesting,
              dna.financialPressure,
              dna.emotionalManipulation,
              dna.suspiciousLinkUsage,
            ],
            backgroundColor: isDark ? 'rgba(22, 207, 194, 0.22)' : 'rgba(22, 207, 194, 0.2)',
            borderColor: t.aqua,
            pointBackgroundColor: isDark ? '#16CFC2' : '#102A35',
            pointBorderColor: isDark ? '#0B1720' : '#FFFFFF',
            pointBorderWidth: 1.5,
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 720, easing: 'easeOutQuart' },
        scales: {
          r: {
            beginAtZero: true,
            max: 100,
            ticks: { stepSize: 25, display: false },
            grid: { color: t.grid },
            angleLines: { color: t.grid },
            pointLabels: { color: t.muted, font: { size: 11, family: 'DM Sans' } },
          },
        },
        plugins: { legend: { display: false } },
      },
    });
    return () => chart.destroy();
  }, [dna, isDark]);

  return (
    <div className="h-64 relative">
      <canvas ref={ref} aria-label="Scam DNA behavioral radar chart" />
    </div>
  );
}

export function CategoryBarChart({
  labels,
  values,
  isDark,
}: {
  labels: string[];
  values: number[];
  isDark: boolean;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    if (!ref.current || labels.length === 0) return;
    const t = getThemeColors(isDark);
    const chart = new Chart(ref.current, {
      type: 'bar',
      data: {
        labels,
        datasets: [
          {
            label: 'Count',
            data: values,
            backgroundColor: isDark ? '#16CFC2' : '#102A35',
            hoverBackgroundColor: '#16CFC2',
            borderRadius: 6,
            maxBarThickness: 42,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: { duration: 380, easing: 'easeOutQuart' },
        scales: {
          x: { ticks: { color: t.muted, font: { size: 11 } }, grid: { display: false } },
          y: {
            beginAtZero: true,
            ticks: { color: t.muted, precision: 0, font: { size: 11 } },
            grid: { color: t.grid },
          },
        },
        plugins: { legend: { display: false } },
      },
    });
    return () => chart.destroy();
  }, [labels, values, isDark]);

  if (labels.length === 0) {
    return (
      <div className="h-56 flex items-center justify-center text-sm text-[#586F78] dark:text-[#8FAAB3] text-center px-4">
        No pattern data available yet.
      </div>
    );
  }

  return (
    <div className="h-56 relative">
      <canvas ref={ref} aria-label="Threat category bar chart" />
    </div>
  );
}
