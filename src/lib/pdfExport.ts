import { jsPDF } from 'jspdf';
import type { InvestigationReport } from '../types';

export function exportReportPdf(report: InvestigationReport) {
  const doc = new jsPDF();
  let y = 18;

  const addLine = (text: string, fontSize = 10, bold = false, gap = 6) => {
    doc.setFont('helvetica', bold ? 'bold' : 'normal');
    doc.setFontSize(fontSize);
    const lines = doc.splitTextToSize(text, 178);
    for (const line of lines) {
      if (y > 276) {
        doc.addPage();
        y = 18;
      }
      doc.text(line, 16, y);
      y += gap;
    }
  };

  addLine('SurakshaNetra AI — Investigation Report', 16, true, 8);
  addLine(`Scan ID: ${report.scanId}  |  Type: ${report.inputType}  |  Date: ${new Date(report.createdAt).toLocaleString()}`, 9, false, 6);
  addLine(`Risk Level: ${report.riskLevel}  |  Score: ${report.score}/100  |  Confidence: ${report.confidence}  |  Reputation: ${report.reputationStatus}`, 11, true, 8);

  addLine('Explanation', 12, true, 6);
  addLine(report.explanation, 10, false, 5.5);
  y += 3;

  addLine('Masked Content (PII Redacted)', 12, true, 6);
  addLine(report.contentMasked.slice(0, 1200), 9, false, 5);
  y += 3;

  if (report.signals.length > 0) {
    addLine('Detected Evidence & Signals', 12, true, 6);
    for (const sig of report.signals) {
      addLine(`[${sig.evidenceClass}] ${sig.title} (+${sig.weight} pts, ${sig.confidence}): ${sig.detail}`, 9.5, false, 5);
    }
    y += 3;
  }

  if (report.recommendations.length > 0) {
    addLine('Recommended Next Steps', 12, true, 6);
    report.recommendations.forEach((rec, i) => {
      addLine(`${i + 1}. ${rec}`, 9.5, false, 5);
    });
    y += 3;
  }

  if (report.ragSources.length > 0) {
    addLine('Cited Cybersecurity Sources', 12, true, 6);
    report.ragSources.forEach((src) => {
      addLine(`- ${src.title} (${src.source}) ${src.url}`, 9, false, 4.8);
    });
  }

  addLine('', 8, false, 4);
  addLine('Disclaimer: Absence of detected indicators is not proof of safety. Report financial cyber fraud in India via 1930 or cybercrime.gov.in.', 8, false, 4.5);

  doc.save(`surakshanetra-report-${report.scanId}.pdf`);
}

export function exportReportJson(report: InvestigationReport) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `surakshanetra-report-${report.scanId}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

export async function copyReportText(report: InvestigationReport): Promise<boolean> {
  const text = [
    `SurakshaNetra AI Investigation Report`,
    `Scan ID: ${report.scanId}`,
    `Input Type: ${report.inputType}`,
    `Risk: ${report.riskLevel} (${report.score}/100) · Confidence: ${report.confidence}`,
    `Reputation Status: ${report.reputationStatus}`,
    ``,
    `Summary: ${report.explanation}`,
    ``,
    `Signals (${report.signals.length}):`,
    ...report.signals.map((s) => `- [${s.evidenceClass}] ${s.title} (+${s.weight}): ${s.detail}`),
    ``,
    `Recommended Next Steps:`,
    ...report.recommendations.map((r, i) => `${i + 1}. ${r}`),
  ].join('\n');

  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
