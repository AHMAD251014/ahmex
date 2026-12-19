import { jsPDF } from 'jspdf';
import type { SavedReport } from '../types/ahmex.ts';

export function exportReportToPdf(report: Omit<SavedReport, 'id' | 'userId' | 'createdAt'> & { createdAt?: string }) {
  const doc = new jsPDF({ unit: 'pt', format: 'a4' });
  const margin = 44;
  let y = 52;
  const maxWidth = 507;

  const ensureSpace = (needed = 40) => {
    if (y + needed > 780) {
      doc.addPage();
      y = 52;
    }
  };

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.setTextColor(15, 23, 42);
  doc.text('AHMEX — Digital Footprint Security Report', margin, y);
  y += 22;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.setTextColor(71, 85, 105);
  doc.text(`Asset: ${report.assetIdentifier}  |  Type: ${report.reportType.toUpperCase()}  |  Score: ${report.exposureScore}/100`, margin, y);
  y += 14;
  doc.text(`Generated: ${new Date(report.createdAt || Date.now()).toUTCString()}`, margin, y);
  y += 22;

  doc.setDrawColor(203, 213, 225);
  doc.line(margin, y, margin + maxWidth, y);
  y += 18;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('Executive Summary', margin, y);
  y += 16;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  const summaryLines = doc.splitTextToSize(report.summary, maxWidth) as string[];
  doc.text(summaryLines, margin, y);
  y += summaryLines.length * 14 + 16;

  ensureSpace(60);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text(`Findings (${report.findings.length})`, margin, y);
  y += 16;

  if (report.findings.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.text('No significant public exposure findings flagged during this check.', margin, y);
    y += 18;
  } else {
    for (const f of report.findings) {
      ensureSpace(64);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.text(`[${f.severity}] ${f.title} (Confidence: ${f.confidence})`, margin, y);
      y += 13;

      doc.setFont('helvetica', 'normal');
      const evLines = doc.splitTextToSize(`Evidence: ${f.evidence}`, maxWidth) as string[];
      doc.text(evLines, margin, y);
      y += evLines.length * 13;

      const recLines = doc.splitTextToSize(`Action: ${f.recommendation}`, maxWidth) as string[];
      doc.text(recLines, margin, y);
      y += recLines.length * 13 + 10;
    }
  }

  ensureSpace(60);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('Recommended Actions', margin, y);
  y += 16;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  report.recommendations.forEach((rec, idx) => {
    ensureSpace(28);
    const lines = doc.splitTextToSize(`${idx + 1}. ${rec}`, maxWidth) as string[];
    doc.text(lines, margin, y);
    y += lines.length * 13 + 6;
  });

  if (report.sourcesChecked && report.sourcesChecked.length > 0) {
    ensureSpace(60);
    y += 8;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(`Sources Checked (${report.sourcesChecked.length})`, margin, y);
    y += 16;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(51, 65, 85);
    for (const src of report.sourcesChecked) {
      ensureSpace(34);
      const header = `[${src.status}] ${src.provider} (${new Date(src.checkedAt).toISOString()})`;
      const headerLines = doc.splitTextToSize(header, maxWidth) as string[];
      doc.setFont('helvetica', 'bold');
      doc.text(headerLines, margin, y);
      y += headerLines.length * 12;

      doc.setFont('helvetica', 'normal');
      const detail = src.url ? `${src.summary} — ${src.url}` : src.summary;
      const detailLines = doc.splitTextToSize(detail, maxWidth) as string[];
      doc.text(detailLines, margin, y);
      y += detailLines.length * 12 + 6;
    }
  }

  if (report.limitations && report.limitations.length > 0) {
    ensureSpace(50);
    y += 6;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('Investigation Limitations', margin, y);
    y += 14;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    for (const lim of report.limitations) {
      ensureSpace(24);
      const lines = doc.splitTextToSize(`• ${lim}`, maxWidth) as string[];
      doc.text(lines, margin, y);
      y += lines.length * 11 + 4;
    }
  }

  const safeName = report.assetIdentifier.replace(/[^a-z0-9.-]/gi, '_').slice(0, 64);
  doc.save(`ahmex-report-${safeName}.pdf`);
}
