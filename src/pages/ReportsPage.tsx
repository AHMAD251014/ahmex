import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronUp, Download, FileText, Lock, RefreshCw, Trash2 } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';
import { SeverityLabel } from '../components/SeverityText.tsx';
import { useAuth } from '../context/AuthContext.tsx';
import { useToast } from '../context/ToastContext.tsx';
import { exportReportToPdf } from '../utils/pdfExport.ts';
import { parseApiResponse } from '../utils/safeApi.ts';
import type { SavedReport } from '../types/ahmex.ts';

import { EvidenceLedgerCard } from '../components/EvidenceLedgerCard.tsx';

const REPORT_TYPE_LABEL: Record<SavedReport['reportType'], string> = {
  domain: 'DOMAIN',
  ip: 'IP ADDRESS',
  url: 'URL',
  username: 'USERNAME',
  privacy: 'PRIVACY',
  email: 'EMAIL',
  email_checklist: 'EMAIL POSTURE',
};

export default function ReportsPage() {
  const { isAuthenticated, isDemo, authChecked, authFetch } = useAuth();
  const { showToast } = useToast();
  const [reports, setReports] = useState<SavedReport[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const loadReports = useCallback(async () => {
    if (!isAuthenticated || isDemo) return;
    setLoading(true);
    setError(null);
    try {
      const res = await authFetch('/api/reports');
      const parsed = await parseApiResponse<{ reports?: SavedReport[] }>(res, 'Unable to load saved reports.');
      if (!parsed.ok) {
        setError(parsed.error);
        return;
      }
      setReports(parsed.data.reports ?? []);
    } catch {
      setError('Network error loading saved reports.');
    } finally {
      setLoading(false);
    }
  }, [isAuthenticated, isDemo, authFetch]);

  useEffect(() => {
    if (authChecked && isAuthenticated && !isDemo) {
      void loadReports();
    }
  }, [authChecked, isAuthenticated, isDemo, loadReports]);

  const handleDelete = async (id: string) => {
    try {
      const res = await authFetch(`/api/reports/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (res.ok) {
        setReports((prev) => prev.filter((r) => r.id !== id));
        setConfirmDeleteId(null);
        if (expandedId === id) setExpandedId(null);
        showToast('Report deleted.', 'success');
      } else {
        showToast('Unable to delete report.', 'error');
      }
    } catch {
      showToast('Network error deleting report.', 'error');
    }
  };

  return (
    <AppShell
      title="Saved Security Reports"
      subtitle="Export and manage your saved Digital Footprint assessments"
      breadcrumbs={[{ label: 'Dashboard', to: '/dashboard' }, { label: 'Saved Reports' }]}
    >
      {!authChecked ? (
        <div className="space-y-3">
          {[1, 2].map((i) => (
            <div key={i} className="h-24 rounded-xl bg-slate-800/40 animate-pulse" />
          ))}
        </div>
      ) : !isAuthenticated ? (
        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-8 text-center max-w-lg mx-auto space-y-4">
          <Lock className="w-8 h-8 text-[#3B82F6] mx-auto" />
          <h2 className="font-display text-lg font-semibold">Sign in required for Saved Reports</h2>
          <p className="text-sm text-[#94A3B8]">
            Assessment reports are private to your account. Sign in or create a personal account to save and export PDF
            security reports. Demo Workspace is read-only and does not store private reports.
          </p>
          <div className="flex items-center justify-center gap-3">
            <Link
              to="/login?next=/reports"
              className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
            >
              Sign In
            </Link>
            <Link
              to="/footprint"
              className="px-4 py-2 rounded-lg border border-slate-700 text-xs text-[#F8FAFC] hover:border-slate-500"
            >
              Run Assessment
            </Link>
          </div>
        </div>
      ) : isDemo ? (
        <div className="rounded-xl border border-amber-500/30 bg-[#111C2E] p-8 text-center max-w-lg mx-auto space-y-4">
          <Lock className="w-8 h-8 text-amber-400 mx-auto" />
          <h2 className="font-display text-lg font-semibold">Demo Mode — Read-Only Reports</h2>
          <p className="text-sm text-[#94A3B8]">
            The shared Demo Workspace cannot read, save, or delete private security reports. Create a personal account to
            persist footprint assessments and export saved PDF reports.
          </p>
          <div className="flex flex-wrap items-center justify-center gap-3">
            <Link
              to="/register?next=/reports"
              className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
            >
              Create Account
            </Link>
            <Link
              to="/footprint"
              className="px-4 py-2 rounded-lg border border-slate-700 text-xs text-[#F8FAFC] hover:border-slate-500"
            >
              Explore Footprint Tools
            </Link>
          </div>
        </div>
      ) : loading ? (
        <div className="space-y-3">
          {[1, 2].map((i) => (
            <div key={i} className="h-24 rounded-xl bg-slate-800/40 animate-pulse" />
          ))}
        </div>
      ) : error ? (
        <div className="rounded-xl border border-red-500/40 bg-[#111C2E] p-8 text-center space-y-3">
          <p className="text-sm text-[#EF4444]">{error}</p>
          <button
            type="button"
            onClick={loadReports}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Retry
          </button>
        </div>
      ) : reports.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-8 text-center space-y-3">
          <FileText className="w-8 h-8 text-[#94A3B8] mx-auto" />
          <h2 className="font-display text-base font-semibold">No saved reports yet</h2>
          <p className="text-xs text-[#94A3B8]">
            Run a domain, IP, username, email posture, or privacy assessment in Digital Footprint Intelligence and click
            Save Report.
          </p>
          <Link
            to="/footprint"
            className="inline-block px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white"
          >
            Go to Digital Footprint
          </Link>
        </div>
      ) : (
        <div className="space-y-4">
          {reports.map((rep) => {
            const isExpanded = expandedId === rep.id;
            return (
              <div
                key={rep.id}
                className="rounded-xl border border-slate-800 bg-[#111C2E] p-5 space-y-4"
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-[#22D3EE]">
                      <span>{REPORT_TYPE_LABEL[rep.reportType] ?? rep.reportType.toUpperCase()}</span>
                      <span>·</span>
                      <span className="font-mono tabular-nums">Score: {rep.exposureScore}/100</span>
                      <span>·</span>
                      <span className="text-[#94A3B8] tabular-nums">
                        {new Date(rep.createdAt).toLocaleString()}
                      </span>
                    </div>
                    <h2 className="font-display text-base font-semibold text-[#F8FAFC] break-all">
                      {rep.assetIdentifier}
                    </h2>
                    <p className="text-xs text-[#94A3B8]">{rep.summary}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setExpandedId(isExpanded ? null : rep.id)}
                      className="inline-flex items-center gap-1 px-3 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500"
                    >
                      Details
                      {isExpanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>
                    <button
                      type="button"
                      onClick={() => exportReportToPdf(rep)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500"
                    >
                      <Download className="w-3.5 h-3.5" />
                      PDF
                    </button>
                    {confirmDeleteId === rep.id ? (
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => handleDelete(rep.id)}
                          className="px-3 py-2 rounded-lg bg-[#EF4444] text-xs font-medium text-white"
                        >
                          Confirm
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="px-2.5 py-2 rounded-lg border border-slate-700 text-xs text-[#94A3B8]"
                        >
                          Cancel
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(rep.id)}
                        aria-label={`Delete report for ${rep.assetIdentifier}`}
                        className="p-2 rounded-lg border border-slate-700 text-[#94A3B8] hover:text-[#EF4444] hover:border-red-500/40"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    )}
                  </div>
                </div>

                {isExpanded && (
                  <div className="rounded-lg border border-slate-800 bg-[#0D1525] p-4 space-y-4 text-xs">
                    <div>
                      <p className="font-semibold text-[#F8FAFC] mb-2">
                        Findings ({rep.findings.length})
                      </p>
                      {rep.findings.length === 0 ? (
                        <p className="text-[#94A3B8]">No findings recorded in this report.</p>
                      ) : (
                        <div className="space-y-2.5 divide-y divide-slate-800/80">
                          {rep.findings.map((f, idx) => (
                            <div key={idx} className="pt-2.5 first:pt-0 space-y-0.5">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-medium text-[#F8FAFC]">{f.title}</span>
                                <span className="flex items-center gap-2">
                                  <span className="text-slate-400">Confidence: {f.confidence}</span>
                                  <span className="text-slate-600">·</span>
                                  <SeverityLabel severity={f.severity} />
                                </span>
                              </div>
                              <p className="font-mono text-[#22D3EE] break-all">{f.evidence}</p>
                              <p className="text-[#94A3B8]">{f.recommendation}</p>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                    {rep.recommendations.length > 0 && (
                      <div className="border-t border-slate-800/80 pt-3">
                        <p className="font-semibold text-[#F8FAFC] mb-1.5">Recommendations</p>
                        <ul className="space-y-1 text-[#94A3B8]">
                          {rep.recommendations.map((rec, idx) => (
                            <li key={idx}>• {rec}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                    {rep.sourcesChecked && rep.sourcesChecked.length > 0 && (
                      <div className="border-t border-slate-800/80 pt-3">
                        <EvidenceLedgerCard
                          sourcesChecked={rep.sourcesChecked}
                          limitations={rep.limitations ?? []}
                        />
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </AppShell>
  );
}
