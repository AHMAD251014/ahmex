import { Link } from 'react-router-dom';
import { ArrowLeft, Compass, Fingerprint, Globe, GraduationCap, LayoutDashboard } from 'lucide-react';
import { AppShell } from '../components/AppShell.tsx';

export default function NotFoundPage() {
  return (
    <AppShell
      title="Page Not Found"
      subtitle="The requested route does not exist in AHMEX."
      breadcrumbs={[{ label: 'Home', to: '/' }, { label: '404 Not Found' }]}
    >
      <div className="max-w-2xl mx-auto my-8 rounded-xl border border-slate-800 bg-[#0D1525] p-6 sm:p-8 text-center">
        <div className="w-12 h-12 rounded-xl border border-[#3B82F6]/30 bg-[#3B82F6]/10 text-[#22D3EE] flex items-center justify-center mx-auto mb-4">
          <Compass className="w-6 h-6" />
        </div>
        <p className="font-mono text-xs text-[#22D3EE] mb-2">HTTP 404</p>
        <h2 className="font-display text-2xl font-bold text-[#F8FAFC] mb-2">Route Not Found</h2>
        <p className="text-sm text-[#94A3B8] max-w-md mx-auto mb-6">
          This URL does not match any active AHMEX workspace module. Use one of the verified destinations below to continue.
        </p>

        <div className="flex flex-wrap items-center justify-center gap-3 mb-7">
          <Link
            to="/dashboard"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#3B82F6] text-xs font-medium text-white hover:bg-blue-500 transition-colors"
          >
            <LayoutDashboard className="w-4 h-4" />
            Open Dashboard
          </Link>
          <Link
            to="/"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-700 text-xs font-medium text-[#F8FAFC] hover:border-slate-500 transition-colors"
          >
            <ArrowLeft className="w-4 h-4" />
            Return Home
          </Link>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-left border-t border-slate-800 pt-5">
          <Link
            to="/threatmap"
            className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 hover:border-slate-600 transition-colors"
          >
            <Globe className="w-4 h-4 text-[#22D3EE] mb-1.5" />
            <p className="text-xs font-semibold text-[#F8FAFC]">Global ThreatMap</p>
            <p className="text-[11px] text-[#94A3B8] mt-0.5">Interactive threat feed & map</p>
          </Link>
          <Link
            to="/footprint"
            className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 hover:border-slate-600 transition-colors"
          >
            <Fingerprint className="w-4 h-4 text-[#3B82F6] mb-1.5" />
            <p className="text-xs font-semibold text-[#F8FAFC]">Footprint Intel</p>
            <p className="text-[11px] text-[#94A3B8] mt-0.5">Domain, IP & exposure checks</p>
          </Link>
          <Link
            to="/academy"
            className="rounded-lg border border-slate-800 bg-[#111C2E] p-3 hover:border-slate-600 transition-colors"
          >
            <GraduationCap className="w-4 h-4 text-[#22C55E] mb-1.5" />
            <p className="text-xs font-semibold text-[#F8FAFC]">SafeClick Academy</p>
            <p className="text-[11px] text-[#94A3B8] mt-0.5">Lessons, labs & quizzes</p>
          </Link>
        </div>
      </div>
    </AppShell>
  );
}
