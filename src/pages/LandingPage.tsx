import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2, Globe, GraduationCap, ShieldCheck, Fingerprint } from 'lucide-react';
import { AhmexLogo } from '../components/AhmexLogo.tsx';
import { CATEGORY_COLOR_MAP, SeverityLabel } from '../components/SeverityText.tsx';
import { apiUrl, fetchWithTimeout, tryReadApiJson } from '../utils/safeApi.ts';
import type { ThreatIncident, ThreatSyncLog } from '../types/ahmex.ts';

export default function LandingPage() {
  const [previewIncidents, setPreviewIncidents] = useState<ThreatIncident[]>([]);
  const [sources, setSources] = useState<ThreatSyncLog[]>([]);
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const [fpImgFailed, setFpImgFailed] = useState(false);
  const [acImgFailed, setAcImgFailed] = useState(false);

  useEffect(() => {
    let active = true;
    fetchWithTimeout(apiUrl('/api/threats'), {}, 12_000)
      .then((res) => (res.ok ? tryReadApiJson<{ incidents?: ThreatIncident[]; syncLogs?: ThreatSyncLog[] }>(res) : null))
      .then((data) => {
        if (!active || !data) return;
        setPreviewIncidents((data.incidents ?? []).slice(0, 4));
        setSources(data.syncLogs ?? []);
      })
      .catch(() => {
        // non-blocking preview fetch
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <div className="min-h-screen bg-[#080D18] text-[#F8FAFC]">
      {/* Top Bar Contract: 3 zones only */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#080D18]/95 backdrop-blur">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
          <Link to="/" className="whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#3B82F6] rounded">
            <AhmexLogo />
          </Link>

          <nav aria-label="Landing Navigation" className="hidden md:flex items-center gap-7 text-sm font-medium text-[#94A3B8]">
            <a href="#threatmap-preview" className="hover:text-[#F8FAFC] transition-colors whitespace-nowrap shrink-0">
              ThreatMap
            </a>
            <a href="#footprint-intro" className="hover:text-[#F8FAFC] transition-colors whitespace-nowrap shrink-0">
              Footprint
            </a>
            <a href="#academy-intro" className="hover:text-[#F8FAFC] transition-colors whitespace-nowrap shrink-0">
              Academy
            </a>
            <a href="#transparency" className="hover:text-[#F8FAFC] transition-colors whitespace-nowrap shrink-0">
              Sources
            </a>
          </nav>

          <div className="flex items-center shrink-0">
            <Link
              to="/dashboard"
              className="px-4 py-2 rounded-lg bg-[#3B82F6] text-xs sm:text-sm font-medium text-white hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0"
            >
              Open Platform
            </Link>
          </div>
        </div>
      </header>

      <main>
        {/* 1. Hero Section */}
        <section className="max-w-7xl mx-auto px-4 sm:px-6 py-12 lg:py-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center">
              <p className="text-xs font-medium tracking-wide text-[#22D3EE] mb-4">
                AHMEX · Intelligence. Security. Awareness.
              </p>
              <h1
                className="font-display font-bold tracking-tight text-[#F8FAFC] mb-5"
                style={{ fontSize: 'clamp(2.25rem, 4vw, 3.5rem)', lineHeight: 1.1, textWrap: 'balance' }}
              >
                The digital world is connected. So are its threats.
              </h1>
              <p className="text-base sm:text-lg text-[#94A3B8] leading-relaxed max-w-xl mb-8">
                AHMEX brings global cyber threat intelligence, digital footprint awareness and cybersecurity education
                together in one platform.
              </p>
              <div className="flex flex-wrap items-center gap-4">
                <Link
                  to="/threatmap"
                  className="inline-flex items-center gap-2 px-5 py-3 rounded-lg bg-[#3B82F6] text-sm font-semibold text-white hover:bg-blue-500 transition-colors whitespace-nowrap"
                >
                  Explore Global ThreatMap
                  <ArrowRight className="w-4 h-4" />
                </Link>
                <a
                  href="#overview"
                  className="inline-flex items-center gap-2 px-5 py-3 rounded-lg border border-slate-700 bg-[#0D1525] text-sm font-medium text-[#F8FAFC] hover:border-slate-500 transition-colors whitespace-nowrap"
                >
                  Discover AHMEX
                </a>
              </div>
            </div>

            <div className="lg:col-span-6 flex">
              <div className="relative w-full min-h-[280px] lg:min-h-[380px] rounded-xl overflow-hidden border border-slate-800 bg-[#0D1525]">
                {!heroImgFailed ? (
                  <img
                    src="/src/assets/images/ahmex_hero_network_1797602800901.jpg"
                    alt="Global cyber threat topology visualization"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="w-full h-full object-cover"
                  />
                ) : (
                  <div className="w-full h-full flex flex-col items-center justify-center p-8 text-center bg-gradient-to-br from-[#0D1525] to-[#111C2E]">
                    <Globe className="w-12 h-12 text-[#22D3EE] mb-3" />
                    <p className="font-display font-semibold text-lg">Global Threat Telemetry</p>
                    <p className="text-sm text-[#94A3B8] max-w-sm mt-1">
                      Source-backed public advisories and threat indicators mapped transparently.
                    </p>
                  </div>
                )}
                <div className="absolute inset-0 bg-gradient-to-t from-[#080D18]/90 via-transparent to-transparent pointer-events-none" />
                <div className="absolute bottom-4 left-4 right-4 flex items-center justify-between gap-4 text-xs text-slate-300">
                  <span>Unified Intelligence Workspace</span>
                  <span>CISA · URLhaus · OTX · AbuseIPDB</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 2. Global ThreatMap Live Preview */}
        <section id="threatmap-preview" className="border-t border-slate-800/80 bg-[#0D1525]/50 py-14">
          <div className="max-w-7xl mx-auto px-4 sm:px-6">
            <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 mb-8">
              <div>
                <h2 className="font-display text-2xl sm:text-3xl font-bold text-[#F8FAFC]">
                  Global ThreatMap Intelligence Feed
                </h2>
                <p className="text-sm sm:text-base text-[#94A3B8] mt-2 max-w-2xl">
                  Explore publicly reported advisories, vulnerability alerts, and threat indicators with clear distinction
                  between verified incidents and unverified reputation signals.
                </p>
              </div>
              <Link
                to="/threatmap"
                className="inline-flex items-center gap-2 text-sm font-medium text-[#22D3EE] hover:text-cyan-300 whitespace-nowrap"
              >
                Open interactive ThreatMap
                <ArrowRight className="w-4 h-4" />
              </Link>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111C2E] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-800 text-xs text-[#94A3B8] bg-[#0D1525]">
                    <tr>
                      <th className="py-3 px-4 font-medium">Intelligence Record</th>
                      <th className="py-3 px-4 font-medium">Category</th>
                      <th className="py-3 px-4 font-medium">Severity</th>
                      <th className="py-3 px-4 font-medium">Region</th>
                      <th className="py-3 px-4 font-medium">Source & Mode</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {previewIncidents.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-8 px-4 text-center text-[#94A3B8]">
                          Loading intelligence feed preview...
                        </td>
                      </tr>
                    ) : (
                      previewIncidents.map((item) => {
                        const catStyle = CATEGORY_COLOR_MAP[item.category];
                        return (
                          <tr key={item.id} className="hover:bg-slate-800/30 transition-colors">
                            <td className="py-3.5 px-4 font-medium text-[#F8FAFC] max-w-md">
                              <Link to={`/threats/${encodeURIComponent(item.id)}`} className="hover:text-[#22D3EE] transition-colors">
                                {item.title}
                              </Link>
                            </td>
                            <td className={`py-3.5 px-4 whitespace-nowrap ${catStyle?.textClass ?? 'text-slate-300'}`}>
                              {item.category}
                            </td>
                            <td className="py-3.5 px-4 whitespace-nowrap">
                              <SeverityLabel severity={item.severity} />
                            </td>
                            <td className="py-3.5 px-4 text-[#94A3B8] whitespace-nowrap">
                              {item.country} · {item.region}
                            </td>
                            <td className="py-3.5 px-4 text-xs text-[#94A3B8] whitespace-nowrap tabular-nums">
                              {item.sourceName} · {item.dataMode === 'live' ? 'Live feed' : 'Demonstration'}
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>

        {/* 3 & 4. Digital Footprint & SafeClick Academy */}
        <section id="overview" className="max-w-7xl mx-auto px-4 sm:px-6 py-16 space-y-16">
          {/* Footprint */}
          <div id="footprint-intro" className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
            <div className="lg:col-span-5 rounded-xl overflow-hidden border border-slate-800 bg-[#0D1525] min-h-[240px]">
              {!fpImgFailed ? (
                <img
                  src="/src/assets/images/ahmex_footprint_layers_1797602801053.jpg"
                  alt="Digital footprint DNS and TLS verification layers"
                  referrerPolicy="no-referrer"
                  onError={() => setFpImgFailed(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center p-8">
                  <Fingerprint className="w-12 h-12 text-[#22D3EE]" />
                </div>
              )}
            </div>
            <div className="lg:col-span-7 flex flex-col justify-center">
              <p className="text-xs font-medium text-[#22D3EE] mb-2">Module A · Digital Footprint Intelligence</p>
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-[#F8FAFC] mb-4">
                Understand what your domains and public profiles expose
              </h2>
              <p className="text-[#94A3B8] leading-relaxed mb-6">
                Run authorized DNS, SPF/DMARC, TLS certificate, HTTP hardening header, and Certificate Transparency
                checks alongside public username lookups and a personal privacy posture review—scored transparently from
                0 to 100 with downloadable PDF reports.
              </p>
              <div>
                <Link
                  to="/footprint"
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 bg-[#111C2E] text-sm font-medium text-[#F8FAFC] hover:border-[#3B82F6] transition-colors"
                >
                  Run Footprint Assessment
                  <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            </div>
          </div>

          {/* Academy */}
          <div id="academy-intro" className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
            <div className="lg:col-span-7 flex flex-col justify-center order-2 lg:order-1">
              <p className="text-xs font-medium text-[#22D3EE] mb-2">Module C · SafeClick Academy</p>
              <h2 className="font-display text-2xl sm:text-3xl font-bold text-[#F8FAFC] mb-4">
                Practical cybersecurity training for everyday decisions
              </h2>
              <p className="text-[#94A3B8] leading-relaxed mb-6">
                Master 12 structured awareness paths—from phishing and MFA fatigue to ransomware backups—practice in our
                synthetic Phishing Lab, test suspicious messages in the Scam Analyzer, and earn verified progress
                milestones.
              </p>
              <div>
                <Link
                  to="/academy"
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 bg-[#111C2E] text-sm font-medium text-[#F8FAFC] hover:border-[#3B82F6] transition-colors"
                >
                  Enter SafeClick Academy
                  <ArrowRight className="w-4 h-4" />
                </Link>
              </div>
            </div>
            <div className="lg:col-span-5 rounded-xl overflow-hidden border border-slate-800 bg-[#0D1525] min-h-[240px] order-1 lg:order-2">
              {!acImgFailed ? (
                <img
                  src="/src/assets/images/ahmex_academy_shield_1797602801514.jpg"
                  alt="SafeClick Academy cybersecurity awareness shield"
                  referrerPolicy="no-referrer"
                  onError={() => setAcImgFailed(true)}
                  className="w-full h-full object-cover"
                />
              ) : (
                <div className="w-full h-full flex items-center justify-center p-8">
                  <GraduationCap className="w-12 h-12 text-[#3B82F6]" />
                </div>
              )}
            </div>
          </div>
        </section>

        {/* 5. How AHMEX Works */}
        <section className="border-t border-slate-800/80 bg-[#0D1525]/40 py-14">
          <div className="max-w-7xl mx-auto px-4 sm:px-6">
            <h2 className="font-display text-2xl font-bold text-[#F8FAFC] mb-8">How AHMEX Works</h2>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6">
                <p className="font-mono text-xs text-[#22D3EE] mb-2">01. Observe</p>
                <h3 className="font-display text-lg font-semibold mb-2">Aggregate Source-Backed Feeds</h3>
                <p className="text-sm text-[#94A3B8] leading-relaxed">
                  Server-side adapters ingest public vulnerability advisories and threat indicators while preserving
                  source links, timestamps, and verification confidence.
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6">
                <p className="font-mono text-xs text-[#22D3EE] mb-2">02. Assess</p>
                <h3 className="font-display text-lg font-semibold mb-2">Measure Public Exposure</h3>
                <p className="text-sm text-[#94A3B8] leading-relaxed">
                  Authorized DNS, TLS, header, and public profile inspections calculate a transparent 0–100 exposure
                  breakdown with actionable remediation steps.
                </p>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6">
                <p className="font-mono text-xs text-[#22D3EE] mb-2">03. Defend</p>
                <h3 className="font-display text-lg font-semibold mb-2">Build Human Resilience</h3>
                <p className="text-sm text-[#94A3B8] leading-relaxed">
                  SafeClick Academy turns abstract threats into hands-on simulations, message analysis, and quizzes
                  for teams and individuals.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* 6 & 7. Data Source Transparency & Security Commitment */}
        <section id="transparency" className="max-w-7xl mx-auto px-4 sm:px-6 py-16">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6">
              <h2 className="font-display text-xl font-bold text-[#F8FAFC] mb-2">Data Source Transparency</h2>
              <p className="text-sm text-[#94A3B8] mb-5">
                AHMEX separates live external feeds from demonstration records and never presents IP geolocation as
                definitive attacker attribution.
              </p>
              <div className="divide-y divide-slate-800/80 text-sm">
                {(sources.length > 0
                  ? sources
                  : [
                      { provider: 'CISA', status: 'success', dataMode: 'live', message: 'Known Exploited Vulnerabilities catalog' },
                      { provider: 'URLhaus', status: 'success', dataMode: 'live', message: 'abuse.ch malicious URL indicators' },
                      { provider: 'AlienVault OTX', status: 'unavailable', dataMode: 'demonstration', message: 'Optional pulse intelligence adapter' },
                      { provider: 'AbuseIPDB', status: 'unavailable', dataMode: 'demonstration', message: 'Optional IP reputation adapter' },
                    ]
                ).map((src) => (
                  <div key={src.provider} className="py-3 flex items-center justify-between gap-4">
                    <div>
                      <p className="font-medium text-[#F8FAFC]">{src.provider}</p>
                      <p className="text-xs text-[#94A3B8]">{src.message}</p>
                    </div>
                    <span className="text-xs font-mono text-[#22D3EE] whitespace-nowrap">
                      {src.dataMode === 'live' ? 'Live Adapter' : 'Demo Mode'}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#111C2E] p-6 flex flex-col justify-between">
              <div>
                <div className="flex items-center gap-2 text-[#22C55E] text-sm font-medium mb-2">
                  <ShieldCheck className="w-4 h-4" />
                  Responsible Security & Privacy Commitment
                </div>
                <h2 className="font-display text-xl font-bold text-[#F8FAFC] mb-3">
                  Ethical checks, zero secret exposure
                </h2>
                <ul className="space-y-2.5 text-sm text-[#94A3B8]">
                  <li className="flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                    <span>All domain checks validate public authorization and block private, loopback, or metadata IPs.</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                    <span>No port scanning, credential stuffing, CAPTCHA bypassing, or leaked password display.</span>
                  </li>
                  <li className="flex items-start gap-2">
                    <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
                    <span>API keys and Gemini intelligence requests remain strictly server-side.</span>
                  </li>
                </ul>
              </div>
              <div className="mt-6 pt-5 border-t border-slate-800 flex flex-wrap items-center gap-3">
                <Link
                  to="/register"
                  className="px-4 py-2.5 rounded-lg bg-[#3B82F6] text-sm font-medium text-white hover:bg-blue-500 transition-colors"
                >
                  Create Free Account
                </Link>
                <Link
                  to="/threatmap"
                  className="px-4 py-2.5 rounded-lg border border-slate-700 text-sm font-medium text-[#F8FAFC] hover:border-slate-500 transition-colors"
                >
                  Explore Without Account
                </Link>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-8">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-[#94A3B8]">
          <div className="flex items-center gap-3">
            <AhmexLogo size={20} />
            <span>·</span>
            <span>Intelligence. Security. Awareness.</span>
          </div>
          <div className="flex items-center gap-5">
            <Link to="/threatmap" className="hover:text-white transition-colors">ThreatMap</Link>
            <Link to="/footprint" className="hover:text-white transition-colors">Footprint</Link>
            <Link to="/academy" className="hover:text-white transition-colors">Academy</Link>
            <Link to="/login" className="hover:text-white transition-colors">Sign In</Link>
          </div>
        </div>
      </footer>
    </div>
  );
}
