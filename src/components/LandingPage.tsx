import {
  ArrowRight,
  BrainCircuit,
  Download,
  EyeOff,
  FileSearch,
  Globe2,
  Link2,
  Lock,
  Moon,
  ShieldCheck,
  Sun,
} from 'lucide-react';
import { BrandMark } from './BrandMark';
import { RevealSection } from './MotionPrimitives';
import { LANG_LABELS } from '../lib/i18n';
import type { AppLanguage } from '../types';

interface LandingPageProps {
  language: AppLanguage;
  onLanguageChange: (lang: AppLanguage) => void;
  isDark: boolean;
  onToggleTheme: () => void;
  onGetStarted: () => void;
  onUserLogin: () => void;
  onRegister: () => void;
  onAdminLogin: () => void;
  onOpenGuestScan: () => void;
  onOpenAdmin?: () => void;
  isAuthenticated: boolean;
  isAdmin?: boolean;
}

const HERO_IMAGE = '/src/assets/images/hero_cyber_shield_1798532163734.jpg';
const THREAT_IMAGE = '/src/assets/images/threat_intel_visual_1798532162988.jpg';

export function LandingPage({
  language,
  onLanguageChange,
  isDark,
  onToggleTheme,
  onGetStarted,
  onUserLogin,
  onRegister,
  onAdminLogin,
  onOpenGuestScan,
  onOpenAdmin,
  isAuthenticated,
  isAdmin,
}: LandingPageProps) {
  return (
    <div className="min-h-screen bg-[#F7FBFC] dark:bg-[#0B1720] text-[#172F3A] dark:text-[#EAF6F7] transition-colors">
      {/* Strict 3-zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-[#E2ECEF] dark:border-[#25414A] bg-[#F7FBFC]/90 dark:bg-[#0B1720]/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <a href="#top" className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
            <BrandMark className="w-7 h-7" />
            <span className="font-display font-bold text-lg tracking-tight text-[#102A35] dark:text-[#EAF6F7]">
              SurakshaNetra
            </span>
          </a>

          <nav
            className="hidden md:flex items-center gap-7 text-sm font-medium text-[#586F78] dark:text-[#8FAAB3]"
            aria-label="Primary navigation"
          >
            <a
              href="#features"
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors whitespace-nowrap shrink-0"
            >
              Features
            </a>
            <a
              href="#how-it-works"
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors whitespace-nowrap shrink-0"
            >
              How It Works
            </a>
            <a
              href="#intelligence"
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors whitespace-nowrap shrink-0"
            >
              Threat Intel
            </a>
            <a
              href="#privacy"
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors whitespace-nowrap shrink-0"
            >
              Privacy
            </a>
          </nav>

          <button
            type="button"
            onClick={isAuthenticated ? onGetStarted : onOpenGuestScan}
            className="sn-btn-primary px-4 py-2 rounded-lg text-sm font-semibold whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isAuthenticated ? 'Open Workspace' : 'Start Scanning'}
          </button>
        </div>
      </header>

      <main id="top">
        {/* Hero Section */}
        <section className="relative sn-hero-wash overflow-hidden">
          <div className="max-w-7xl mx-auto px-6 pt-8 pb-16 lg:pt-10 lg:pb-22">
            {/* Subtle utility bar below header */}
            <div className="flex flex-wrap items-center justify-between gap-4 mb-10 pb-4 border-b border-[#E2ECEF] dark:border-[#25414A]">
              <p className="text-xs text-[#586F78] dark:text-[#8FAAB3]">
                AI-powered digital scam detection · Static URL inspection · English, Telugu &amp; Hindi
              </p>
              <div className="flex items-center gap-3">
                <div className="flex items-center gap-1 p-1 rounded-lg bg-[#FFFFFF] dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A]">
                  {(['en', 'te', 'hi'] as AppLanguage[]).map((lang) => (
                    <button
                      key={lang}
                      type="button"
                      onClick={() => onLanguageChange(lang)}
                      className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        language === lang
                          ? 'bg-[#DDF9F7] dark:bg-[#16CFC2]/20 text-[#102A35] dark:text-[#16CFC2]'
                          : 'text-[#586F78] dark:text-[#8FAAB3] hover:text-[#172F3A] dark:hover:text-[#EAF6F7]'
                      }`}
                    >
                      {LANG_LABELS[lang].split(' ')[0]}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={onToggleTheme}
                  aria-label={isDark ? 'Switch to light mode' : 'Switch to dark mode'}
                  className="p-2 rounded-lg border border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#132630] text-[#102A35] dark:text-[#16CFC2] hover:border-[#16CFC2] transition-colors cursor-pointer"
                >
                  {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 lg:gap-12 items-stretch">
              <div className="lg:col-span-6 flex flex-col justify-center space-y-6 animate-sn-in">
                <h1
                  className="font-display font-bold tracking-tight text-[#102A35] dark:text-[#EAF6F7] leading-[1.06]"
                  style={{ fontSize: 'clamp(2.35rem, 4.4vw, 3.8rem)', textWrap: 'balance' }}
                >
                  See Beyond the Link. Stay Ahead of the Scam.
                </h1>
                <p className="text-base lg:text-lg text-[#586F78] dark:text-[#8FAAB3] leading-relaxed max-w-xl">
                  SurakshaNetra inspects suspicious URLs, messages, emails, and screenshots using five specialized AI
                  agents, MCP threat-intelligence tools, and official Indian cyber-safety guidance — without ever
                  opening dangerous destinations.
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <button
                    type="button"
                    onClick={onOpenGuestScan}
                    className="sn-btn-primary inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm font-semibold whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <span>Start Scanning</span>
                    <ArrowRight className="w-4 h-4" />
                  </button>
                  <a
                    href="#features"
                    className="px-5 py-3 rounded-xl text-sm font-semibold border border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#132630] text-[#102A35] dark:text-[#EAF6F7] hover:border-[#16CFC2] transition-colors whitespace-nowrap shrink-0"
                  >
                    Explore Features
                  </a>
                </div>

                <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm text-[#586F78] dark:text-[#8FAAB3] pt-1">
                  <button
                    type="button"
                    onClick={onUserLogin}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] underline underline-offset-4 transition-colors cursor-pointer"
                  >
                    Sign In
                  </button>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={onRegister}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] underline underline-offset-4 transition-colors cursor-pointer"
                  >
                    Create Account
                  </button>
                  <span aria-hidden="true">·</span>
                  <button
                    type="button"
                    onClick={isAdmin && onOpenAdmin ? onOpenAdmin : onAdminLogin}
                    className="hover:text-[#102A35] dark:hover:text-[#16CFC2] underline underline-offset-4 transition-colors cursor-pointer"
                  >
                    {isAdmin ? 'Admin Console' : 'Admin Login'}
                  </button>
                </div>
              </div>

              {/* Hero Visual with Floating Security Elements */}
              <div className="lg:col-span-6 relative flex items-stretch">
                <div className="relative w-full min-h-[310px] lg:min-h-[430px] rounded-2xl overflow-hidden border border-[#E2ECEF] dark:border-[#25414A] bg-[#FFFFFF] dark:bg-[#0D212C] shadow-[0_24px_60px_-28px_rgba(16,42,53,0.22)]">
                  <img
                    src={HERO_IMAGE}
                    alt="SurakshaNetra translucent glass shield with electric aqua scanning plane"
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover dark:brightness-75 dark:contrast-110 transition-[filter] duration-300"
                  />
                  {/* Dark mode navy blend veil */}
                  <div
                    aria-hidden="true"
                    className="hidden dark:block pointer-events-none absolute inset-0 bg-[#0B1720]/30 mix-blend-multiply"
                  />
                  {/* Subtle scan beam overlay */}
                  <div
                    aria-hidden="true"
                    className="pointer-events-none absolute inset-y-0 left-0 w-1/3 bg-gradient-to-r from-transparent via-[#16CFC2]/18 to-transparent animate-sn-scan"
                  />
                  <div className="absolute inset-x-0 bottom-0 pt-14 px-5 pb-5 sm:pr-56 bg-gradient-to-t from-[#091C24]/96 via-[#091C24]/78 to-transparent text-[#EAF6F7]">
                    <p className="text-xs font-semibold text-[#66F5E9]">Zero-Visit Inspection Engine</p>
                    <p className="text-xs sm:text-sm mt-1 text-[#EAF6F7]/95 leading-snug max-w-xs">
                      Links are dissected statically as text. Unknown checks are never misrepresented as safe.
                    </p>
                  </div>
                </div>

                {/* Floating card 1 */}
                <div
                  className="hidden sm:flex items-center gap-3 absolute -top-4 -left-4 lg:-left-6 px-4 py-3 rounded-xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] shadow-[0_16px_36px_-14px_rgba(16,42,53,0.18)] animate-sn-float"
                  aria-hidden="true"
                >
                  <div className="w-9 h-9 rounded-lg bg-[#DDF9F7] dark:bg-[#16CFC2]/15 flex items-center justify-center text-[#0E8E85] dark:text-[#16CFC2]">
                    <Link2 className="w-4 h-4" />
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-[#102A35] dark:text-[#EAF6F7]">Static URL Analysis</p>
                    <p className="text-[11px] text-[#586F78] dark:text-[#8FAAB3]">Punycode · IPs · Lookalikes</p>
                  </div>
                </div>

                {/* Floating card 2 */}
                <div
                  className="hidden sm:flex items-center gap-3 absolute -bottom-5 -right-3 lg:-right-5 px-4 py-3 rounded-xl bg-[#102A35] dark:bg-[#19313E] border border-[#25414A] shadow-[0_18px_40px_-14px_rgba(16,42,53,0.45)] animate-sn-float-slow"
                  aria-hidden="true"
                >
                  <div className="w-9 h-9 rounded-lg bg-[#16CFC2]/20 flex items-center justify-center text-[#16CFC2]">
                    <ShieldCheck className="w-4 h-4" />
                  </div>
                  <div>
                    <p className="text-xs font-semibold text-[#EAF6F7]">PII Masked Locally</p>
                    <p className="text-[11px] text-[#9CBAC2]">OTPs · PINs · Cards redacted</p>
                  </div>
                </div>
              </div>
            </div>

            {/* 4-column structured facts strip */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-6 mt-14 pt-8 border-t border-[#E2ECEF] dark:border-[#25414A]">
              <div>
                <p className="font-mono text-2xl font-semibold tabular-nums text-[#102A35] dark:text-[#16CFC2]">5</p>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] mt-1">Specialized investigation agents</p>
              </div>
              <div>
                <p className="font-mono text-2xl font-semibold tabular-nums text-[#102A35] dark:text-[#16CFC2]">0–100</p>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] mt-1">Evidence-weighted risk score</p>
              </div>
              <div>
                <p className="font-mono text-2xl font-semibold tabular-nums text-[#102A35] dark:text-[#16CFC2]">8</p>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] mt-1">Behavioral Scam DNA vectors</p>
              </div>
              <div>
                <p className="font-mono text-2xl font-semibold tabular-nums text-[#102A35] dark:text-[#16CFC2]">3</p>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] mt-1">Advisory languages (EN / TE / HI)</p>
              </div>
            </div>
          </div>
        </section>

        {/* Features Bento Grid */}
        <section id="features" className="border-t border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#0E1E28]">
          <div className="max-w-7xl mx-auto px-6 py-20 space-y-12">
            <RevealSection className="max-w-2xl space-y-3">
              <p className="text-xs font-semibold text-[#0E8E85] dark:text-[#16CFC2]">Platform Capabilities</p>
              <h2 className="font-display text-3xl lg:text-4xl font-bold tracking-tight text-[#102A35] dark:text-[#EAF6F7]">
                Precision scam detection built for real decisions
              </h2>
              <p className="text-base text-[#586F78] dark:text-[#8FAAB3]">
                Move past guesswork. Every verdict pairs clear evidence, manipulation indicators, and actionable recovery steps.
              </p>
            </RevealSection>

            <div className="grid grid-cols-1 md:grid-cols-6 gap-6">
              <RevealSection className="md:col-span-4 p-7 rounded-2xl bg-[#F7FBFC] dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] sn-card-hover space-y-4">
                <div className="w-10 h-10 rounded-xl bg-[#DDF9F7] dark:bg-[#16CFC2]/15 text-[#0E8E85] dark:text-[#16CFC2] flex items-center justify-center">
                  <BrainCircuit className="w-5 h-5" />
                </div>
                <h3 className="font-display text-xl font-semibold text-[#102A35] dark:text-[#EAF6F7]">
                  Five-Agent Investigation Pipeline
                </h3>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed max-w-2xl">
                  Text Analysis, URL Intelligence, Sender &amp; Identity, Safety Advisor, and Review Verification agents
                  collaborate on each submission so urgency, impersonation, and technical URL flags are cross-checked before scoring.
                </p>
              </RevealSection>

              <RevealSection
                delayMs={70}
                className="md:col-span-2 p-7 rounded-2xl bg-[#F7FBFC] dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] sn-card-hover space-y-4"
              >
                <div className="w-10 h-10 rounded-xl bg-[#DDF9F7] dark:bg-[#16CFC2]/15 text-[#0E8E85] dark:text-[#16CFC2] flex items-center justify-center">
                  <EyeOff className="w-5 h-5" />
                </div>
                <h3 className="font-display text-xl font-semibold text-[#102A35] dark:text-[#EAF6F7]">
                  Zero URL Visits
                </h3>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
                  Links are inspected statically as text and checked through reputation tools without crawling or following redirects.
                </p>
              </RevealSection>

              <RevealSection
                delayMs={100}
                className="md:col-span-2 p-7 rounded-2xl bg-[#F7FBFC] dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] sn-card-hover space-y-4"
              >
                <div className="w-10 h-10 rounded-xl bg-[#DDF9F7] dark:bg-[#16CFC2]/15 text-[#0E8E85] dark:text-[#16CFC2] flex items-center justify-center">
                  <FileSearch className="w-5 h-5" />
                </div>
                <h3 className="font-display text-xl font-semibold text-[#102A35] dark:text-[#EAF6F7]">
                  Scam DNA Breakdown
                </h3>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
                  Visualizes urgency, fear threats, fake rewards, impersonation, sensitive info requests, and suspicious links from real scan results.
                </p>
              </RevealSection>

              <RevealSection
                delayMs={140}
                className="md:col-span-2 p-7 rounded-2xl bg-[#F7FBFC] dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] sn-card-hover space-y-4"
              >
                <div className="w-10 h-10 rounded-xl bg-[#DDF9F7] dark:bg-[#16CFC2]/15 text-[#0E8E85] dark:text-[#16CFC2] flex items-center justify-center">
                  <Globe2 className="w-5 h-5" />
                </div>
                <h3 className="font-display text-xl font-semibold text-[#102A35] dark:text-[#EAF6F7]">
                  Multilingual Advisories
                </h3>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
                  Clear next steps citing I4C, CERT-In, RBI, and helpline 1930 guidance in English, Telugu, and Hindi.
                </p>
              </RevealSection>

              <RevealSection
                delayMs={180}
                className="md:col-span-2 p-7 rounded-2xl bg-[#F7FBFC] dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] sn-card-hover space-y-4"
              >
                <div className="w-10 h-10 rounded-xl bg-[#DDF9F7] dark:bg-[#16CFC2]/15 text-[#0E8E85] dark:text-[#16CFC2] flex items-center justify-center">
                  <Lock className="w-5 h-5" />
                </div>
                <h3 className="font-display text-xl font-semibold text-[#102A35] dark:text-[#EAF6F7]">
                  Screenshot OCR &amp; Masking
                </h3>
                <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
                  Upload SMS or WhatsApp screenshots to extract text with Gemini Vision while masking sensitive numbers before storage.
                </p>
              </RevealSection>
            </div>
          </div>
        </section>

        {/* How It Works */}
        <section id="how-it-works" className="border-t border-[#E2ECEF] dark:border-[#25414A] sn-grid-bg">
          <div className="max-w-7xl mx-auto px-6 py-20 space-y-12">
            <RevealSection className="max-w-2xl space-y-3">
              <p className="text-xs font-semibold text-[#0E8E85] dark:text-[#16CFC2]">Investigation Workflow</p>
              <h2 className="font-display text-3xl lg:text-4xl font-bold tracking-tight text-[#102A35] dark:text-[#EAF6F7]">
                How SurakshaNetra analyzes every threat
              </h2>
            </RevealSection>

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
              {[
                {
                  num: '01',
                  title: 'Sanitize & Mask',
                  desc: 'OTPs, PINs, card numbers, phone numbers, and control characters are scrubbed before analysis or cloud storage.',
                },
                {
                  num: '02',
                  title: 'Coordinate Agents',
                  desc: 'Text, URL Intelligence, and Sender agents execute together while calling approved MCP tools without opening links.',
                },
                {
                  num: '03',
                  title: 'Score & Map DNA',
                  desc: 'Deduplicated weighted evidence produces a 0–100 risk score and behavioral Scam DNA profile with honest uncertainty.',
                },
                {
                  num: '04',
                  title: 'Verify & Advise',
                  desc: 'Safety Advisor cites official Indian cyber-safety guidance and the Review Agent audits wording for overconfidence.',
                },
              ].map((step, i) => (
                <RevealSection
                  key={step.num}
                  delayMs={i * 75}
                  className="p-6 rounded-2xl bg-white dark:bg-[#132630] border border-[#E2ECEF] dark:border-[#25414A] sn-card-hover space-y-3"
                >
                  <span className="inline-block font-mono text-sm font-semibold text-[#0E8E85] dark:text-[#16CFC2]">
                    {step.num}.
                  </span>
                  <h3 className="font-display text-lg font-semibold text-[#102A35] dark:text-[#EAF6F7]">
                    {step.title}
                  </h3>
                  <p className="text-sm text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">{step.desc}</p>
                </RevealSection>
              ))}
            </div>
          </div>
        </section>

        {/* Threat Intelligence & MCP */}
        <section id="intelligence" className="border-t border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#0E1E28]">
          <div className="max-w-7xl mx-auto px-6 py-20 grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
            <RevealSection className="lg:col-span-6 space-y-6">
              <p className="text-xs font-semibold text-[#0E8E85] dark:text-[#16CFC2]">Threat Intelligence &amp; AI</p>
              <h2 className="font-display text-3xl lg:text-4xl font-bold tracking-tight text-[#102A35] dark:text-[#EAF6F7]">
                Grounded MCP tools and transparent AI analysis
              </h2>
              <p className="text-base text-[#586F78] dark:text-[#8FAAB3] leading-relaxed">
                Instead of opaque verdicts, SurakshaNetra exposes structured Model Context Protocol tools with strict
                schema validation and reports exact provider availability — never substituting fake threat verdicts when an external key is unconfigured.
              </p>
              <div className="divide-y divide-[#E2ECEF] dark:divide-[#25414A] text-sm">
                <div className="py-3.5">
                  <p className="font-semibold text-[#102A35] dark:text-[#EAF6F7]">Model Context Protocol (MCP)</p>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-1">
                    Streamable HTTP server exposing <span className="font-mono">check_url_reputation</span>,{' '}
                    <span className="font-mono">check_url_threat_intelligence</span>, and{' '}
                    <span className="font-mono">retrieve_security_guidance</span>.
                  </p>
                </div>
                <div className="py-3.5">
                  <p className="font-semibold text-[#102A35] dark:text-[#EAF6F7]">Cyber-Safety RAG Retrieval</p>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-1">
                    Retrieves official I4C, cybercrime.gov.in (1930), CERT-In, and RBI advisories using Gemini embeddings with deterministic fallback.
                  </p>
                </div>
                <div className="py-3.5">
                  <p className="font-semibold text-[#102A35] dark:text-[#EAF6F7]">Honest Evaluation Suite</p>
                  <p className="text-xs text-[#586F78] dark:text-[#8FAAB3] mt-1">
                    Run live accuracy, precision, recall, and latency benchmarks inside Security Analytics on real labelled test cases.
                  </p>
                </div>
              </div>
            </RevealSection>

            <RevealSection delayMs={90} className="lg:col-span-6">
              <div className="rounded-2xl overflow-hidden border border-[#E2ECEF] dark:border-[#25414A] bg-[#F2FAF9] dark:bg-[#132630] aspect-[16/9]">
                <img
                  src={THREAT_IMAGE}
                  alt="Precision optical lens array refracting light into aqua analytical rays"
                  referrerPolicy="no-referrer"
                  className="w-full h-full object-cover"
                />
              </div>
            </RevealSection>
          </div>
        </section>

        {/* Trust & Privacy Band (Deep Navy architectural anchor) */}
        <section id="privacy" className="bg-[#102A35] text-[#EAF6F7] border-t border-[#25414A]">
          <div className="max-w-7xl mx-auto px-6 py-20 space-y-12">
            <RevealSection className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
              <div className="max-w-2xl space-y-3">
                <p className="text-xs font-semibold text-[#16CFC2]">Trust &amp; Privacy</p>
                <h2 className="font-display text-3xl lg:text-4xl font-bold tracking-tight">
                  Security boundaries enforced by architecture
                </h2>
              </div>
              <button
                type="button"
                onClick={onOpenGuestScan}
                className="sn-btn-primary inline-flex items-center gap-2 px-6 py-3 rounded-xl text-sm font-semibold whitespace-nowrap shrink-0 self-start lg:self-auto cursor-pointer"
              >
                <span>Start Scanning</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </RevealSection>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-8 pt-6 border-t border-[#25414A]">
              <RevealSection className="space-y-2">
                <h3 className="font-display font-semibold text-base text-[#EAF6F7]">Firebase rule-enforced isolation</h3>
                <p className="text-sm text-[#8FAAB3] leading-relaxed">
                  Scans, signals, feedback, and user profiles are protected by strict owner-scoped Firestore rules and immutable admin audit logs.
                </p>
              </RevealSection>
              <RevealSection delayMs={70} className="space-y-2">
                <h3 className="font-display font-semibold text-base text-[#EAF6F7]">No silent safety assumptions</h3>
                <p className="text-sm text-[#8FAAB3] leading-relaxed">
                  When an external threat-intelligence provider is unavailable or unconfigured, SurakshaNetra explicitly states the gap rather than marking a link safe.
                </p>
              </RevealSection>
              <RevealSection delayMs={140} className="space-y-2">
                <h3 className="font-display font-semibold text-base text-[#EAF6F7]">Prompt-injection &amp; PII guardrails</h3>
                <p className="text-sm text-[#8FAAB3] leading-relaxed">
                  Untrusted messages are sanitized in delimited envelopes, and OTPs, PINs, card numbers, and phone numbers are redacted prior to storage.
                </p>
              </RevealSection>
            </div>
          </div>
        </section>
      </main>

      {/* Footer */}
      <footer className="border-t border-[#E2ECEF] dark:border-[#25414A] bg-white dark:bg-[#0B1720]">
        <div className="max-w-7xl mx-auto px-6 py-10 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6 text-sm text-[#586F78] dark:text-[#8FAAB3]">
          <div className="flex items-center gap-2.5">
            <BrandMark className="w-6 h-6" />
            <span className="font-medium text-[#102A35] dark:text-[#EAF6F7]">SurakshaNetra</span>
            <span aria-hidden="true">·</span>
            <span>Digital Scam Detection Platform</span>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <button
              type="button"
              onClick={onRegister}
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors cursor-pointer"
            >
              Create Account
            </button>
            <button
              type="button"
              onClick={onUserLogin}
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors cursor-pointer"
            >
              User Login
            </button>
            <button
              type="button"
              onClick={isAdmin && onOpenAdmin ? onOpenAdmin : onAdminLogin}
              className="hover:text-[#102A35] dark:hover:text-[#16CFC2] transition-colors cursor-pointer"
            >
              {isAdmin ? 'Admin Console' : 'Admin Login'}
            </button>
            <a
              href="/api/export/zip"
              className="inline-flex items-center gap-1.5 text-[#0E8E85] dark:text-[#16CFC2] font-medium hover:underline"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download ZIP</span>
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
