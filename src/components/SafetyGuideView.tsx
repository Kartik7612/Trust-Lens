import { SAFETY_CHECKLIST_SECTIONS } from '../data/samples';

interface SafetyGuideViewProps {
  onGoToAnalyzer: () => void;
}

export function SafetyGuideView({ onGoToAnalyzer }: SafetyGuideViewProps) {
  return (
    <div className="space-y-8 max-w-4xl">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Decision & Recovery Guide</h1>
          <p className="mt-1.5 text-sm leading-relaxed text-slate-600 max-w-2xl">
            Practical verification habits to stay safe before responding, plus clear steps if you already interacted with
            a suspicious message or website.
          </p>
        </div>

        <button
          type="button"
          onClick={onGoToAnalyzer}
          className="rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Open Scam Analyzer
        </button>
      </div>

      <div className="space-y-6">
        {SAFETY_CHECKLIST_SECTIONS.map((section) => (
          <section key={section.title} className="rounded-xl border border-slate-200 bg-white p-6">
            <h2 className="text-base font-semibold text-slate-900 border-b border-slate-100 pb-3">
              {section.title}
            </h2>
            <div className="mt-4 grid gap-5 sm:grid-cols-2">
              {section.items.map((item) => (
                <div key={item.heading} className="space-y-1.5">
                  <h3 className="text-sm font-semibold text-slate-900">{item.heading}</h3>
                  <p className="text-sm leading-relaxed text-slate-600">{item.detail}</p>
                </div>
              ))}
            </div>
          </section>
        ))}
      </div>

      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-base font-semibold text-slate-900">Where to Report Verified Scams</h2>
        <p className="mt-1 text-sm text-slate-600">
          Reporting scam attempts helps carriers, registrars, and consumer protection agencies block malicious domains
          and phone numbers faster.
        </p>
        <div className="mt-4 grid gap-4 sm:grid-cols-3 text-sm">
          <div className="rounded-lg border border-slate-200/80 bg-slate-50/50 p-4">
            <p className="font-semibold text-slate-900">Suspicious Text Messages</p>
            <p className="mt-1 text-xs leading-relaxed text-slate-600">
              Forward spam texts to <span className="font-mono font-semibold text-slate-800">7726</span> (SPAM) on most
              major mobile carriers, then block the sender.
            </p>
          </div>
          <div className="rounded-lg border border-slate-200/80 bg-slate-50/50 p-4">
            <p className="font-semibold text-slate-900">Phishing Emails</p>
            <p className="mt-1 text-xs leading-relaxed text-slate-600">
              Report inside your email client (“Report phishing”) and forward impersonation emails to the real
              organization’s security desk (e.g., <span className="font-mono">phishing@</span>).
            </p>
          </div>
          <div className="rounded-lg border border-slate-200/80 bg-slate-50/50 p-4">
            <p className="font-semibold text-slate-900">Financial Fraud & Losses</p>
            <p className="mt-1 text-xs leading-relaxed text-slate-600">
              Contact your bank’s fraud team immediately and file an official report at{' '}
              <span className="font-mono">ReportFraud.ftc.gov</span> (US) or your national cybercrime portal.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
