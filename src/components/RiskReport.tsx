import { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  ExternalLink,
  Globe,
  Link2,
  Send,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { AnalyzeResponse, FollowUpMessage } from '../types/scam';
import { HighlightedTranscript } from './HighlightedTranscript';

interface RiskReportProps {
  result: AnalyzeResponse;
  submittedText: string;
}

function isSafeHttpUrl(uri: string): boolean {
  try {
    const parsed = new URL(uri);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function RiskReport({ result, submittedText }: RiskReportProps) {
  const { assessment, urlAnatomy, deterministicSignals, webVerificationSummary, webSources } = result;
  const [activeFlagIndex, setActiveFlagIndex] = useState<number | null>(null);
  const [showRecovery, setShowRecovery] = useState(assessment.riskLevel !== 'low');
  const [copiedSummary, setCopiedSummary] = useState(false);

  // Follow-up advisor state
  const [followUpHistory, setFollowUpHistory] = useState<FollowUpMessage[]>([]);
  const [followUpInput, setFollowUpInput] = useState('');
  const [followUpLoading, setFollowUpLoading] = useState(false);
  const [followUpError, setFollowUpError] = useState<string | null>(null);

  const verdictConfig =
    assessment.riskLevel === 'high'
      ? {
          label: 'High Risk — Likely Scam',
          textColor: 'text-red-700',
          surfaceBg: 'bg-red-50/70',
          borderColor: 'border-red-200',
          barColor: 'bg-red-600',
          Icon: ShieldAlert,
        }
      : assessment.riskLevel === 'moderate'
        ? {
            label: 'Caution — Verify Before Acting',
            textColor: 'text-amber-700',
            surfaceBg: 'bg-amber-50/70',
            borderColor: 'border-amber-200',
            barColor: 'bg-amber-500',
            Icon: AlertTriangle,
          }
        : {
            label: 'Low Risk — Appears Legitimate',
            textColor: 'text-emerald-700',
            surfaceBg: 'bg-emerald-50/70',
            borderColor: 'border-emerald-200',
            barColor: 'bg-emerald-600',
            Icon: ShieldCheck,
          };

  const VerdictIcon = verdictConfig.Icon;

  async function handleCopyReport() {
    const lines = [
      `TrustLens Assessment: ${assessment.verdictTitle}`,
      `Risk Verdict: ${verdictConfig.label} (${assessment.riskScore}/100)`,
      `Category: ${assessment.scamCategory}`,
      `Impersonated Brand: ${assessment.impersonatedBrand}`,
      '',
      `Summary: ${assessment.executiveSummary}`,
      '',
      'Key Red Flags:',
      ...assessment.redFlags.map((f) => `- ${f.title}: ${f.explanation}`),
      '',
      'Recommended Actions:',
      ...assessment.immediateActions.map((a) => `- [${a.priority.toUpperCase()}] ${a.action}`),
    ];
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopiedSummary(true);
      setTimeout(() => setCopiedSummary(false), 2000);
    } catch {
      // Clipboard may be restricted in some environments
    }
  }

  async function submitFollowUp(questionText: string) {
    const trimmed = questionText.trim();
    if (!trimmed || followUpLoading) return;

    const updatedHistory: FollowUpMessage[] = [...followUpHistory, { role: 'user', text: trimmed }];
    setFollowUpHistory(updatedHistory);
    setFollowUpInput('');
    setFollowUpError(null);
    setFollowUpLoading(true);

    try {
      const res = await fetch('/api/follow-up', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: trimmed,
          assessmentSummary: assessment.executiveSummary,
          scamCategory: assessment.scamCategory,
          riskLevel: assessment.riskLevel,
          impersonatedBrand: assessment.impersonatedBrand,
          history: updatedHistory,
        }),
      });
      const data = (await res.json()) as { reply?: string; error?: string };
      if (!res.ok || !data.reply) {
        throw new Error(data.error || 'Could not retrieve follow-up guidance.');
      }
      setFollowUpHistory([...updatedHistory, { role: 'assistant', text: data.reply }]);
    } catch (err) {
      setFollowUpError(err instanceof Error ? err.message : 'Unable to send follow-up question.');
    } finally {
      setFollowUpLoading(false);
    }
  }

  const quickFollowUps = [
    'I already clicked the link — am I safe?',
    'How do I verify if this is actually real?',
    'Where should I report this scam?',
  ];

  return (
    <div className="space-y-6">
      {/* Verdict Header Card */}
      <section className={`rounded-xl border ${verdictConfig.borderColor} ${verdictConfig.surfaceBg} p-6`}>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2 max-w-2xl">
            <div className={`flex items-center gap-2 text-sm font-semibold ${verdictConfig.textColor}`}>
              <VerdictIcon className="h-5 w-5 shrink-0" aria-hidden="true" />
              <span>{verdictConfig.label}</span>
            </div>
            <h2 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-900 text-balance">
              {assessment.verdictTitle}
            </h2>
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-600">
              <span>{assessment.scamCategory}</span>
              <span aria-hidden="true">·</span>
              <span>
                Target: <strong className="font-medium text-slate-800">{assessment.impersonatedBrand}</strong>
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                Risk Index: {assessment.riskScore}/100
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleCopyReport}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copiedSummary ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-600" aria-hidden="true" />
                <span>Copied Summary</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                <span>Copy Summary</span>
              </>
            )}
          </button>
        </div>

        {/* Risk Meter */}
        <div className="mt-4">
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200/80">
            <div
              className={`h-full transition-all duration-300 ${verdictConfig.barColor}`}
              style={{ width: `${Math.max(4, assessment.riskScore)}%` }}
            />
          </div>
        </div>

        <p className="mt-4 text-[15px] leading-relaxed text-slate-800">{assessment.executiveSummary}</p>
      </section>

      {/* Actionable Guidance */}
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <div className="flex items-center justify-between gap-4 border-b border-slate-100 pb-4">
          <div>
            <h3 className="text-base font-semibold text-slate-900">Recommended Next Steps</h3>
            <p className="text-xs text-slate-500 mt-0.5">Clear actions to protect your accounts and verify safely</p>
          </div>
        </div>

        <div className="mt-4 divide-y divide-slate-100">
          {assessment.immediateActions.map((step, idx) => (
            <div key={idx} className="py-3.5 first:pt-0 last:pb-0 flex items-start gap-3">
              <span className="mt-0.5 font-mono text-xs font-semibold tabular-nums text-slate-400">
                {String(idx + 1).padStart(2, '0')}
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-baseline gap-2">
                  <p className="text-sm font-semibold text-slate-900">{step.action}</p>
                  <span
                    className={`text-xs font-medium ${
                      step.priority === 'critical'
                        ? 'text-red-700'
                        : step.priority === 'recommended'
                          ? 'text-amber-700'
                          : 'text-blue-700'
                    }`}
                  >
                    · {step.priority === 'critical' ? 'Immediate' : step.priority === 'recommended' ? 'Recommended' : 'Verify'}
                  </span>
                </div>
                <p className="mt-1 text-sm text-slate-600 leading-relaxed">{step.rationale}</p>
              </div>
            </div>
          ))}
        </div>

        {/* Safe Verification & Reply Guidance */}
        <div className="mt-6 grid gap-6 border-t border-slate-100 pt-5 md:grid-cols-2">
          <div>
            <h4 className="text-xs font-semibold text-slate-900">How to Verify Safely</h4>
            <ul className="mt-2.5 space-y-2 text-sm text-slate-600">
              {assessment.safeVerificationSteps.map((step, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
                  <span>{step}</span>
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h4 className="text-xs font-semibold text-slate-900">Reply & Engagement Guidance</h4>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-700">{assessment.safeReplyGuidance}</p>
          </div>
        </div>

        {/* Recovery Section */}
        {assessment.ifAlreadyInteracted.length > 0 && (
          <div className="mt-5 border-t border-slate-100 pt-4">
            <button
              type="button"
              onClick={() => setShowRecovery((prev) => !prev)}
              className="flex w-full items-center justify-between py-1 text-left text-sm font-semibold text-slate-900 hover:text-blue-700 transition-colors cursor-pointer"
            >
              <span>If you already clicked, replied, or shared information</span>
              {showRecovery ? (
                <ChevronUp className="h-4 w-4 text-slate-500" aria-hidden="true" />
              ) : (
                <ChevronDown className="h-4 w-4 text-slate-500" aria-hidden="true" />
              )}
            </button>
            {showRecovery && (
              <ul className="mt-3 space-y-2 text-sm text-slate-700">
                {assessment.ifAlreadyInteracted.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-400" aria-hidden="true" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      {/* Why It Appears Risky (Red Flags + Transcript) */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-6">
        <div className="border-b border-slate-100 pb-4">
          <h3 className="text-base font-semibold text-slate-900">Why This Content Appears Risky</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Specific phrases, technical indicators, and social-engineering tactics identified
          </p>
        </div>

        {submittedText.trim() && assessment.redFlags.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span>Analyzed Text with Highlighted Risk Cues</span>
              <span>Click a highlighted phrase to jump to its explanation</span>
            </div>
            <HighlightedTranscript
              text={submittedText}
              redFlags={assessment.redFlags}
              onSelectFlag={(idx) => setActiveFlagIndex(idx)}
            />
          </div>
        )}

        {assessment.redFlags.length > 0 ? (
          <div className="divide-y divide-slate-100">
            {assessment.redFlags.map((flag, idx) => {
              const isSelected = activeFlagIndex === idx;
              const sevColor =
                flag.severity === 'high'
                  ? 'text-red-700'
                  : flag.severity === 'medium'
                    ? 'text-amber-700'
                    : 'text-slate-600';

              return (
                <div
                  key={idx}
                  className={`py-4 first:pt-0 last:pb-0 transition-colors ${isSelected ? 'bg-blue-50/40 -mx-3 px-3 rounded-lg' : ''}`}
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h4 className="text-sm font-semibold text-slate-900">{flag.title}</h4>
                    <div className="flex items-center gap-2 text-xs text-slate-500">
                      <span>{flag.category}</span>
                      <span aria-hidden="true">·</span>
                      <span className={`font-medium capitalize ${sevColor}`}>{flag.severity} severity</span>
                    </div>
                  </div>
                  {flag.evidenceQuote && (
                    <p className="mt-2 font-mono text-xs text-slate-700 bg-slate-50 border border-slate-200/80 rounded px-2.5 py-1.5 break-all">
                      “{flag.evidenceQuote}”
                    </p>
                  )}
                  <p className="mt-2 text-sm leading-relaxed text-slate-600">{flag.explanation}</p>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-sm text-slate-600">
            No strong scam indicators or malicious social-engineering patterns were detected in this submission.
          </p>
        )}

        {/* Psychological / Social Engineering Tactics */}
        {assessment.socialEngineeringTactics.length > 0 && (
          <div className="border-t border-slate-100 pt-5">
            <h4 className="text-xs font-semibold text-slate-900 mb-3">Psychological Manipulation Tactics</h4>
            <div className="grid gap-4 sm:grid-cols-2">
              {assessment.socialEngineeringTactics.map((item, idx) => (
                <div key={idx} className="rounded-lg border border-slate-200/80 bg-slate-50/50 p-3.5">
                  <p className="text-sm font-semibold text-slate-900">{item.tactic}</p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600">{item.description}</p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Legitimacy Signals */}
        {assessment.legitimacySignals.length > 0 && (
          <div className="border-t border-slate-100 pt-5">
            <h4 className="text-xs font-semibold text-slate-900 mb-2">Benign or Legitimacy Signals Observed</h4>
            <ul className="space-y-1.5 text-sm text-slate-600">
              {assessment.legitimacySignals.map((sig, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-600" aria-hidden="true" />
                  <span>{sig}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {/* URL & Technical Forensics */}
      {(urlAnatomy.length > 0 || deterministicSignals.length > 0) && (
        <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-5">
          <div className="border-b border-slate-100 pb-4 flex items-center gap-2">
            <Link2 className="h-4 w-4 text-slate-600" aria-hidden="true" />
            <div>
              <h3 className="text-base font-semibold text-slate-900">URL & Technical Inspection</h3>
              <p className="text-xs text-slate-500">
                Structural breakdown of links so you can see who actually owns the destination domain
              </p>
            </div>
          </div>

          {urlAnatomy.map((u, idx) => (
            <div key={idx} className="rounded-lg border border-slate-200 p-4 space-y-3">
              <div className="font-mono text-xs text-slate-800 break-all">{u.raw}</div>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs border-t border-slate-100 pt-3">
                <div>
                  <span className="text-slate-500 block">Protocol</span>
                  <span className={`font-mono font-medium ${u.isInsecureHttp ? 'text-amber-700' : 'text-slate-900'}`}>
                    {u.protocol}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Subdomain</span>
                  <span className="font-mono font-medium text-slate-900 break-all">
                    {u.subdomain || '(none)'}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">True Owner Domain</span>
                  <span className="font-mono font-semibold text-blue-800 break-all">
                    {u.registeredDomain}
                  </span>
                </div>
                <div>
                  <span className="text-slate-500 block">Top-Level Domain</span>
                  <span className="font-mono font-medium text-slate-900">.{u.tld || 'n/a'}</span>
                </div>
              </div>
              {u.anomalies.length > 0 && (
                <ul className="border-t border-slate-100 pt-2.5 space-y-1 text-xs text-red-700">
                  {u.anomalies.map((anom, aIdx) => (
                    <li key={aIdx}>· {anom}</li>
                  ))}
                </ul>
              )}
            </div>
          ))}

          {deterministicSignals.length > 0 && (
            <div className="space-y-1.5">
              <h4 className="text-xs font-semibold text-slate-700">Automated Structural Checks</h4>
              <ul className="space-y-1 text-xs text-slate-600">
                {deterministicSignals.map((sig, idx) => (
                  <li key={idx} className="font-mono">
                    · {sig}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {/* Web Grounding Reputation Lookup */}
      {(webVerificationSummary || webSources.length > 0) && (
        <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-3">
          <div className="flex items-center gap-2">
            <Globe className="h-4 w-4 text-blue-700" aria-hidden="true" />
            <h3 className="text-base font-semibold text-slate-900">Web Reputation Cross-Check</h3>
          </div>
          {webVerificationSummary && (
            <p className="text-sm leading-relaxed text-slate-700">{webVerificationSummary}</p>
          )}
          {webSources.length > 0 && (
            <div className="pt-2 space-y-1.5">
              <p className="text-xs font-medium text-slate-500">Referenced Web Sources</p>
              <ul className="space-y-1">
                {webSources
                  .filter((src) => isSafeHttpUrl(src.uri))
                  .map((src, idx) => (
                    <li key={idx}>
                      <a
                        href={src.uri}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:underline break-all"
                      >
                        <span>{src.title}</span>
                        <ExternalLink className="h-3 w-3 shrink-0" aria-hidden="true" />
                      </a>
                    </li>
                  ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {/* Follow-Up Safety Advisor */}
      <section className="rounded-xl border border-slate-200 bg-white p-6 space-y-4">
        <div>
          <h3 className="text-base font-semibold text-slate-900">Ask a Follow-Up Question</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Get tailored advice based on what happened (for example, if you already tapped a link or replied)
          </p>
        </div>

        {followUpHistory.length === 0 && (
          <div className="flex flex-wrap gap-2">
            {quickFollowUps.map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => submitFollowUp(q)}
                className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 hover:text-slate-900 transition-colors cursor-pointer"
              >
                {q}
              </button>
            ))}
          </div>
        )}

        {followUpHistory.length > 0 && (
          <div className="space-y-3 border-t border-slate-100 pt-4">
            {followUpHistory.map((msg, idx) => (
              <div
                key={idx}
                className={`rounded-lg px-4 py-3 text-sm leading-relaxed ${
                  msg.role === 'user'
                    ? 'bg-slate-100 text-slate-900 ml-8'
                    : 'bg-blue-50/60 border border-blue-100 text-slate-800 mr-4 whitespace-pre-line'
                }`}
              >
                <span className="block text-[11px] font-semibold text-slate-500 mb-1">
                  {msg.role === 'user' ? 'You' : 'TrustLens Advisor'}
                </span>
                {msg.text}
              </div>
            ))}
          </div>
        )}

        {followUpError && (
          <p className="text-xs text-red-700">{followUpError}</p>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            submitFollowUp(followUpInput);
          }}
          className="flex items-center gap-2"
        >
          <input
            type="text"
            value={followUpInput}
            onChange={(e) => setFollowUpInput(e.target.value)}
            placeholder="Ask a specific question about this assessment..."
            className="flex-1 rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
          />
          <button
            type="submit"
            disabled={followUpLoading || !followUpInput.trim()}
            className="inline-flex items-center gap-1.5 rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Send className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{followUpLoading ? 'Sending...' : 'Ask'}</span>
          </button>
        </form>
      </section>
    </div>
  );
}
