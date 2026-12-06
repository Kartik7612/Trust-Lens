import { ArrowRight } from 'lucide-react';
import { SAMPLE_SCENARIOS, SCAM_PATTERNS, type SampleScenario } from '../data/samples';

interface ScamPatternsViewProps {
  onLoadSample: (sample: SampleScenario) => void;
}

export function ScamPatternsView({ onLoadSample }: ScamPatternsViewProps) {
  const sampleMap: Record<string, SampleScenario | undefined> = {
    'credential-phishing': SAMPLE_SCENARIOS.find((s) => s.id === 'bank-sms'),
    'bec-impersonation': SAMPLE_SCENARIOS.find((s) => s.id === 'ceo-giftcards'),
    'fake-offers': SAMPLE_SCENARIOS.find((s) => s.id === 'crypto-offer'),
    'smishing-delivery': SAMPLE_SCENARIOS.find((s) => s.id === 'parcel-url'),
  };

  return (
    <div className="space-y-6">
      <div className="max-w-2xl">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">Common Digital Scam Patterns</h1>
        <p className="mt-1.5 text-sm leading-relaxed text-slate-600">
          Recognizing the recurring structure behind phishing, impersonation, and fraudulent offers helps you spot
          manipulation before you click or pay.
        </p>
      </div>

      <div className="grid gap-5 md:grid-cols-2">
        {SCAM_PATTERNS.map((pattern) => {
          const linkedSample = sampleMap[pattern.id];
          return (
            <article
              key={pattern.id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-6"
            >
              <div>
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h2 className="text-base font-semibold text-slate-900">{pattern.name}</h2>
                  <span className="text-xs font-medium text-slate-500">
                    Prevalence: <span className="text-slate-800">{pattern.frequency}</span>
                  </span>
                </div>
                <p className="mt-2 text-sm leading-relaxed text-slate-600">{pattern.summary}</p>

                <div className="mt-4 border-t border-slate-100 pt-4">
                  <h3 className="text-xs font-semibold text-slate-900">Typical Warning Signs</h3>
                  <ul className="mt-2 space-y-1.5 text-sm text-slate-600">
                    {pattern.warningSigns.map((sign, i) => (
                      <li key={i} className="flex items-start gap-2">
                        <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-slate-400" aria-hidden="true" />
                        <span>{sign}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="mt-4 border-t border-slate-100 pt-3 text-xs text-slate-500">
                  Tactics used: <span className="text-slate-800 font-medium">{pattern.tactics.join(' · ')}</span>
                </div>
              </div>

              <div className="mt-5 border-t border-slate-100 pt-4 flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs leading-relaxed text-slate-700 flex-1 min-w-[200px]">
                  <strong className="font-semibold text-slate-900">Safe response:</strong> {pattern.whatToDo}
                </p>
                {linkedSample && (
                  <button
                    type="button"
                    onClick={() => onLoadSample(linkedSample)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <span>Test Example</span>
                    <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                )}
              </div>
            </article>
          );
        })}
      </div>
    </div>
  );
}
