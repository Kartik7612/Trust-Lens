import type { RedFlag } from '../types/scam';

interface HighlightedTranscriptProps {
  text: string;
  redFlags: RedFlag[];
  onSelectFlag?: (flagIndex: number) => void;
}

interface TextSegment {
  text: string;
  flagIndex: number | null;
  severity?: 'high' | 'medium' | 'low';
}

export function HighlightedTranscript({ text, redFlags, onSelectFlag }: HighlightedTranscriptProps) {
  if (!text.trim()) return null;

  // Build non-overlapping ranges for matching verbatim evidenceQuotes
  const ranges: Array<{ start: number; end: number; flagIndex: number; severity: 'high' | 'medium' | 'low' }> = [];
  const lowerText = text.toLowerCase();

  redFlags.forEach((flag, idx) => {
    const quote = flag.evidenceQuote?.trim();
    if (!quote || quote.length < 3) return;
    const matchIndex = lowerText.indexOf(quote.toLowerCase());
    if (matchIndex === -1) return;

    const start = matchIndex;
    const end = matchIndex + quote.length;
    const overlaps = ranges.some((r) => !(end <= r.start || start >= r.end));
    if (!overlaps) {
      ranges.push({ start, end, flagIndex: idx, severity: flag.severity });
    }
  });

  ranges.sort((a, b) => a.start - b.start);

  const segments: TextSegment[] = [];
  let cursor = 0;

  for (const r of ranges) {
    if (r.start > cursor) {
      segments.push({ text: text.slice(cursor, r.start), flagIndex: null });
    }
    segments.push({
      text: text.slice(r.start, r.end),
      flagIndex: r.flagIndex,
      severity: r.severity,
    });
    cursor = r.end;
  }

  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor), flagIndex: null });
  }

  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 font-mono text-[13px] leading-relaxed text-slate-800 whitespace-pre-wrap break-words">
      {segments.map((seg, i) => {
        if (seg.flagIndex === null) {
          return <span key={i}>{seg.text}</span>;
        }
        const flag = redFlags[seg.flagIndex];
        const highlightStyles =
          seg.severity === 'high'
            ? 'bg-red-100/90 text-red-950 decoration-red-500'
            : seg.severity === 'medium'
              ? 'bg-amber-100/90 text-amber-950 decoration-amber-500'
              : 'bg-slate-200 text-slate-900 decoration-slate-500';

        return (
          <button
            key={i}
            type="button"
            onClick={() => onSelectFlag?.(seg.flagIndex!)}
            title={`${flag?.title ?? 'Flagged phrase'}: ${flag?.explanation ?? ''}`}
            className={`inline rounded px-1 py-0.5 font-medium underline decoration-2 underline-offset-2 transition-colors hover:brightness-95 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-blue-700 text-left ${highlightStyles}`}
          >
            {seg.text}
          </button>
        );
      })}
    </div>
  );
}
