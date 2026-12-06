import { useMemo, useState } from 'react';
import { AlertTriangle, Search, ShieldAlert, ShieldCheck, Trash2 } from 'lucide-react';
import type { RiskLevel, ScanHistoryItem } from '../types/scam';

interface RecentScansViewProps {
  history: ScanHistoryItem[];
  onOpenScan: (item: ScanHistoryItem) => void;
  onDeleteScan: (id: string) => void;
  onClearAll: () => void;
  onGoToAnalyzer: () => void;
}

export function RecentScansView({
  history,
  onOpenScan,
  onDeleteScan,
  onClearAll,
  onGoToAnalyzer,
}: RecentScansViewProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'all' | RiskLevel>('all');

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return history.filter((item) => {
      if (riskFilter !== 'all' && item.result.assessment.riskLevel !== riskFilter) {
        return false;
      }
      if (!q) return true;
      return (
        item.previewText.toLowerCase().includes(q) ||
        item.result.assessment.verdictTitle.toLowerCase().includes(q) ||
        item.result.assessment.scamCategory.toLowerCase().includes(q) ||
        item.result.assessment.impersonatedBrand.toLowerCase().includes(q) ||
        (item.url ?? '').toLowerCase().includes(q)
      );
    });
  }, [history, searchQuery, riskFilter]);

  if (history.length === 0) {
    return (
      <div className="rounded-xl border border-slate-200 bg-white p-10 text-center max-w-2xl mx-auto">
        <h2 className="text-lg font-semibold text-slate-900">No saved scans yet</h2>
        <p className="mt-2 text-sm text-slate-600">
          When you assess a suspicious message, URL, email, or screenshot, your assessment reports are stored locally in
          this browser so you can revisit them anytime.
        </p>
        <button
          type="button"
          onClick={onGoToAnalyzer}
          className="mt-5 inline-flex items-center justify-center rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors cursor-pointer"
        >
          Analyze Content
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">Recent Assessments</h1>
          <p className="mt-1 text-sm text-slate-600">
            Stored locally in your browser · <span className="tabular-nums">{history.length}</span> saved{' '}
            {history.length === 1 ? 'report' : 'reports'}
          </p>
        </div>

        <button
          type="button"
          onClick={onClearAll}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 hover:text-red-700 transition-colors cursor-pointer"
        >
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Clear History</span>
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search scans by keyword, brand, or URL..."
            className="w-full rounded-lg border border-slate-200 bg-white pl-9 pr-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
          />
        </div>

        <div className="flex items-center gap-1 rounded-lg bg-slate-200/70 p-1">
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'high', label: 'High Risk' },
              { id: 'moderate', label: 'Caution' },
              { id: 'low', label: 'Low Risk' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setRiskFilter(tab.id)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                riskFilter === tab.id
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table / List */}
      <div className="overflow-hidden rounded-xl border border-slate-200 bg-white divide-y divide-slate-100">
        {filtered.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            No scans match your current filter.
          </div>
        ) : (
          filtered.map((item) => {
            const { assessment } = item.result;
            const RiskIcon =
              assessment.riskLevel === 'high'
                ? ShieldAlert
                : assessment.riskLevel === 'moderate'
                  ? AlertTriangle
                  : ShieldCheck;
            const riskStyle =
              assessment.riskLevel === 'high'
                ? 'text-red-700'
                : assessment.riskLevel === 'moderate'
                  ? 'text-amber-700'
                  : 'text-emerald-700';
            const riskLabel =
              assessment.riskLevel === 'high'
                ? 'High Risk'
                : assessment.riskLevel === 'moderate'
                  ? 'Caution'
                  : 'Low Risk';

            return (
              <div
                key={item.id}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 hover:bg-slate-50/80 transition-colors"
              >
                <button
                  type="button"
                  onClick={() => onOpenScan(item)}
                  className="flex-1 min-w-0 text-left cursor-pointer"
                >
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${riskStyle}`}>
                      <RiskIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                      <span>{riskLabel}</span>
                    </span>
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <span className="text-xs text-slate-500">{assessment.scamCategory}</span>
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <span className="font-mono text-xs tabular-nums text-slate-500">
                      {assessment.riskScore}/100
                    </span>
                    <span className="text-slate-300" aria-hidden="true">·</span>
                    <span className="text-xs text-slate-400 tabular-nums">
                      {new Date(item.analyzedAt).toLocaleString()}
                    </span>
                  </div>
                  <p className="mt-1 text-sm font-semibold text-slate-900 truncate">
                    {assessment.verdictTitle}
                  </p>
                  <p className="mt-0.5 font-mono text-xs text-slate-500 truncate">
                    {item.previewText || item.url || 'Screenshot submission'}
                  </p>
                </button>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onOpenScan(item)}
                    className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer"
                  >
                    Open Report
                  </button>
                  <button
                    type="button"
                    onClick={() => onDeleteScan(item.id)}
                    aria-label="Delete scan from history"
                    className="rounded-lg p-2 text-slate-400 hover:bg-slate-100 hover:text-red-700 transition-colors cursor-pointer"
                  >
                    <Trash2 className="h-4 w-4" aria-hidden="true" />
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
