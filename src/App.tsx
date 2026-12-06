import { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Globe,
  Image as ImageIcon,
  Link2,
  Mail,
  MessageSquareWarning,
  ShieldCheck,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import type { AnalyzeResponse, InputChannel, ScanHistoryItem } from './types/scam';
import { SAMPLE_SCENARIOS, type SampleScenario } from './data/samples';
import { RiskReport } from './components/RiskReport';
import { RecentScansView } from './components/RecentScansView';
import { ScamPatternsView } from './components/ScamPatternsView';
import { SafetyGuideView } from './components/SafetyGuideView';

type ActiveTab = 'analyzer' | 'history' | 'patterns' | 'guide';

const HISTORY_STORAGE_KEY = 'trustlens_scan_history_v1';

const CHANNEL_OPTIONS: Array<{ id: InputChannel; label: string; icon: typeof MessageSquareWarning }> = [
  { id: 'message', label: 'Message / SMS', icon: MessageSquareWarning },
  { id: 'url', label: 'Website / URL', icon: Link2 },
  { id: 'email', label: 'Email', icon: Mail },
  { id: 'screenshot', label: 'Screenshot', icon: ImageIcon },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('analyzer');

  // Form State
  const [channel, setChannel] = useState<InputChannel>('message');
  const [content, setContent] = useState('');
  const [url, setUrl] = useState('');
  const [sender, setSender] = useState('');
  const [subject, setSubject] = useState('');
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [imageBase64, setImageBase64] = useState<string>('');
  const [imageMimeType, setImageMimeType] = useState<string>('');
  const [imageName, setImageName] = useState<string>('');
  const [webCheck, setWebCheck] = useState(true);
  const [deepReasoning, setDeepReasoning] = useState(false);

  // Assessment State
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeResponse | null>(null);
  const [analyzedTranscript, setAnalyzedTranscript] = useState('');

  // History State
  const [history, setHistory] = useState<ScanHistoryItem[]>(() => {
    try {
      const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
      if (!raw) return [];
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  });

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const textAreaRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history.slice(0, 30)));
    } catch {
      // Ignore storage quota issues
    }
  }, [history]);

  function resetScanForm() {
    setActiveTab('analyzer');
    setContent('');
    setUrl('');
    setSender('');
    setSubject('');
    clearImage();
    setResult(null);
    setError(null);
    setAnalyzedTranscript('');
    setTimeout(() => textAreaRef.current?.focus(), 50);
  }

  function clearImage() {
    setImagePreviewUrl(null);
    setImageBase64('');
    setImageMimeType('');
    setImageName('');
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  }

  function handleFileSelected(file: File | undefined) {
    if (!file) return;
    const allowed = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
    if (!allowed.includes(file.type)) {
      setError('Please upload a PNG, JPEG, WEBP, or GIF screenshot.');
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setError('Screenshot size must be under 5 MB.');
      return;
    }

    setError(null);
    const reader = new FileReader();
    reader.onload = () => {
      const dataUrl = typeof reader.result === 'string' ? reader.result : '';
      const commaIndex = dataUrl.indexOf(',');
      if (commaIndex === -1) return;
      setImagePreviewUrl(dataUrl);
      setImageBase64(dataUrl.slice(commaIndex + 1));
      setImageMimeType(file.type);
      setImageName(file.name);
      setChannel('screenshot');
    };
    reader.readAsDataURL(file);
  }

  function loadSample(sample: SampleScenario) {
    setActiveTab('analyzer');
    setChannel(sample.channel);
    setContent(sample.content);
    setUrl(sample.url ?? '');
    setSender(sample.sender ?? '');
    setSubject(sample.subject ?? '');
    clearImage();
    setError(null);
    setResult(null);
  }

  async function runAssessment(e?: React.FormEvent) {
    e?.preventDefault();
    if (isAnalyzing) return;

    const hasInput = Boolean(content.trim() || url.trim() || imageBase64);
    if (!hasInput) {
      setError('Paste a message, enter a suspicious URL, or upload a screenshot to assess.');
      return;
    }

    setIsAnalyzing(true);
    setError(null);

    const combinedTranscript = [
      sender.trim() ? `From: ${sender.trim()}` : '',
      subject.trim() ? `Subject: ${subject.trim()}` : '',
      url.trim() ? `URL: ${url.trim()}` : '',
      content.trim(),
    ]
      .filter(Boolean)
      .join('\n');

    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel,
          content: content.trim(),
          url: url.trim(),
          sender: sender.trim(),
          subject: subject.trim(),
          imageBase64: imageBase64 || undefined,
          imageMimeType: imageMimeType || undefined,
          webCheck,
          deepReasoning,
        }),
      });

      const data = (await res.json()) as AnalyzeResponse & { error?: string };
      if (!res.ok) {
        throw new Error(data.error || 'Unable to complete risk assessment.');
      }

      setResult(data);
      setAnalyzedTranscript(combinedTranscript);

      const newHistoryItem: ScanHistoryItem = {
        id: data.id,
        analyzedAt: data.analyzedAt,
        channel,
        previewText: content.trim() || subject.trim() || url.trim() || imageName || 'Screenshot analysis',
        sender: sender.trim() || undefined,
        subject: subject.trim() || undefined,
        url: url.trim() || undefined,
        hasImage: Boolean(imageBase64),
        result: data,
      };
      setHistory((prev) => [newHistoryItem, ...prev.filter((item) => item.id !== data.id)].slice(0, 30));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Something went wrong while analyzing.');
    } finally {
      setIsAnalyzing(false);
    }
  }

  function handleOpenHistoryItem(item: ScanHistoryItem) {
    setChannel(item.channel);
    setContent(item.previewText === 'Screenshot analysis' ? '' : item.previewText);
    setSender(item.sender ?? '');
    setSubject(item.subject ?? '');
    setUrl(item.url ?? '');
    clearImage();
    setResult(item.result);
    setAnalyzedTranscript(
      [
        item.sender ? `From: ${item.sender}` : '',
        item.subject ? `Subject: ${item.subject}` : '',
        item.url ? `URL: ${item.url}` : '',
        item.previewText,
      ]
        .filter(Boolean)
        .join('\n'),
    );
    setError(null);
    setActiveTab('analyzer');
  }

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur-xs">
        <div className="mx-auto flex max-w-[1360px] items-center justify-between gap-8 px-4 sm:px-6 h-16">
          {/* Zone 1: Single text element wordmark */}
          <button
            type="button"
            onClick={() => setActiveTab('analyzer')}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
          >
            TrustLens
          </button>

          {/* Zone 2: Clean single-line text navigation links */}
          <nav className="hidden md:flex items-center gap-7 text-sm font-medium">
            {(
              [
                { id: 'analyzer', label: 'Analyzer' },
                { id: 'history', label: 'Recent Scans' },
                { id: 'patterns', label: 'Scam Patterns' },
                { id: 'guide', label: 'Safety Guide' },
              ] as const
            ).map((navItem) => {
              const isActive = activeTab === navItem.id;
              return (
                <button
                  key={navItem.id}
                  type="button"
                  onClick={() => setActiveTab(navItem.id)}
                  className={`py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                    isActive
                      ? 'border-blue-700 text-slate-900'
                      : 'border-transparent text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {navItem.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={resetScanForm}
              className="rounded-lg bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              New Scan
            </button>
          </div>
        </div>

        {/* Compact Mobile Nav Strip (under 15% mobile sticky cap) */}
        <nav className="flex md:hidden items-center justify-around border-t border-slate-100 px-2 py-1.5 text-xs font-medium bg-white">
          {(
            [
              { id: 'analyzer', label: 'Analyzer' },
              { id: 'history', label: 'Recent' },
              { id: 'patterns', label: 'Patterns' },
              { id: 'guide', label: 'Guide' },
            ] as const
          ).map((navItem) => (
            <button
              key={navItem.id}
              type="button"
              onClick={() => setActiveTab(navItem.id)}
              className={`px-2.5 py-1 rounded-md whitespace-nowrap shrink-0 ${
                activeTab === navItem.id ? 'bg-slate-100 text-slate-900 font-semibold' : 'text-slate-600'
              }`}
            >
              {navItem.label}
            </button>
          ))}
        </nav>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-[1360px] flex-1 px-4 sm:px-6 py-6 sm:py-8">
        {activeTab === 'analyzer' && (
          <div className="space-y-6">
            {/* Compact Page Title */}
            <div className="max-w-3xl">
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 text-balance">
                Identify digital scams before you click, reply, or pay
              </h1>
              <p className="mt-1.5 text-sm sm:text-[15px] leading-relaxed text-slate-600">
                Paste a suspicious text, email, offer, or link—or upload a screenshot—to uncover red flags, inspect true
                destination domains, and get clear next steps.
              </p>
            </div>

            <div className="grid gap-6 lg:grid-cols-12 items-start">
              {/* Left Column: Input Workbench */}
              <div className="lg:col-span-5 rounded-xl border border-slate-200 bg-white p-5 sm:p-6 space-y-5">
                {/* Segmented Channel Tabs */}
                <div>
                  <label className="block text-xs font-semibold text-slate-700 mb-2">
                    Content Type
                  </label>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-1 rounded-lg bg-slate-100 p-1">
                    {CHANNEL_OPTIONS.map((opt) => {
                      const Icon = opt.icon;
                      const active = channel === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setChannel(opt.id)}
                          className={`flex items-center justify-center gap-1.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                            active
                              ? 'bg-white text-slate-900 shadow-xs'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                          <span>{opt.label.split(' ')[0]}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <form onSubmit={runAssessment} className="space-y-4">
                  {/* Email-specific fields */}
                  {channel === 'email' && (
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label htmlFor="sender-input" className="block text-xs font-medium text-slate-700 mb-1">
                          From / Sender (optional)
                        </label>
                        <input
                          id="sender-input"
                          type="text"
                          value={sender}
                          onChange={(e) => setSender(e.target.value)}
                          placeholder="e.g. Support <help@domain.com>"
                          className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
                        />
                      </div>
                      <div>
                        <label htmlFor="subject-input" className="block text-xs font-medium text-slate-700 mb-1">
                          Subject Line (optional)
                        </label>
                        <input
                          id="subject-input"
                          type="text"
                          value={subject}
                          onChange={(e) => setSubject(e.target.value)}
                          placeholder="e.g. Urgent: Account Verification"
                          className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
                        />
                      </div>
                    </div>
                  )}

                  {/* URL-specific field */}
                  {channel === 'url' && (
                    <div>
                      <label htmlFor="url-input" className="block text-xs font-medium text-slate-700 mb-1">
                        Suspicious Website or Link
                      </label>
                      <input
                        id="url-input"
                        type="text"
                        value={url}
                        onChange={(e) => setUrl(e.target.value)}
                        placeholder="https://example-login-verify.top/account"
                        className="w-full rounded-lg border border-slate-200 bg-white px-3 py-2 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
                      />
                    </div>
                  )}

                  {/* Screenshot Upload Area */}
                  {channel === 'screenshot' && (
                    <div>
                      <label className="block text-xs font-medium text-slate-700 mb-1.5">
                        Upload Screenshot (SMS, Email, Popup, or Website)
                      </label>
                      {imagePreviewUrl ? (
                        <div className="relative overflow-hidden rounded-lg border border-slate-200 bg-slate-50 p-2">
                          <img
                            src={imagePreviewUrl}
                            alt="Uploaded suspicious content screenshot"
                            className="max-h-56 w-full object-contain rounded"
                            referrerPolicy="no-referrer"
                          />
                          <div className="mt-2 flex items-center justify-between px-1 text-xs text-slate-600">
                            <span className="truncate font-mono">{imageName}</span>
                            <button
                              type="button"
                              onClick={clearImage}
                              className="inline-flex items-center gap-1 text-red-700 hover:underline shrink-0 ml-2 cursor-pointer"
                            >
                              <X className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Remove</span>
                            </button>
                          </div>
                        </div>
                      ) : (
                        <div
                          onDragOver={(e) => e.preventDefault()}
                          onDrop={(e) => {
                            e.preventDefault();
                            handleFileSelected(e.dataTransfer.files?.[0]);
                          }}
                          className="flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-300 bg-slate-50/70 px-4 py-7 text-center hover:border-blue-600 transition-colors"
                        >
                          <Upload className="h-6 w-6 text-slate-400" aria-hidden="true" />
                          <p className="mt-2 text-sm font-medium text-slate-700">
                            Drop a screenshot here, or{' '}
                            <button
                              type="button"
                              onClick={() => fileInputRef.current?.click()}
                              className="text-blue-700 hover:underline cursor-pointer"
                            >
                              browse files
                            </button>
                          </p>
                          <p className="mt-1 text-xs text-slate-500">PNG, JPEG, WEBP, or GIF up to 5 MB</p>
                          <input
                            ref={fileInputRef}
                            type="file"
                            accept="image/png,image/jpeg,image/webp,image/gif"
                            className="hidden"
                            onChange={(e) => handleFileSelected(e.target.files?.[0])}
                          />
                        </div>
                      )}
                    </div>
                  )}

                  {/* Main Text / Context Area */}
                  <div>
                    <label htmlFor="content-input" className="block text-xs font-medium text-slate-700 mb-1">
                      {channel === 'url'
                        ? 'Context (optional — where did you receive this link?)'
                        : channel === 'screenshot'
                          ? 'Additional Context (optional)'
                          : channel === 'email'
                            ? 'Email Body'
                            : 'Suspicious Message, Offer, or Social-Engineering Text'}
                    </label>
                    <textarea
                      ref={textAreaRef}
                      id="content-input"
                      rows={channel === 'screenshot' ? 3 : 6}
                      value={content}
                      onChange={(e) => setContent(e.target.value)}
                      placeholder={
                        channel === 'url'
                          ? 'e.g. Received by SMS claiming my parcel could not be delivered...'
                          : channel === 'screenshot'
                            ? 'e.g. Pop-up appeared while browsing and asked me to call support...'
                            : 'Paste the full message, offer, or link exactly as you received it...'
                      }
                      className="w-full rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-sm leading-relaxed text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
                    />
                  </div>

                  {/* Options */}
                  <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3 text-xs text-slate-600">
                    <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={webCheck}
                        onChange={(e) => setWebCheck(e.target.checked)}
                        className="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-700"
                      />
                      <span className="inline-flex items-center gap-1 font-medium text-slate-700">
                        <Globe className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                        Cross-check brand & domain on web
                      </span>
                    </label>

                    <label className="inline-flex items-center gap-2 cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={deepReasoning}
                        onChange={(e) => setDeepReasoning(e.target.checked)}
                        className="h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-700"
                      />
                      <span className="inline-flex items-center gap-1 font-medium text-slate-700">
                        <Sparkles className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
                        Deep reasoning
                      </span>
                    </label>
                  </div>

                  {error && (
                    <div
                      role="alert"
                      className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-xs text-red-800"
                    >
                      <AlertCircle className="h-4 w-4 shrink-0 mt-0.5 text-red-600" aria-hidden="true" />
                      <span>{error}</span>
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={isAnalyzing}
                    className="w-full rounded-lg bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:opacity-60 disabled:cursor-not-allowed transition-colors cursor-pointer"
                  >
                    {isAnalyzing ? 'Analyzing Risk Signals...' : 'Assess Risk'}
                  </button>
                </form>

                {/* Sample Scenarios */}
                <div className="border-t border-slate-100 pt-4">
                  <p className="text-xs font-medium text-slate-500 mb-2">Try a realistic example</p>
                  <div className="flex flex-wrap gap-1.5">
                    {SAMPLE_SCENARIOS.map((sample) => (
                      <button
                        key={sample.id}
                        type="button"
                        onClick={() => loadSample(sample)}
                        className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 hover:text-slate-900 transition-colors cursor-pointer"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Right Column: Live Assessment Output */}
              <div className="lg:col-span-7">
                {isAnalyzing ? (
                  <div className="rounded-xl border border-slate-200 bg-white p-6 space-y-5 animate-pulse">
                    <div className="space-y-3">
                      <div className="h-4 w-40 rounded bg-slate-200" />
                      <div className="h-7 w-3/4 rounded bg-slate-200" />
                      <div className="h-3 w-1/2 rounded bg-slate-100" />
                      <div className="h-2 w-full rounded bg-slate-100 mt-4" />
                    </div>
                    <div className="space-y-2 pt-4 border-t border-slate-100">
                      <div className="h-4 w-full rounded bg-slate-100" />
                      <div className="h-4 w-5/6 rounded bg-slate-100" />
                    </div>
                    <div className="grid gap-3 pt-4 border-t border-slate-100">
                      <div className="h-16 w-full rounded-lg bg-slate-100" />
                      <div className="h-16 w-full rounded-lg bg-slate-100" />
                    </div>
                    <p className="text-xs text-slate-500 text-center pt-1">
                      Inspecting domain anatomy, urgency cues, and social-engineering patterns...
                    </p>
                  </div>
                ) : result ? (
                  <RiskReport key={result.id} result={result} submittedText={analyzedTranscript} />
                ) : (
                  <div className="rounded-xl border border-slate-200 bg-white p-6 sm:p-8 space-y-6">
                    <div className="flex items-start gap-3">
                      <ShieldCheck className="h-6 w-6 text-blue-700 shrink-0 mt-0.5" aria-hidden="true" />
                      <div>
                        <h2 className="text-lg font-semibold text-slate-900">Ready to inspect suspicious content</h2>
                        <p className="mt-1 text-sm leading-relaxed text-slate-600">
                          Submit a message, email, URL, or screenshot on the left—or click any example scenario—to
                          generate a detailed risk breakdown.
                        </p>
                      </div>
                    </div>

                    <div className="grid gap-4 sm:grid-cols-2 border-t border-slate-100 pt-6">
                      <div className="space-y-1">
                        <h3 className="text-sm font-semibold text-slate-900">01. Domain & Link Forensics</h3>
                        <p className="text-xs leading-relaxed text-slate-600">
                          Separates deceptive subdomains from true registered owners, spotting lookalike spellings,
                          shorteners, and disposable TLDs.
                        </p>
                      </div>
                      <div className="space-y-1">
                        <h3 className="text-sm font-semibold text-slate-900">02. Social-Engineering Detection</h3>
                        <p className="text-xs leading-relaxed text-slate-600">
                          Identifies psychological triggers like artificial deadlines, fear of account closure, secrecy
                          requests, and too-good-to-be-true rewards.
                        </p>
                      </div>
                      <div className="space-y-1">
                        <h3 className="text-sm font-semibold text-slate-900">03. Screenshot Visual Analysis</h3>
                        <p className="text-xs leading-relaxed text-slate-600">
                          Reads text inside images, QR payment requests, fake invoices, and scareware browser pop-ups to
                          explain subtle visual spoofing.
                        </p>
                      </div>
                      <div className="space-y-1">
                        <h3 className="text-sm font-semibold text-slate-900">04. Actionable Safety Guidance</h3>
                        <p className="text-xs leading-relaxed text-slate-600">
                          Provides prioritized steps to verify safely, recovery actions if you already interacted, and a
                          follow-up advisor for specific questions.
                        </p>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'history' && (
          <RecentScansView
            history={history}
            onOpenScan={handleOpenHistoryItem}
            onDeleteScan={(id) => setHistory((prev) => prev.filter((item) => item.id !== id))}
            onClearAll={() => setHistory([])}
            onGoToAnalyzer={() => setActiveTab('analyzer')}
          />
        )}

        {activeTab === 'patterns' && <ScamPatternsView onLoadSample={loadSample} />}

        {activeTab === 'guide' && <SafetyGuideView onGoToAnalyzer={() => setActiveTab('analyzer')} />}
      </main>

      <footer className="border-t border-slate-200 bg-white">
        <div className="mx-auto flex max-w-[1360px] flex-wrap items-center justify-between gap-4 px-4 sm:px-6 py-4 text-xs text-slate-500">
          <span>TrustLens · AI-assisted scam assessment and verification guidance</span>
          <span>Always verify sensitive financial or account actions directly through official apps or known phone numbers.</span>
        </div>
      </footer>
    </div>
  );
}
