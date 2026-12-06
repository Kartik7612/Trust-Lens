import type { UrlAnatomy } from '../src/types/scam.ts';

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'rb.gy',
  'is.gd',
  'cutt.ly',
  'shorturl.at',
  'ow.ly',
  'goo.gl',
  'buff.ly',
  'tiny.cc',
  'rebrand.ly',
  's.id',
  'lnkd.in',
  'clk.im',
]);

const HIGH_ABUSE_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'loan',
  'win',
  'icu',
  'vip',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'work',
  'support',
  'cam',
  'cfd',
  'sbs',
  'buzz',
  'rest',
  'monster',
]);

const KNOWN_BRANDS: Array<{ brand: string; officialDomains: string[]; keywords: string[] }> = [
  { brand: 'PayPal', officialDomains: ['paypal.com'], keywords: ['paypal', 'paypa1', 'paypai', 'payp4l'] },
  { brand: 'Apple', officialDomains: ['apple.com', 'icloud.com'], keywords: ['apple', 'app1e', 'icloud', 'icl0ud'] },
  { brand: 'Microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'], keywords: ['microsoft', 'micros0ft', 'mircosoft', 'office365', 'onedrive'] },
  { brand: 'Google', officialDomains: ['google.com', 'gmail.com', 'accounts.google.com'], keywords: ['google', 'g00gle', 'googIe', 'gmail'] },
  { brand: 'Amazon', officialDomains: ['amazon.com', 'amazon.co.uk'], keywords: ['amazon', 'arnazon', 'amaz0n', 'amazn'] },
  { brand: 'Chase Bank', officialDomains: ['chase.com'], keywords: ['chase', 'chas3'] },
  { brand: 'Bank of America', officialDomains: ['bankofamerica.com'], keywords: ['bankofamerica', 'bofa'] },
  { brand: 'Wells Fargo', officialDomains: ['wellsfargo.com'], keywords: ['wellsfargo', 'we11sfargo'] },
  { brand: 'USPS', officialDomains: ['usps.com'], keywords: ['usps'] },
  { brand: 'FedEx', officialDomains: ['fedex.com'], keywords: ['fedex', 'f3dex'] },
  { brand: 'DHL', officialDomains: ['dhl.com'], keywords: ['dhl'] },
  { brand: 'Coinbase', officialDomains: ['coinbase.com'], keywords: ['coinbase', 'c0inbase'] },
  { brand: 'Binance', officialDomains: ['binance.com'], keywords: ['binance', 'b1nance'] },
  { brand: 'MetaMask', officialDomains: ['metamask.io'], keywords: ['metamask'] },
  { brand: 'Netflix', officialDomains: ['netflix.com'], keywords: ['netflix', 'netf1ix'] },
  { brand: 'IRS / Tax Agency', officialDomains: ['irs.gov'], keywords: ['irs-gov', 'irsrefund', 'irs'] },
];

const FREE_EMAIL_PROVIDERS = new Set([
  'gmail.com',
  'yahoo.com',
  'hotmail.com',
  'outlook.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'mail.com',
  'yandex.com',
  'icloud.com',
]);

const URL_REGEX = /(?:https?:\/\/|www\.)[^\s<>"')]+/gi;

function isIpAddress(host: string): boolean {
  const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
  const ipv6 = /^\[?[0-9a-fA-F:]+\]?$/;
  return ipv4.test(host) || (host.includes(':') && ipv6.test(host));
}

function splitDomain(hostname: string): { subdomain: string; registeredDomain: string; tld: string } {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 1) {
    return { subdomain: '', registeredDomain: hostname.toLowerCase(), tld: '' };
  }
  if (parts.length === 2) {
    return { subdomain: '', registeredDomain: parts.join('.'), tld: parts[1] };
  }
  // Handle common two-part public suffixes such as co.uk, com.au
  const secondLast = parts[parts.length - 2];
  const last = parts[parts.length - 1];
  const isTwoPartSuffix = (secondLast === 'co' || secondLast === 'com' || secondLast === 'org' || secondLast === 'gov') && last.length === 2;
  if (isTwoPartSuffix && parts.length >= 3) {
    return {
      subdomain: parts.slice(0, -3).join('.'),
      registeredDomain: parts.slice(-3).join('.'),
      tld: `${secondLast}.${last}`,
    };
  }
  return {
    subdomain: parts.slice(0, -2).join('.'),
    registeredDomain: parts.slice(-2).join('.'),
    tld: last,
  };
}

export function extractUrls(text: string, explicitUrl?: string): string[] {
  const candidates = new Set<string>();
  if (explicitUrl && explicitUrl.trim()) {
    candidates.add(explicitUrl.trim());
  }
  const matches = text.match(URL_REGEX) ?? [];
  for (const m of matches) {
    const cleaned = m.replace(/[.,;!?)]+$/, '');
    if (cleaned) {
      candidates.add(cleaned);
    }
  }
  return Array.from(candidates).slice(0, 10);
}

export function inspectUrl(rawUrl: string): UrlAnatomy | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return null;

  const lower = trimmed.toLowerCase();
  if (lower.startsWith('javascript:') || lower.startsWith('data:')) {
    return {
      raw: trimmed,
      normalized: trimmed,
      protocol: lower.split(':')[0] + ':',
      subdomain: '',
      registeredDomain: 'executable-uri',
      tld: '',
      pathAndQuery: '',
      anomalies: ['Executable URI scheme (javascript: or data:) designed to run script or conceal payloads.'],
      isShortener: false,
      hasPunycode: false,
      hasIpHost: false,
      isInsecureHttp: true,
    };
  }

  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase();
  const hasIpHost = isIpAddress(hostname);
  const hasPunycode = hostname.includes('xn--') || /[^\x00-\x7F]/.test(rawUrl);
  const isInsecureHttp = parsed.protocol === 'http:';
  const { subdomain, registeredDomain, tld } = hasIpHost
    ? { subdomain: '', registeredDomain: hostname, tld: '' }
    : splitDomain(hostname);

  const isShortener = URL_SHORTENERS.has(registeredDomain);
  const anomalies: string[] = [];

  if (parsed.username || parsed.password || trimmed.includes('@')) {
    anomalies.push('Contains "@" userinfo syntax, which can disguise the true destination domain.');
  }
  if (hasIpHost) {
    anomalies.push('Uses a raw IP address instead of a registered domain name.');
  }
  if (hasPunycode) {
    anomalies.push('Contains Punycode (xn--) or non-ASCII characters (potential homograph spoofing).');
  }
  if (isInsecureHttp) {
    anomalies.push('Uses unencrypted HTTP instead of HTTPS.');
  }
  if (isShortener) {
    anomalies.push(`Uses URL shortener (${registeredDomain}), hiding the final destination.`);
  }
  if (HIGH_ABUSE_TLDS.has(tld)) {
    anomalies.push(`Top-level domain (.${tld}) is frequently associated with disposable scam campaigns.`);
  }
  if (subdomain && subdomain.split('.').length >= 2) {
    anomalies.push(`Deep subdomain nesting (${subdomain}) often used to mimic trusted domains.`);
  }
  if (parsed.port && parsed.port !== '443' && parsed.port !== '80') {
    anomalies.push(`Uses non-standard network port (:${parsed.port}).`);
  }

  const fullHostAndPath = `${hostname}${parsed.pathname}`.toLowerCase();
  let lookalikeTarget: string | undefined;
  for (const entry of KNOWN_BRANDS) {
    const isOfficial = entry.officialDomains.some(
      (official) => registeredDomain === official || hostname === official || hostname.endsWith(`.${official}`),
    );
    if (isOfficial) continue;

    const matchedKeyword = entry.keywords.find((kw) => fullHostAndPath.includes(kw));
    if (matchedKeyword) {
      lookalikeTarget = entry.brand;
      anomalies.push(
        `References "${entry.brand}" (${matchedKeyword}) outside official domains (${entry.officialDomains.join(', ')}).`,
      );
      break;
    }
  }

  return {
    raw: trimmed,
    normalized: parsed.toString(),
    protocol: parsed.protocol,
    subdomain,
    registeredDomain,
    tld,
    pathAndQuery: `${parsed.pathname}${parsed.search}${parsed.hash}`,
    anomalies,
    isShortener,
    hasPunycode,
    hasIpHost,
    isInsecureHttp,
    lookalikeTarget,
  };
}

export function extractDeterministicSignals(params: {
  text: string;
  sender?: string;
  subject?: string;
  urlAnatomy: UrlAnatomy[];
}): string[] {
  const signals: string[] = [];
  const combined = `${params.subject ?? ''}\n${params.text}`.toLowerCase();

  if (params.sender && params.sender.trim()) {
    const senderRaw = params.sender.trim();
    const emailMatch = senderRaw.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    if (emailMatch) {
      const emailAddr = emailMatch[1].toLowerCase();
      const domain = emailAddr.split('@')[1] ?? '';
      if (FREE_EMAIL_PROVIDERS.has(domain)) {
        for (const entry of KNOWN_BRANDS) {
          if (entry.keywords.some((kw) => senderRaw.toLowerCase().includes(kw) || combined.includes(kw))) {
            signals.push(
              `Sender uses free webmail (${domain}) while referencing ${entry.brand}, which officially uses ${entry.officialDomains.join(', ')}.`,
            );
            break;
          }
        }
      }
      // Check if display name contains a different email or domain than actual sender address
      const displayPart = senderRaw.replace(emailMatch[0], '').toLowerCase();
      if (displayPart.includes('@') || /\.(com|org|net|gov)\b/.test(displayPart)) {
        if (!displayPart.includes(domain)) {
          signals.push(`Sender display name references a different domain than the actual email domain (${domain}).`);
        }
      }
    }
  }

  for (const u of params.urlAnatomy) {
    for (const anomaly of u.anomalies) {
      signals.push(`URL (${u.registeredDomain}): ${anomaly}`);
    }
  }

  if (/\b(gift\s*card|itunes\s*card|steam\s*card|google\s*play\s*card|zelle|venmo|cash\s*app|wire\s*transfer|western\s*union|bitcoin|usdt|eth|seed\s*phrase|recovery\s*phrase|12[- ]word|24[- ]word)\b/i.test(combined)) {
    signals.push('Mentions irreversible payment methods (gift cards, crypto, wire transfer) or wallet seed phrases.');
  }

  if (/\b(suspended|locked|unauthorized\s+access|verify\s+within|24\s*hours|immediately|final\s+notice|legal\s+action|warrant|account\s+closure|terminated)\b/i.test(combined)) {
    signals.push('Uses high-urgency or threat language ("suspended", "immediately", "final notice", "legal action").');
  }

  if (/\b(otp|one[- ]time\s+passcode|verification\s+code|pin|ssn|social\s+security|routing\s+number|cvv|password)\b/i.test(combined)) {
    signals.push('Requests or references sensitive credentials, passcodes, or personal financial identifiers.');
  }

  return Array.from(new Set(signals));
}
