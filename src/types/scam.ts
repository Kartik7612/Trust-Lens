export type InputChannel = 'message' | 'url' | 'email' | 'screenshot';

export type RiskLevel = 'high' | 'moderate' | 'low';

export interface UrlAnatomy {
  raw: string;
  normalized: string;
  protocol: string;
  subdomain: string;
  registeredDomain: string;
  tld: string;
  pathAndQuery: string;
  anomalies: string[];
  isShortener: boolean;
  hasPunycode: boolean;
  hasIpHost: boolean;
  isInsecureHttp: boolean;
  lookalikeTarget?: string;
}

export interface RedFlag {
  title: string;
  category: string;
  severity: 'high' | 'medium' | 'low';
  evidenceQuote: string;
  explanation: string;
}

export interface SocialEngineeringTactic {
  tactic: string;
  description: string;
}

export interface ActionStep {
  action: string;
  priority: 'critical' | 'recommended' | 'verify';
  rationale: string;
}

export interface WebGroundingSource {
  title: string;
  uri: string;
}

export interface ScamAssessment {
  riskLevel: RiskLevel;
  riskScore: number;
  verdictTitle: string;
  scamCategory: string;
  impersonatedBrand: string;
  executiveSummary: string;
  redFlags: RedFlag[];
  legitimacySignals: string[];
  socialEngineeringTactics: SocialEngineeringTactic[];
  immediateActions: ActionStep[];
  ifAlreadyInteracted: string[];
  safeVerificationSteps: string[];
  safeReplyGuidance: string;
}

export interface AnalyzeResponse {
  id: string;
  analyzedAt: string;
  channel: InputChannel;
  assessment: ScamAssessment;
  urlAnatomy: UrlAnatomy[];
  deterministicSignals: string[];
  webVerificationSummary?: string;
  webSources: WebGroundingSource[];
}

export interface ScanHistoryItem {
  id: string;
  analyzedAt: string;
  channel: InputChannel;
  previewText: string;
  sender?: string;
  subject?: string;
  url?: string;
  hasImage: boolean;
  result: AnalyzeResponse;
}

export interface FollowUpMessage {
  role: 'user' | 'assistant';
  text: string;
}
