import 'dotenv/config';
import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import { createServer as createViteServer } from 'vite';
import { extractDeterministicSignals, extractUrls, inspectUrl } from './server/forensics.ts';
import type {
  AnalyzeResponse,
  FollowUpMessage,
  InputChannel,
  ScamAssessment,
  WebGroundingSource,
} from './src/types/scam.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const MODEL_NAME = 'gemini-4-hydrogen';

const ALLOWED_IMAGE_TYPES = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/gif',
]);

function getAiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new Error('GEMINI_API_KEY_MISSING');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

const ASSESSMENT_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    riskLevel: {
      type: Type.STRING,
      description: 'Overall risk classification: "high", "moderate", or "low".',
    },
    riskScore: {
      type: Type.INTEGER,
      description: 'Numeric risk estimate from 0 (completely benign) to 100 (certain scam).',
    },
    verdictTitle: {
      type: Type.STRING,
      description: 'Concise 4-8 word verdict headline summarizing the finding.',
    },
    scamCategory: {
      type: Type.STRING,
      description:
        'Primary category such as "Phishing", "Fraudulent Website", "Fake Offer / Giveaway", "Business Email Compromise", "Tech Support Scam", "Financial / Crypto Fraud", "Impersonation / Social Engineering", "Legitimate / Low Risk", or "Uncertain".',
    },
    impersonatedBrand: {
      type: Type.STRING,
      description: 'Brand, bank, agency, or persona being impersonated, or "None detected".',
    },
    executiveSummary: {
      type: Type.STRING,
      description:
        'Clear 2-3 sentence explanation in plain language explaining what the content is doing and why it is risky or appears safe.',
    },
    redFlags: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          title: { type: Type.STRING },
          category: { type: Type.STRING },
          severity: {
            type: Type.STRING,
            description: '"high", "medium", or "low"',
          },
          evidenceQuote: {
            type: Type.STRING,
            description:
              'Exact short verbatim phrase or URL from the submitted input or screenshot text that shows this signal.',
          },
          explanation: {
            type: Type.STRING,
            description: 'Plain-language explanation of why this specific evidence is risky.',
          },
        },
        required: ['title', 'category', 'severity', 'evidenceQuote', 'explanation'],
      },
    },
    legitimacySignals: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: 'Signals that appear benign or authentic (to balance assessment and reduce false positives).',
    },
    socialEngineeringTactics: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          tactic: { type: Type.STRING },
          description: { type: Type.STRING },
        },
        required: ['tactic', 'description'],
      },
    },
    immediateActions: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          action: { type: Type.STRING },
          priority: {
            type: Type.STRING,
            description: '"critical", "recommended", or "verify"',
          },
          rationale: { type: Type.STRING },
        },
        required: ['action', 'priority', 'rationale'],
      },
    },
    ifAlreadyInteracted: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: 'Concrete recovery steps if the user already clicked, replied, or shared details.',
    },
    safeVerificationSteps: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
      description: 'How to independently verify the claim through trusted official channels.',
    },
    safeReplyGuidance: {
      type: Type.STRING,
      description: 'Guidance on whether to reply or ignore/block, plus a safe script if verification is appropriate.',
    },
  },
  required: [
    'riskLevel',
    'riskScore',
    'verdictTitle',
    'scamCategory',
    'impersonatedBrand',
    'executiveSummary',
    'redFlags',
    'legitimacySignals',
    'socialEngineeringTactics',
    'immediateActions',
    'ifAlreadyInteracted',
    'safeVerificationSteps',
    'safeReplyGuidance',
  ],
};

function sanitizeAssessment(raw: unknown): ScamAssessment {
  const data = (typeof raw === 'object' && raw !== null ? raw : {}) as Partial<ScamAssessment>;
  const riskLevel =
    data.riskLevel === 'high' || data.riskLevel === 'moderate' || data.riskLevel === 'low'
      ? data.riskLevel
      : 'moderate';
  const riskScore =
    typeof data.riskScore === 'number' && Number.isFinite(data.riskScore)
      ? Math.max(0, Math.min(100, Math.round(data.riskScore)))
      : riskLevel === 'high'
        ? 85
        : riskLevel === 'moderate'
          ? 50
          : 15;

  return {
    riskLevel,
    riskScore,
    verdictTitle: data.verdictTitle?.trim() || 'Risk Assessment Complete',
    scamCategory: data.scamCategory?.trim() || 'Uncertain',
    impersonatedBrand: data.impersonatedBrand?.trim() || 'None detected',
    executiveSummary:
      data.executiveSummary?.trim() ||
      'Review the detected indicators and verification steps below before interacting with this content.',
    redFlags: Array.isArray(data.redFlags) ? data.redFlags.slice(0, 10) : [],
    legitimacySignals: Array.isArray(data.legitimacySignals) ? data.legitimacySignals.slice(0, 8) : [],
    socialEngineeringTactics: Array.isArray(data.socialEngineeringTactics)
      ? data.socialEngineeringTactics.slice(0, 6)
      : [],
    immediateActions: Array.isArray(data.immediateActions) ? data.immediateActions.slice(0, 8) : [],
    ifAlreadyInteracted: Array.isArray(data.ifAlreadyInteracted) ? data.ifAlreadyInteracted.slice(0, 8) : [],
    safeVerificationSteps: Array.isArray(data.safeVerificationSteps) ? data.safeVerificationSteps.slice(0, 6) : [],
    safeReplyGuidance:
      data.safeReplyGuidance?.trim() || 'Do not engage or reply directly until verified via an independent channel.',
  };
}

async function runWebReputationLookup(
  ai: GoogleGenAI,
  params: { url?: string; content: string; sender?: string; subject?: string },
): Promise<{ summary?: string; sources: WebGroundingSource[] }> {
  const queryTarget = params.url?.trim() || params.subject?.trim() || params.sender?.trim() || params.content.slice(0, 160);
  if (!queryTarget) {
    return { sources: [] };
  }

  try {
    const response = await ai.models.generateContent({
      model: MODEL_NAME,
      contents: `Verify the domain, brand, or offer legitimacy for this suspicious item. Identify the real official website of any organization mentioned and note if there are known scam patterns or domain mismatches. Be concise (2-3 sentences). Input focus: ${queryTarget}`,
      config: {
        tools: [{ googleSearch: {} }],
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
      },
    });

    const chunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks ?? [];
    const sources: WebGroundingSource[] = [];
    const seen = new Set<string>();
    for (const chunk of chunks) {
      const web = (chunk as { web?: { uri?: string; title?: string } }).web;
      if (web?.uri && !seen.has(web.uri)) {
        seen.add(web.uri);
        sources.push({
          title: web.title || web.uri,
          uri: web.uri,
        });
      }
    }

    return {
      summary: response.text?.trim(),
      sources: sources.slice(0, 5),
    };
  } catch {
    return { sources: [] };
  }
}

function formatApiError(err: unknown): { status: number; message: string } {
  const message = err instanceof Error ? err.message : 'Unexpected server error';
  if (message === 'GEMINI_API_KEY_MISSING') {
    return {
      status: 503,
      message: 'Gemini API key is not configured. Add GEMINI_API_KEY in Settings > Secrets.',
    };
  }
  if (message.includes('API_KEY_INVALID') || message.includes('PERMISSION_DENIED') || message.includes('403')) {
    return {
      status: 403,
      message: 'The configured Gemini API key was rejected. Please verify GEMINI_API_KEY in Settings > Secrets.',
    };
  }
  if (message.includes('RESOURCE_EXHAUSTED') || message.includes('429')) {
    return {
      status: 429,
      message: 'Rate limit or quota reached for the Gemini API. Please wait a moment and try again.',
    };
  }
  return {
    status: 500,
    message: 'Unable to complete AI analysis right now. Please try again.',
  };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '8mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true });
  });

  app.post('/api/analyze', async (req, res) => {
    try {
      const body = req.body as {
        channel?: InputChannel;
        content?: string;
        url?: string;
        sender?: string;
        subject?: string;
        imageBase64?: string;
        imageMimeType?: string;
        deepReasoning?: boolean;
        webCheck?: boolean;
      };

      const channel: InputChannel =
        body.channel === 'url' || body.channel === 'email' || body.channel === 'screenshot' ? body.channel : 'message';
      const content = typeof body.content === 'string' ? body.content.trim().slice(0, 15000) : '';
      const url = typeof body.url === 'string' ? body.url.trim().slice(0, 2000) : '';
      const sender = typeof body.sender === 'string' ? body.sender.trim().slice(0, 320) : '';
      const subject = typeof body.subject === 'string' ? body.subject.trim().slice(0, 500) : '';
      const imageBase64 = typeof body.imageBase64 === 'string' ? body.imageBase64.trim() : '';
      const imageMimeType = typeof body.imageMimeType === 'string' ? body.imageMimeType.trim() : '';

      if (!content && !url && !imageBase64) {
        return res.status(400).json({
          error: 'Please provide a message, email text, suspicious URL, or screenshot to analyze.',
        });
      }

      if (imageBase64) {
        if (!ALLOWED_IMAGE_TYPES.has(imageMimeType)) {
          return res.status(400).json({
            error: 'Unsupported image format. Upload a PNG, JPEG, WEBP, or GIF screenshot.',
          });
        }
        if (imageBase64.length > 7_500_000) {
          return res.status(400).json({
            error: 'Screenshot file is too large. Please upload an image under 5 MB.',
          });
        }
      }

      const ai = getAiClient();

      // Local deterministic forensics
      const extractedUrls = extractUrls(`${subject}\n${content}`, url);
      const urlAnatomy = extractedUrls
        .map((u) => inspectUrl(u))
        .filter((item): item is NonNullable<typeof item> => item !== null);
      const deterministicSignals = extractDeterministicSignals({
        text: content,
        sender,
        subject,
        urlAnatomy,
      });

      const shouldRunWebCheck = Boolean(body.webCheck) && (Boolean(url) || urlAnatomy.length > 0 || content.length >= 20);
      const webCheckPromise = shouldRunWebCheck
        ? runWebReputationLookup(ai, { url, content, sender, subject })
        : Promise.resolve({ summary: undefined, sources: [] as WebGroundingSource[] });

      const forensicSummaryText = [
        `Submission Channel: ${channel}`,
        sender ? `Claimed Sender: ${sender}` : null,
        subject ? `Subject Line: ${subject}` : null,
        url ? `Submitted URL: ${url}` : null,
        content ? `Submitted Content:\n"""\n${content}\n"""` : null,
        urlAnatomy.length > 0
          ? `URL Structural Forensics:\n${urlAnatomy
              .map(
                (u) =>
                  `- Raw: ${u.raw} | Registered Domain: ${u.registeredDomain} | Subdomain: ${u.subdomain || '(none)'} | Protocol: ${u.protocol} | Anomalies: ${u.anomalies.length > 0 ? u.anomalies.join('; ') : 'None flagged locally'}`,
              )
              .join('\n')}`
          : null,
        deterministicSignals.length > 0
          ? `Deterministic Lexical Flags:\n${deterministicSignals.map((s) => `- ${s}`).join('\n')}`
          : null,
      ]
        .filter(Boolean)
        .join('\n\n');

      const systemInstruction = `You are TrustLens, an expert digital fraud, phishing, and social-engineering analyst helping everyday people and security teams assess suspicious messages, emails, websites, offers, and screenshots.

Your goals:
1. Accurately distinguish genuine scams/phishing/social engineering from legitimate communications (never cry wolf on clearly benign 2FA codes or official transactional notices unless genuine spoofing signals exist).
2. Explain clearly WHY content appears risky (or benign) in calm, plain, jargon-free language.
3. Quote exact verbatim phrases or URLs from the input in redFlags[].evidenceQuote whenever present in the text so the interface can highlight them directly. If analyzing an image screenshot, transcribe the exact visible risky text/URL into evidenceQuote.
4. Expose psychological social-engineering tactics (artificial urgency, fear of account loss, authority impersonation, scarcity/too-good-to-be-true greed, secrecy/isolation).
5. Give clear, prioritized, actionable guidance for both prevention and recovery if the user already interacted.
6. Never fabricate domain ownership or claim certainty if context is missing; state what would confirm legitimacy.`;

      const parts: Array<{ text: string } | { inlineData: { mimeType: string; data: string } }> = [];
      if (imageBase64) {
        parts.push({
          inlineData: {
            mimeType: imageMimeType,
            data: imageBase64,
          },
        });
      }
      parts.push({
        text: `Analyze the following suspicious content and return a structured risk assessment.\n\n${forensicSummaryText}`,
      });

      const thinkingLevel = body.deepReasoning ? ThinkingLevel.HIGH : ThinkingLevel.MEDIUM;

      const [geminiResponse, webLookup] = await Promise.all([
        ai.models.generateContent({
          model: MODEL_NAME,
          contents: { parts },
          config: {
            systemInstruction,
            thinkingConfig: { thinkingLevel },
            responseMimeType: 'application/json',
            responseSchema: ASSESSMENT_SCHEMA,
          },
        }),
        webCheckPromise,
      ]);

      const rawJson = (geminiResponse.text ?? '{}').trim();
      let parsed: unknown;
      try {
        parsed = JSON.parse(rawJson);
      } catch {
        return res.status(502).json({
          error: 'The AI assessment returned an unreadable format. Please retry the scan.',
        });
      }

      const assessment = sanitizeAssessment(parsed);

      const responsePayload: AnalyzeResponse = {
        id: crypto.randomUUID(),
        analyzedAt: new Date().toISOString(),
        channel,
        assessment,
        urlAnatomy,
        deterministicSignals,
        webVerificationSummary: webLookup.summary,
        webSources: webLookup.sources,
      };

      return res.json(responsePayload);
    } catch (err) {
      const mapped = formatApiError(err);
      return res.status(mapped.status).json({ error: mapped.message });
    }
  });

  app.post('/api/follow-up', async (req, res) => {
    try {
      const body = req.body as {
        question?: string;
        assessmentSummary?: string;
        scamCategory?: string;
        riskLevel?: string;
        impersonatedBrand?: string;
        history?: FollowUpMessage[];
      };

      const question = typeof body.question === 'string' ? body.question.trim().slice(0, 1200) : '';
      if (!question) {
        return res.status(400).json({ error: 'Please enter a follow-up question.' });
      }

      const ai = getAiClient();
      const historyLines = Array.isArray(body.history)
        ? body.history
            .slice(-6)
            .map((m) => `${m.role === 'user' ? 'User' : 'Advisor'}: ${String(m.text).slice(0, 800)}`)
            .join('\n')
        : '';

      const prompt = `Context of the analyzed item:
- Risk Level: ${body.riskLevel ?? 'unknown'}
- Category: ${body.scamCategory ?? 'unknown'}
- Impersonated Brand: ${body.impersonatedBrand ?? 'none'}
- Assessment Summary: ${body.assessmentSummary ?? ''}

${historyLines ? `Recent conversation:\n${historyLines}\n` : ''}
User's follow-up question: ${question}

Respond concisely in 2-5 clear sentences or short bulleted steps. Be calm, practical, and prioritize user safety (passwords, 2FA, bank fraud desks, device checks, avoiding further contact). Never ask for passwords or sensitive data.`;

      const response = await ai.models.generateContent({
        model: MODEL_NAME,
        contents: prompt,
        config: {
          systemInstruction:
            'You are TrustLens, a calm digital safety advisor answering follow-up questions about a scanned message, email, link, or screenshot. Give clear, actionable, realistic guidance.',
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      });

      return res.json({
        reply: response.text?.trim() || 'Avoid clicking any links or sharing codes, and verify directly through the official website or app.',
      });
    } catch (err) {
      const mapped = formatApiError(err);
      return res.status(mapped.status).json({ error: mapped.message });
    }
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`TrustLens server listening on http://localhost:${PORT}`);
  });
}

startServer();
