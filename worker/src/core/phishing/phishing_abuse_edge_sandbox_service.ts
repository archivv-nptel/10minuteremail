/**
 * Feature R25-F06: Phishing & Abuse Edge Sandbox — Risk Evaluation Service
 *
 * Implements:
 * - Homoglyph / punycode (`xn--` and mixed-script confusable) detection
 * - Suspicious URL, high-risk TLD, URL shortener, and IP-literal scoring
 * - Credential-harvesting keyword & urgency detection
 * - Dangerous attachment extension & double-extension detection
 * - Reciprocal Rank Fusion (RRF) score normalization (0-100) -> verdict
 * - Real WebCrypto SHA-256 audit checksums and HMAC-SHA256 quarantine seals
 */
import type {
  PhishingEvaluationResult,
  PhishingSignal,
  PhishingSignalCategory,
  PhishingSignalSeverity,
  PhishingVerdict,
  ScanEmailInput,
} from './phishing_abuse_edge_sandbox_schema.ts';

export interface EvaluatePhishingOptions {
  signingSecret: string;
  tenantId?: string;
  runId?: string;
  version?: number;
}

export interface AuditChecksumPayloadFields {
  tenantId: string;
  runId: string;
  senderEmail: string;
  subject: string;
  riskScore: number;
  verdict: PhishingVerdict;
  version: number;
  signalsHash: string;
}

export interface QuarantineHmacPayloadFields {
  tenantId: string;
  runId: string;
  senderEmail: string;
  riskScore: number;
  verdict: PhishingVerdict;
}

const RRF_K = 6;

const SEVERITY_CONFIG: Record<
  PhishingSignalSeverity,
  { rank: number; weight: number }
> = {
  critical: { rank: 1, weight: 3.5 },
  high: { rank: 2, weight: 2.8 },
  medium: { rank: 4, weight: 1.8 },
  low: { rank: 8, weight: 1.0 },
};

const SUSPICIOUS_TLDS = new Set<string>([
  'zip',
  'mov',
  'xyz',
  'top',
  'click',
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'work',
  'pw',
  'buzz',
  'loan',
  'ru',
  'cn',
]);

const URL_SHORTENERS = new Set<string>([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'rb.gy',
  'is.gd',
  'ow.ly',
  'shorturl.at',
]);

const CRITICAL_ATTACHMENT_EXTENSIONS = new Set<string>([
  '.exe',
  '.scr',
  '.iso',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.hta',
  '.lnk',
  '.msi',
]);

const HIGH_RISK_ATTACHMENT_EXTENSIONS = new Set<string>([
  '.html',
  '.htm',
  '.js',
  '.jar',
  '.img',
]);

const CREDENTIAL_PATTERNS: ReadonlyArray<{ pattern: RegExp; label: string }> = [
  { pattern: /\bverify\s+your\s+account\b/i, label: 'verify your account' },
  { pattern: /\bconfirm\s+your\s+password\b/i, label: 'confirm your password' },
  { pattern: /\baccount\s+(?:has\s+been\s+)?suspended\b/i, label: 'account suspended' },
  { pattern: /\burgent\s+action\s+required\b/i, label: 'urgent action required' },
  { pattern: /\breset\s+your\s+password\b/i, label: 'reset your password' },
  { pattern: /\benter\s+your\s+credentials\b/i, label: 'enter your credentials' },
  { pattern: /\b(?:mfa|2fa|otp|one-time)\s+(?:code|passcode)\b/i, label: 'mfa/otp code request' },
  { pattern: /\bwire\s+transfer\b/i, label: 'wire transfer' },
  { pattern: /\bupdate\s+(?:your\s+)?billing\b/i, label: 'update billing' },
  { pattern: /\bunauthorized\s+login\b/i, label: 'unauthorized login' },
  { pattern: /\bclick\s+here\s+to\s+verify\b/i, label: 'click here to verify' },
  { pattern: /\b(?:social\s+security|ssn)\b/i, label: 'ssn solicitation' },
];

const LOOKALIKE_BRAND_PATTERNS: ReadonlyArray<RegExp> = [
  /\bpaypa1\b/i,
  /\bmicros0ft\b/i,
  /\brnicrosoft\b/i,
  /\bg00gle\b/i,
  /\bapp1e\b/i,
  /\bamaz0n\b/i,
];

const URL_EXTRACT_REGEX = /https?:\/\/[^\s<>"')]+/gi;
const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const LATIN_REGEX = /[A-Za-z]/;
const CYRILLIC_OR_GREEK_REGEX = /[\u0370-\u03FF\u0400-\u04FF]/;
const NON_ASCII_REGEX = /[^\x20-\x7E]/;

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function sha256Hex(payload: string): Promise<string> {
  const encoded = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(new Uint8Array(digest));
}

export async function hmacSha256Hex(
  secret: string,
  payload: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(payload),
  );
  return bytesToHex(new Uint8Array(signature));
}

export async function verifyHmacSha256Hex(
  secret: string,
  payload: string,
  expectedHex: string,
): Promise<boolean> {
  const actualHex = await hmacSha256Hex(secret, payload);
  if (actualHex.length !== expectedHex.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < actualHex.length; i += 1) {
    diff |= actualHex.charCodeAt(i) ^ expectedHex.charCodeAt(i);
  }
  return diff === 0;
}

export function buildAuditChecksumPayload(
  fields: AuditChecksumPayloadFields,
): string {
  return [
    fields.tenantId,
    fields.runId,
    fields.senderEmail.toLowerCase(),
    fields.subject,
    String(fields.riskScore),
    fields.verdict,
    `v${String(fields.version)}`,
    fields.signalsHash,
  ].join('|');
}

export function buildQuarantineHmacPayload(
  fields: QuarantineHmacPayloadFields,
): string {
  return [
    fields.tenantId,
    fields.runId,
    fields.senderEmail.toLowerCase(),
    String(fields.riskScore),
    fields.verdict,
  ].join('|');
}

function makeSignal(
  code: string,
  category: PhishingSignalCategory,
  severity: PhishingSignalSeverity,
  detail: string,
): PhishingSignal {
  const cfg = SEVERITY_CONFIG[severity];
  const contribution = Number(((cfg.weight / (RRF_K + cfg.rank)) * 100).toFixed(2));
  return {
    code,
    category,
    severity,
    rank: cfg.rank,
    scoreContribution: contribution,
    detail,
  };
}

function extractDomainFromEmail(email: string): string {
  const atIndex = email.lastIndexOf('@');
  if (atIndex === -1 || atIndex === email.length - 1) return '';
  return email.slice(atIndex + 1).trim();
}

function extractUrlsFromText(bodyText: string): string[] {
  const matches = bodyText.match(URL_EXTRACT_REGEX);
  return matches ? matches : [];
}

function parseHostnameSafe(rawUrl: string): {
  host: string;
  hasUserInfo: boolean;
  protocol: string;
} | null {
  try {
    const parsed = new URL(rawUrl);
    return {
      host: parsed.hostname,
      hasUserInfo: parsed.username.length > 0 || parsed.password.length > 0,
      protocol: parsed.protocol,
    };
  } catch {
    return null;
  }
}

function isIpLiteralHost(host: string): boolean {
  if (host.startsWith('[') && host.endsWith(']')) {
    return true;
  }
  if (!IPV4_REGEX.test(host)) {
    return false;
  }
  const parts = host.split('.');
  return parts.every((part) => {
    const num = Number(part);
    return Number.isInteger(num) && num >= 0 && num <= 255;
  });
}

function hasPunycodeLabel(host: string): boolean {
  return host
    .toLowerCase()
    .split('.')
    .some((label) => label.startsWith('xn--'));
}

function hasMixedScriptConfusable(text: string): boolean {
  if (LATIN_REGEX.test(text) && CYRILLIC_OR_GREEK_REGEX.test(text)) {
    return true;
  }
  return NON_ASCII_REGEX.test(text) && LATIN_REGEX.test(text);
}

function scoreToVerdict(riskScore: number): PhishingVerdict {
  if (riskScore >= 75) return 'block';
  if (riskScore >= 35) return 'quarantine';
  return 'allow';
}

export async function evaluatePhishingRisk(
  input: ScanEmailInput,
  optionsOrSecret: string | EvaluatePhishingOptions,
): Promise<PhishingEvaluationResult> {
  const options: EvaluatePhishingOptions =
    typeof optionsOrSecret === 'string'
      ? { signingSecret: optionsOrSecret }
      : optionsOrSecret;

  if (!options.signingSecret || options.signingSecret.trim().length === 0) {
    throw new Error('signingSecret is required for phishing risk evaluation.');
  }

  const tenantId = options.tenantId ?? 'default';
  const runId = options.runId ?? 'ephemeral';
  const version = options.version ?? 1;

  const signals: PhishingSignal[] = [];
  const seenCodes = new Set<string>();

  const addSignal = (
    code: string,
    category: PhishingSignalCategory,
    severity: PhishingSignalSeverity,
    detail: string,
  ): void => {
    if (seenCodes.has(code)) return;
    seenCodes.add(code);
    signals.push(makeSignal(code, category, severity, detail));
  };

  // 1. Homoglyph & Punycode detection (sender domain + URL hosts)
  const senderDomain = extractDomainFromEmail(input.senderEmail);
  if (senderDomain.length > 0) {
    if (hasMixedScriptConfusable(senderDomain)) {
      addSignal(
        'HOMOGLYPH_MIXED_SCRIPT_SENDER',
        'homoglyph',
        'critical',
        `Sender domain "${senderDomain}" contains mixed-script Unicode confusables.`,
      );
    }
    if (hasPunycodeLabel(senderDomain)) {
      addSignal(
        'HOMOGLYPH_PUNYCODE_SENDER',
        'homoglyph',
        'high',
        `Sender domain "${senderDomain}" uses punycode (xn--) encoding.`,
      );
    }
    if (LOOKALIKE_BRAND_PATTERNS.some((re) => re.test(senderDomain))) {
      addSignal(
        'HOMOGLYPH_BRAND_SPOOF_SENDER',
        'homoglyph',
        'high',
        `Sender domain "${senderDomain}" matches a known lookalike brand spoof pattern.`,
      );
    }
  }

  // 2. URL, TLD, IP-literal & host homoglyph analysis
  const allUrls = Array.from(
    new Set([...input.urls, ...extractUrlsFromText(input.bodyText)]),
  );

  for (const rawUrl of allUrls) {
    const parsed = parseHostnameSafe(rawUrl);
    if (!parsed) {
      addSignal(
        'URL_MALFORMED',
        'url',
        'low',
        `Malformed URL detected: "${rawUrl.slice(0, 80)}".`,
      );
      continue;
    }

    const hostLower = parsed.host.toLowerCase();

    if (hasMixedScriptConfusable(rawUrl) || hasMixedScriptConfusable(parsed.host)) {
      addSignal(
        'HOMOGLYPH_MIXED_SCRIPT_URL',
        'homoglyph',
        'critical',
        `URL host "${parsed.host}" contains mixed-script Unicode confusables.`,
      );
    }
    if (hasPunycodeLabel(hostLower)) {
      addSignal(
        'HOMOGLYPH_PUNYCODE_URL',
        'homoglyph',
        'high',
        `URL host "${hostLower}" uses punycode (xn--) encoding.`,
      );
    }
    if (isIpLiteralHost(hostLower)) {
      addSignal(
        'URL_IP_LITERAL',
        'url',
        'high',
        `URL uses a raw IP-literal host "${hostLower}".`,
      );
    }
    if (parsed.hasUserInfo) {
      addSignal(
        'URL_USERINFO_OBFUSCATION',
        'url',
        'high',
        `URL contains "@" userinfo credential obfuscation targeting "${hostLower}".`,
      );
    }

    const hostLabels = hostLower.split('.');
    const tld = hostLabels.length >= 2 ? hostLabels[hostLabels.length - 1] : '';
    if (tld.length > 0 && SUSPICIOUS_TLDS.has(tld)) {
      addSignal(
        'URL_SUSPICIOUS_TLD',
        'url',
        'medium',
        `URL host "${hostLower}" uses high-abuse TLD ".${tld}".`,
      );
    }

    if (URL_SHORTENERS.has(hostLower)) {
      addSignal(
        'URL_SHORTENER',
        'url',
        'low',
        `URL uses link shortener "${hostLower}".`,
      );
    }

    if (hostLabels.length >= 5) {
      addSignal(
        'URL_EXCESSIVE_SUBDOMAINS',
        'url',
        'medium',
        `URL host "${hostLower}" has excessive subdomain nesting (${String(hostLabels.length)} labels).`,
      );
    }
  }

  // 3. Credential-harvesting keyword detection
  const combinedText = `${input.subject}\n${input.bodyText}`;
  const matchedCredentials: string[] = [];
  for (const entry of CREDENTIAL_PATTERNS) {
    if (entry.pattern.test(combinedText)) {
      matchedCredentials.push(entry.label);
    }
  }
  if (matchedCredentials.length >= 2) {
    addSignal(
      'CREDENTIAL_HARVESTING_MULTI',
      'credential',
      'high',
      `Multiple credential-harvesting indicators detected: ${matchedCredentials.slice(0, 4).join(', ')}.`,
    );
  } else if (matchedCredentials.length === 1) {
    addSignal(
      'CREDENTIAL_HARVESTING_SINGLE',
      'credential',
      'medium',
      `Credential-harvesting indicator detected: ${matchedCredentials[0]}.`,
    );
  }

  // 4. Dangerous attachment extension detection
  for (const attachment of input.attachments) {
    const lowerName = attachment.filename.toLowerCase();
    const parts = lowerName.split('.');
    const lastExt = parts.length >= 2 ? `.${parts[parts.length - 1]}` : '';
    const hasDoubleExt =
      parts.length >= 3 &&
      (CRITICAL_ATTACHMENT_EXTENSIONS.has(lastExt) ||
        HIGH_RISK_ATTACHMENT_EXTENSIONS.has(lastExt));

    if (hasDoubleExt) {
      addSignal(
        'ATTACHMENT_DOUBLE_EXTENSION',
        'attachment',
        'critical',
        `Attachment "${attachment.filename}" uses deceptive double extension (${lastExt}).`,
      );
    } else if (CRITICAL_ATTACHMENT_EXTENSIONS.has(lastExt)) {
      addSignal(
        'ATTACHMENT_CRITICAL_EXTENSION',
        'attachment',
        'critical',
        `Attachment "${attachment.filename}" has dangerous executable/archive extension "${lastExt}".`,
      );
    } else if (HIGH_RISK_ATTACHMENT_EXTENSIONS.has(lastExt)) {
      addSignal(
        'ATTACHMENT_HIGH_RISK_EXTENSION',
        'attachment',
        'high',
        `Attachment "${attachment.filename}" has dangerous active-content extension "${lastExt}".`,
      );
    }
  }

  // Reciprocal Rank Fusion (RRF) normalization to 0-100
  let rrfSum = 0;
  for (const signal of signals) {
    const cfg = SEVERITY_CONFIG[signal.severity];
    rrfSum += cfg.weight / (RRF_K + cfg.rank);
  }
  const riskScore = Math.min(100, Math.max(0, Math.round(rrfSum * 100)));
  const verdict = scoreToVerdict(riskScore);

  const signalsHash = await sha256Hex(JSON.stringify(signals));
  const auditChecksum = await sha256Hex(
    buildAuditChecksumPayload({
      tenantId,
      runId,
      senderEmail: input.senderEmail,
      subject: input.subject,
      riskScore,
      verdict,
      version,
      signalsHash,
    }),
  );
  const quarantineHmac = await hmacSha256Hex(
    options.signingSecret,
    buildQuarantineHmacPayload({
      tenantId,
      runId,
      senderEmail: input.senderEmail,
      riskScore,
      verdict,
    }),
  );

  return {
    riskScore,
    verdict,
    signals,
    auditChecksum,
    quarantineHmac,
  };
}
