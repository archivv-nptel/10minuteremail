/**
 * Feature R25-F08: JMAP/IMAP Edge Bridge Protocol — Core Domain Service
 *
 * Implements:
 * - Deterministic JMAP state-token <-> IMAP UIDVALIDITY/HIGHESTMODSEQ translation
 * - Hard isolate CPU/RAM quota enforcement
 * - WebCrypto SHA-256 audit checksums and HMAC-SHA256 session signatures
 */
import type {
  BridgeCapability,
  BridgeProtocol,
  BridgeSessionStatus,
} from './jmap_imap_edge_bridge_protocol_schema.ts';
import {
  MAX_CPU_QUOTA_MS,
  MAX_RAM_QUOTA_MB,
  MIN_CPU_QUOTA_MS,
  MIN_RAM_QUOTA_MB,
} from './jmap_imap_edge_bridge_protocol_schema.ts';

export interface JmapImapStateCursor {
  jmapStateToken: string;
  uidValidity: number;
  highestModseq: number;
  imapCursor: string;
}

export type IsolateQuotaCheckResult =
  | { ok: true; cpuQuotaMs: number; ramQuotaMb: number }
  | { ok: false; code: string; message: string };

export interface BridgeSessionSignaturePayload {
  id: string;
  tenantId: string;
  protocol: BridgeProtocol;
  accountId: string;
  capabilities: readonly BridgeCapability[];
  imapUidValidity: number;
  highestModseq: number;
  cpuQuotaMs: number;
  ramQuotaMb: number;
  status: BridgeSessionStatus;
  version: number;
}

export interface BridgeSessionSignatures {
  auditChecksum: string;
  sessionHmac: string;
}

const MAX_UINT32 = 0xffffffff;
const JMAP_TOKEN_PATTERN = /^jmap:u?(\d+):m?(\d+)$/i;
const IMAP_CURSOR_PATTERN = /^UIDVALIDITY=(\d+);HIGHESTMODSEQ=(\d+)$/i;

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(payload),
  );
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
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(payload),
  );
  return bytesToHex(new Uint8Array(sig));
}

export async function deriveInitialUidValidity(
  tenantId: string,
  accountId: string,
): Promise<number> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(`f08-uidvalidity:${tenantId}:${accountId}`),
  );
  const view = new DataView(digest);
  const raw = view.getUint32(0, false) & 0x7fffffff;
  return raw === 0 ? 1 : raw;
}

export function translateImapToJmapState(
  uidValidity: number,
  highestModseq: number,
): JmapImapStateCursor {
  if (
    !Number.isInteger(uidValidity) ||
    uidValidity < 1 ||
    uidValidity > MAX_UINT32
  ) {
    throw new RangeError(
      'uidValidity must be a positive 32-bit unsigned integer (1..4294967295).',
    );
  }
  if (!Number.isSafeInteger(highestModseq) || highestModseq < 0) {
    throw new RangeError('highestModseq must be a non-negative integer.');
  }

  return {
    jmapStateToken: `jmap:u${String(uidValidity)}:m${String(highestModseq)}`,
    uidValidity,
    highestModseq,
    imapCursor: `UIDVALIDITY=${String(uidValidity)};HIGHESTMODSEQ=${String(highestModseq)}`,
  };
}

export function translateJmapToImapState(
  jmapStateToken: string,
  fallbackUidValidity?: number,
): JmapImapStateCursor {
  const trimmed = jmapStateToken.trim();
  if (trimmed.length === 0) {
    throw new Error('jmapStateToken must be a non-empty string.');
  }

  const jmapMatch = JMAP_TOKEN_PATTERN.exec(trimmed);
  if (jmapMatch) {
    const uidValidity = Number.parseInt(jmapMatch[1], 10);
    const highestModseq = Number.parseInt(jmapMatch[2], 10);
    return translateImapToJmapState(uidValidity, highestModseq);
  }

  const imapMatch = IMAP_CURSOR_PATTERN.exec(trimmed);
  if (imapMatch) {
    const uidValidity = Number.parseInt(imapMatch[1], 10);
    const highestModseq = Number.parseInt(imapMatch[2], 10);
    return translateImapToJmapState(uidValidity, highestModseq);
  }

  let uidAcc = 1;
  let modAcc = 0;
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    uidAcc = (uidAcc * 31 + code) % 0x7fffffff;
    modAcc = (modAcc * 17 + code + i) % 0x3fffffff;
  }

  const uidValidity =
    fallbackUidValidity !== undefined &&
    Number.isInteger(fallbackUidValidity) &&
    fallbackUidValidity >= 1 &&
    fallbackUidValidity <= MAX_UINT32
      ? fallbackUidValidity
      : uidAcc === 0
        ? 1
        : uidAcc;

  return translateImapToJmapState(uidValidity, modAcc);
}

export function enforceIsolateQuotas(
  cpuQuotaMs: number,
  ramQuotaMb: number,
): IsolateQuotaCheckResult {
  if (
    !Number.isInteger(cpuQuotaMs) ||
    cpuQuotaMs < MIN_CPU_QUOTA_MS ||
    cpuQuotaMs > MAX_CPU_QUOTA_MS
  ) {
    return {
      ok: false,
      code: 'F08_CPU_QUOTA_EXCEEDED',
      message: `cpuQuotaMs (${String(cpuQuotaMs)}) violates isolate bounds [${String(MIN_CPU_QUOTA_MS)}, ${String(MAX_CPU_QUOTA_MS)}].`,
    };
  }

  if (
    !Number.isInteger(ramQuotaMb) ||
    ramQuotaMb < MIN_RAM_QUOTA_MB ||
    ramQuotaMb > MAX_RAM_QUOTA_MB
  ) {
    return {
      ok: false,
      code: 'F08_RAM_QUOTA_EXCEEDED',
      message: `ramQuotaMb (${String(ramQuotaMb)}) violates isolate bounds [${String(MIN_RAM_QUOTA_MB)}, ${String(MAX_RAM_QUOTA_MB)}].`,
    };
  }

  return { ok: true, cpuQuotaMs, ramQuotaMb };
}

export async function signBridgeSession(
  payload: BridgeSessionSignaturePayload,
  signingSecret: string,
): Promise<BridgeSessionSignatures> {
  if (!signingSecret || signingSecret.trim().length === 0) {
    throw new Error('signingSecret must be a non-empty string.');
  }

  const canonical = [
    payload.tenantId,
    payload.id,
    payload.protocol,
    payload.accountId,
    [...payload.capabilities].sort().join(','),
    String(payload.imapUidValidity),
    String(payload.highestModseq),
    String(payload.cpuQuotaMs),
    String(payload.ramQuotaMb),
    payload.status,
    `v${String(payload.version)}`,
  ].join('|');

  const auditChecksum = await sha256Hex(canonical);
  const sessionHmac = await hmacSha256Hex(
    signingSecret,
    `${canonical}|${auditChecksum}`,
  );

  return { auditChecksum, sessionHmac };
}
