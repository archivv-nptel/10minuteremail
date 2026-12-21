/**
 * Feature R25-F07: Transactional Template & Batch API — Core Service
 *
 * Implements:
 * - Safe Mustache {{var}} template rendering with HTML entity escaping to prevent XSS
 * - Deterministic detection of missing template variables
 * - Exponential backoff with deterministic bounded jitter (baseMs * 2^attempt + jitter)
 * - Real WebCrypto SHA-256 audit checksums and HMAC-SHA256 webhook signatures
 *   (ONLY crypto.subtle — zero FNV-1a/MD5, zero node:crypto)
 */

import {
  MAX_MAX_RETRIES,
  MIN_MAX_RETRIES,
} from './transactional_template_batch_api_schema.ts';

export interface RenderedTemplateResult {
  rendered: string;
  missingVariables: string[];
  escapedCount: number;
}

export interface BackoffOptions {
  baseMs?: number;
  maxJitterMs?: number;
  seed?: string;
}

const MUSTACHE_TOKEN_REGEX = /\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g;

const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch] ?? ch);
}

export class TransactionalRenderBudgetError extends Error {}

export function renderTemplateSafely(
  template: string,
  variables: Record<string, string> = {},
  maxLength = Number.POSITIVE_INFINITY,
): RenderedTemplateResult {
  let length = template.length;
  if (length > maxLength) throw new TransactionalRenderBudgetError();
  const missingSet = new Set<string>();
  let escapedCount = 0;

  const rendered = template.replace(
    MUSTACHE_TOKEN_REGEX,
    (match: string, rawKey: string) => {
      length -= match.length;
      if (
        Object.prototype.hasOwnProperty.call(variables, rawKey) &&
        typeof variables[rawKey] === 'string'
      ) {
        const rawValue = variables[rawKey];
        if (rawValue.length > maxLength - length) throw new TransactionalRenderBudgetError();
        const escaped = escapeHtml(rawValue);
        length += escaped.length;
        if (length > maxLength) throw new TransactionalRenderBudgetError();
        if (escaped !== rawValue) {
          escapedCount += 1;
        }
        return escaped;
      }
      missingSet.add(rawKey);
      return '';
    },
  );

  return {
    rendered,
    missingVariables: Array.from(missingSet).sort(),
    escapedCount,
  };
}

function computeDeterministicJitterMs(
  seed: string,
  attempt: number,
  maxJitterMs: number,
): number {
  if (maxJitterMs <= 0) {
    return 0;
  }
  let seedSum = 0;
  for (let i = 0; i < seed.length; i += 1) {
    seedSum += seed.charCodeAt(i) * (i + 1);
  }
  return (seedSum + (attempt + 1) * 97) % (maxJitterMs + 1);
}

export function computeExponentialJitterBackoff(
  maxRetries: number,
  options: BackoffOptions = {},
): number[] {
  const retries = Math.max(
    MIN_MAX_RETRIES,
    Math.min(MAX_MAX_RETRIES, Math.trunc(maxRetries)),
  );
  const baseMs =
    typeof options.baseMs === 'number' && options.baseMs > 0
      ? Math.trunc(options.baseMs)
      : 500;
  const maxJitterMs =
    typeof options.maxJitterMs === 'number' && options.maxJitterMs >= 0
      ? Math.trunc(options.maxJitterMs)
      : Math.floor(baseMs / 2);
  const seed = options.seed ?? 'r25-f07';

  const schedule: number[] = [];
  for (let attempt = 0; attempt < retries; attempt += 1) {
    const exponentialMs = baseMs * 2 ** attempt;
    const jitterMs = computeDeterministicJitterMs(seed, attempt, maxJitterMs);
    schedule.push(exponentialMs + jitterMs);
  }
  return schedule;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function computeAuditChecksum(payload: string): Promise<string> {
  const encoded = new TextEncoder().encode(payload);
  const digestBuf = await crypto.subtle.digest('SHA-256', encoded);
  return bytesToHex(new Uint8Array(digestBuf));
}

export async function signWebhookPayload(
  payload: string,
  signingSecret: string,
): Promise<string> {
  if (typeof signingSecret !== 'string' || signingSecret.trim().length === 0) {
    throw new Error('Transactional webhook signing secret is required.');
  }
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(signingSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuf = await crypto.subtle.sign(
    'HMAC',
    key,
    encoder.encode(payload),
  );
  return bytesToHex(new Uint8Array(sigBuf));
}

export async function verifyWebhookPayload(
  payload: string,
  signingSecret: string,
  expectedHmacHex: string,
): Promise<boolean> {
  const computed = await signWebhookPayload(payload, signingSecret);
  if (computed.length !== expectedHmacHex.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < computed.length; i += 1) {
    diff |= computed.charCodeAt(i) ^ expectedHmacHex.charCodeAt(i);
  }
  return diff === 0;
}
