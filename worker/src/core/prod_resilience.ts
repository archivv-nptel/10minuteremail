/**
 * Shared [SES-2] Resilience, CloudEvents 1.0, SSE Streaming,
 * Per-Tenant Sliding-Window Circuit Breaker (5 fails / 30s),
 * and Per-Tenant Adaptive Token-Bucket Rate Limiter.
 */

export interface Ses2ErrorEnvelope {
  ok: false;
  error: {
    code: string;
    message: string;
    retryable: boolean;
    degraded_fallback_used: boolean;
    correlation_id: string;
  };
}

export interface CloudEventEnvelope<T = Record<string, unknown>> {
  specversion: '1.0';
  id: string;
  source: string;
  type: string;
  subject: string;
  time: string;
  datacontenttype: 'application/json';
  data: T;
}

export function buildSes2ErrorEnvelope(params: {
  code?: string;
  message: string;
  retryable: boolean;
  degradedFallbackUsed?: boolean;
  correlationId?: string;
}): Ses2ErrorEnvelope {
  return {
    ok: false,
    error: {
      code: params.code ?? 'OWN18_PROVIDER_UNAVAILABLE',
      message: params.message,
      retryable: params.retryable,
      degraded_fallback_used: Boolean(params.degradedFallbackUsed),
      correlation_id: params.correlationId ?? crypto.randomUUID(),
    },
  };
}

export function buildCloudEvent<T = Record<string, unknown>>(params: {
  type: string;
  source: string;
  subject: string;
  data: T;
  now?: () => number;
}): CloudEventEnvelope<T> {
  const ts = params.now ? params.now() : Date.now();
  return {
    specversion: '1.0',
    id: crypto.randomUUID(),
    source: params.source,
    type: params.type,
    subject: params.subject,
    time: new Date(ts).toISOString(),
    datacontenttype: 'application/json',
    data: params.data,
  };
}

/**
 * Per-tenant sliding-window circuit breaker (default: 5 failures within 30s -> open for 30s).
 * Strictly isolated per tenantId — failures on tenant A never trip tenant B.
 */
export class TenantCircuitBreaker {
  private readonly failureThreshold: number;
  private readonly windowMs: number;
  private readonly openDurationMs: number;
  private readonly now: () => number;
  private readonly failures = new Map<string, number[]>();
  private readonly openedUntil = new Map<string, number>();

  constructor(options?: {
    failureThreshold?: number;
    windowMs?: number;
    openDurationMs?: number;
    now?: () => number;
  }) {
    this.failureThreshold = options?.failureThreshold ?? 5;
    this.windowMs = options?.windowMs ?? 30_000;
    this.openDurationMs = options?.openDurationMs ?? 30_000;
    this.now = options?.now ?? (() => Date.now());
  }

  isOpen(tenantId: string): boolean {
    const until = this.openedUntil.get(tenantId);
    if (until === undefined) return false;
    if (this.now() >= until) {
      this.openedUntil.delete(tenantId);
      return false;
    }
    return true;
  }

  recordFailure(tenantId: string): boolean {
    const current = this.now();
    const cutoff = current - this.windowMs;
    const list = (this.failures.get(tenantId) ?? []).filter((t) => t > cutoff);
    list.push(current);
    this.failures.set(tenantId, list);
    if (list.length >= this.failureThreshold) {
      this.openedUntil.set(tenantId, current + this.openDurationMs);
      return true;
    }
    return false;
  }

  recordSuccess(tenantId: string): void {
    this.failures.delete(tenantId);
    this.openedUntil.delete(tenantId);
  }

  getState(tenantId: string): 'open' | 'closed' {
    return this.isOpen(tenantId) ? 'open' : 'closed';
  }
}

/**
 * Per-tenant adaptive token-bucket rate limiter.
 * Strictly isolated per tenantId — bursts on tenant A never throttle tenant B.
 */
export class TenantTokenBucketLimiter {
  private readonly capacity: number;
  private readonly refillPerMs: number;
  private readonly now: () => number;
  private readonly buckets = new Map<string, { tokens: number; lastRefillMs: number }>();

  constructor(options?: { capacityPerMinute?: number; now?: () => number }) {
    this.capacity = Math.max(1, options?.capacityPerMinute ?? 120);
    this.refillPerMs = this.capacity / 60_000;
    this.now = options?.now ?? (() => Date.now());
  }

  consume(tenantId: string, cost = 1): { allowed: boolean; remaining: number; retryAfterSeconds: number } {
    const current = this.now();
    const bucket = this.buckets.get(tenantId) ?? {
      tokens: this.capacity,
      lastRefillMs: current,
    };
    const elapsed = Math.max(0, current - bucket.lastRefillMs);
    const refilled = Math.min(this.capacity, bucket.tokens + elapsed * this.refillPerMs);

    if (refilled >= cost) {
      const remaining = refilled - cost;
      this.buckets.set(tenantId, { tokens: remaining, lastRefillMs: current });
      return {
        allowed: true,
        remaining: Math.floor(remaining),
        retryAfterSeconds: 0,
      };
    }

    this.buckets.set(tenantId, { tokens: refilled, lastRefillMs: current });
    const deficit = cost - refilled;
    const retryAfterSeconds = Math.max(1, Math.ceil(deficit / (this.refillPerMs * 1000)));
    return {
      allowed: false,
      remaining: 0,
      retryAfterSeconds,
    };
  }
}

/**
 * Builds a real `text/event-stream` SSE ReadableStream emitting CloudEvents 1.0 progress frames.
 */
export function createCloudEventSseResponse(events: CloudEventEnvelope[]): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const evt of events) {
        const frame = `id: ${evt.id}\nevent: ${evt.type}\ndata: ${JSON.stringify(evt)}\n\n`;
        controller.enqueue(encoder.encode(frame));
      }
      controller.close();
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
