/**
 * Feature R25-F03: R38 Structured OTP/Invoice Extraction
 * Layer 3: Fail-closed Hono API service authenticated via requireAuthenticatedPrincipal.
 */
import { Hono } from 'hono';
import type { Context } from 'hono';
import {
  requireAuthenticatedPrincipal,
  type ProdAuthConfig,
} from '../../auth/prod_auth_guard.ts';
import {
  hasExtractionAuditSecret,
  OtpInvoiceExtractionRepository,
  type OtpInvoiceExtractionRepositoryOptions,
} from './r38_otp_invoice_extraction_adapter.ts';
import {
  R25_F03_CLOUDEVENT_TYPE,
  R25_F03_FEATURE_ID,
  R25_F03_ROUTE_BASE,
  type ExtractionRecord,
  validateCreateExtractionRequest,
  validateUpdateExtractionRequest,
} from './r38_otp_invoice_extraction_schema.ts';

export interface OtpInvoiceExtractionAppOptions {
  repository?: OtpInvoiceExtractionRepository;
  repositoryOptions?: OtpInvoiceExtractionRepositoryOptions;
  authConfig?: ProdAuthConfig;
}

function jsonNoStore(
  c: Context,
  body: Record<string, unknown>,
  status: 200 | 201 | 400 | 403 | 404 | 409 | 413 | 503 = 200,
): Response {
  c.header('cache-control', 'no-store');
  return c.json(body, status);
}

async function parseJsonBodySafe(
  c: Context,
): Promise<{ ok: true; body: unknown } | { ok: false; tooLarge?: boolean }> {
  const maxBytes = 128 * 1024;
  if (Number(c.req.header('content-length') ?? 0) > maxBytes) return { ok: false, tooLarge: true };
  const reader = c.req.raw.body?.getReader();
  if (!reader) return { ok: false };
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  const chunks: string[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, tooLarge: true };
      }
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return { ok: true, body: JSON.parse(chunks.join('')) as unknown };
  } catch {
    await reader.cancel().catch(() => undefined);
    return { ok: false };
  } finally {
    reader.releaseLock();
  }
}

function publicExtraction(record: ExtractionRecord) {
  if (record.otpCode === null) return record;
  // Historical rows can include credentials. Expose neither the credential
  // nor digests that incorporate it outside the repository.
  const { otpCode: _code, payloadDigest: _payload, auditChecksum: _audit, ...metadata } = record;
  return metadata;
}

function extractBodyTenantId(body: unknown): string | undefined {
  if (
    body !== null &&
    typeof body === 'object' &&
    !Array.isArray(body) &&
    typeof (body as Record<string, unknown>).tenantId === 'string'
  ) {
    return (body as Record<string, unknown>).tenantId as string;
  }
  return undefined;
}

function unavailable(c: Context): Response {
  return jsonNoStore(c, {
    ok: false,
    error: { code: 'EXTRACTION_UNAVAILABLE', message: 'Extraction is not configured.' },
  }, 503);
}

export function createOtpInvoiceExtractionApp(
  options: OtpInvoiceExtractionAppOptions = {},
): Hono {
  const repo =
    options.repository ??
    (options.repositoryOptions && hasExtractionAuditSecret(options.repositoryOptions.auditSecret)
      ? new OtpInvoiceExtractionRepository(options.repositoryOptions)
      : null);
  const app = new Hono();

  app.get(`${R25_F03_ROUTE_BASE}/health`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repo) return unavailable(c);

    const health = await repo.getHealth(auth.principal.tenantId);
    return jsonNoStore(c, {
      ok: true,
      featureId: R25_F03_FEATURE_ID,
      tenantId: auth.principal.tenantId,
      status: health.status,
      storageMode: health.storageMode,
      totalExtractions: health.totalExtractions,
      serverLatencyMs: health.serverLatencyMs,
    });
  });

  app.get(`${R25_F03_ROUTE_BASE}/extractions`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repo) return unavailable(c);

    const mailboxId = c.req.query('mailboxId')?.trim() || undefined;
    const listed = await repo.listExtractions(
      auth.principal.tenantId,
      mailboxId,
    );

    return jsonNoStore(c, {
      ok: true,
      featureId: R25_F03_FEATURE_ID,
      tenantId: auth.principal.tenantId,
      items: listed.items.map(publicExtraction),
      totalExtractions: listed.totalExtractions,
      storageMode: listed.storageMode,
      serverLatencyMs: listed.serverLatencyMs,
    });
  });

  app.post(`${R25_F03_ROUTE_BASE}/extractions`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repo) return unavailable(c);

    const parsed = await parseJsonBodySafe(c);
    if (!parsed.ok && parsed.tooLarge) {
      return jsonNoStore(c, { ok: false, error: { code: 'BODY_TOO_LARGE' } }, 413);
    }
    const bodyTenantId = parsed.ok ? extractBodyTenantId(parsed.body) : undefined;
    if (bodyTenantId !== undefined && bodyTenantId !== auth.principal.tenantId) {
      return jsonNoStore(c, { ok: false, error: { code: 'TENANT_MISMATCH' } }, 403);
    }

    if (!parsed.ok) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Malformed JSON request body.',
          },
        },
        400,
      );
    }

    const validated = validateCreateExtractionRequest(
      parsed.body,
      c.req.header('idempotency-key'),
    );
    if (!validated.ok) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: validated.code,
            message: validated.message,
            details: validated.details,
          },
        },
        400,
      );
    }

    const created = await repo.createExtraction(
      auth.principal.tenantId,
      validated.value,
    );

    return jsonNoStore(
      c,
      {
        ok: true,
        featureId: R25_F03_FEATURE_ID,
        eventType: R25_F03_CLOUDEVENT_TYPE,
        extraction: publicExtraction(created.record),
        idempotentReplay: created.idempotentReplay,
        totalExtractions: created.totalExtractions,
        storageMode: created.storageMode,
        serverLatencyMs: created.serverLatencyMs,
      },
      201,
    );
  });

  app.put(`${R25_F03_ROUTE_BASE}/extractions/:id`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repo) return unavailable(c);

    const parsed = await parseJsonBodySafe(c);
    if (!parsed.ok && parsed.tooLarge) {
      return jsonNoStore(c, { ok: false, error: { code: 'BODY_TOO_LARGE' } }, 413);
    }
    const bodyTenantId = parsed.ok ? extractBodyTenantId(parsed.body) : undefined;
    if (bodyTenantId !== undefined && bodyTenantId !== auth.principal.tenantId) {
      return jsonNoStore(c, { ok: false, error: { code: 'TENANT_MISMATCH' } }, 403);
    }

    if (!parsed.ok) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Malformed JSON request body.',
          },
        },
        400,
      );
    }

    const validated = validateUpdateExtractionRequest(parsed.body);
    if (!validated.ok) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: validated.code,
            message: validated.message,
            details: validated.details,
          },
        },
        400,
      );
    }

    const extractionId = c.req.param('id').trim();
    if (extractionId.length === 0) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Extraction id is required.',
          },
        },
        400,
      );
    }

    const updated = await repo.updateExtraction(
      auth.principal.tenantId,
      extractionId,
      validated.value,
    );

    if (!updated.ok) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: updated.code,
            message: updated.message,
            ...(updated.status === 409
              ? { currentVersion: updated.currentVersion }
              : {}),
          },
          serverLatencyMs: updated.serverLatencyMs,
        },
        updated.status,
      );
    }

    return jsonNoStore(
      c,
      {
        ok: true,
        featureId: R25_F03_FEATURE_ID,
        eventType: R25_F03_CLOUDEVENT_TYPE,
        extraction: publicExtraction(updated.record),
        totalExtractions: updated.totalExtractions,
        storageMode: updated.storageMode,
        serverLatencyMs: updated.serverLatencyMs,
      },
      200,
    );
  });

  app.delete(`${R25_F03_ROUTE_BASE}/extractions/:id`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'admin',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repo) return unavailable(c);

    const extractionId = c.req.param('id').trim();
    if (extractionId.length === 0) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Extraction id is required.',
          },
        },
        400,
      );
    }

    const deleted = await repo.deleteExtraction(
      auth.principal.tenantId,
      extractionId,
    );
    if (!deleted.ok) {
      return jsonNoStore(
        c,
        {
          ok: false,
          error: {
            code: deleted.code,
            message: deleted.message,
          },
          serverLatencyMs: deleted.serverLatencyMs,
        },
        deleted.status,
      );
    }

    return jsonNoStore(
      c,
      {
        ok: true,
        featureId: R25_F03_FEATURE_ID,
        deleted: true,
        id: deleted.id,
        totalExtractions: deleted.totalExtractions,
        storageMode: deleted.storageMode,
        serverLatencyMs: deleted.serverLatencyMs,
      },
      200,
    );
  });

  return app;
}

export const otpInvoiceExtractionApi = createOtpInvoiceExtractionApp();
export default otpInvoiceExtractionApi;
