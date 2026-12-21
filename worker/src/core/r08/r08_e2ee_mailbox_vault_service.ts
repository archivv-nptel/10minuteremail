/**
 * Feature R25-F04: R08 Zero-Knowledge E2EE Mailbox Vault — Fail-Closed Hono API
 * Part of #1 (R25-F04)
 */
import { Hono, type Context } from 'hono';
import type { ProdAuthConfig } from '../../auth/prod_auth_guard.ts';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  type E2eeMailboxVaultRepository,
  VaultDomainError,
} from './r08_e2ee_mailbox_vault_adapter.ts';
import {
  R25_F04_CLOUDEVENT_TYPE,
  R25_F04_FEATURE_ID,
  R25_F04_ROUTE_BASE,
  validateRotateVaultInput,
  validateSealVaultInput,
} from './r08_e2ee_mailbox_vault_schema.ts';

export interface E2eeVaultAppOptions {
  repository?: E2eeMailboxVaultRepository;
  authConfig?: ProdAuthConfig;
}

function unavailable(c: Context): Response {
  return c.json({ ok: false, error: { code: 'VAULT_UNAVAILABLE', message: 'Vault is not configured.' } }, 503);
}

export function createE2eeMailboxVaultApp(options: E2eeVaultAppOptions = {}): Hono {
  const app = new Hono();
  const repo = options.repository;
  app.onError((error, c) => {
    c.header('Cache-Control', 'no-store');
    if (error instanceof VaultDomainError) {
      return c.json({ ok: false, error: { code: error.code, message: error.message } }, error.status);
    }
    return c.json({ ok: false, error: { code: 'VAULT_INTERNAL_ERROR' } }, 500);
  });

  app.use(`${R25_F04_ROUTE_BASE}/*`, async (c, next) => {
    await next();
    c.header('Cache-Control', 'no-store');
  });

  app.get(`${R25_F04_ROUTE_BASE}/health`, async (c) => {
    const started = performance.now();
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    if (!repo) return unavailable(c);

    const storageMode = await repo.checkStorageMode(auth.principal.tenantId);
    return c.json({
      ok: true,
      featureId: R25_F04_FEATURE_ID,
      status: storageMode === 'd1' ? 'healthy' : 'degraded',
      storageMode,
      encryptionMode: 'server_managed_at_rest',
      serverLatencyMs: Number((performance.now() - started).toFixed(3)),
    });
  });

  app.get(`${R25_F04_ROUTE_BASE}/entries`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    if (!repo) return unavailable(c);

    const entries = await repo.listEntries(auth.principal.tenantId);
    return c.json({
      ok: true,
      featureId: R25_F04_FEATURE_ID,
      entries,
      usage: await repo.getUsage(auth.principal.tenantId),
      degraded: repo.isTenantDegraded(auth.principal.tenantId),
    });
  });

  app.post(`${R25_F04_ROUTE_BASE}/seal`, async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json(
        { ok: false, error: { code: 'OWN18_INVALID_JSON', message: 'Malformed JSON body.' } },
        400,
      );
    }

    const requestedTenantId =
      rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)
        ? typeof (rawBody as Record<string, unknown>).tenantId === 'string'
          ? ((rawBody as Record<string, unknown>).tenantId as string)
          : undefined
        : undefined;

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    if (!repo) return unavailable(c);

    const validated = validateSealVaultInput(rawBody);
    if (!validated.ok) {
      return c.json(
        { ok: false, error: { code: validated.code, message: validated.message } },
        400,
      );
    }

    try {
      const { entry, replayed } = await repo.sealEntry(
        auth.principal.tenantId,
        validated.value,
      );
      return c.json(
        {
          ok: true,
          replayed,
          entry,
          cloudEvent: {
            specversion: '1.0',
            type: R25_F04_CLOUDEVENT_TYPE,
            source: 'urn:aether:r25:10minuteremail:r08-zero-knowledge-e2ee-mailbox-vault',
            id: `ce_${entry.id}`,
            subject: entry.id,
            time: entry.updatedAt,
            data: {
              entryId: entry.id,
              tenantId: entry.tenantId,
              keyId: entry.keyId,
              auditChecksum: entry.auditChecksum,
            },
          },
        },
        replayed ? 200 : 201,
      );
    } catch (error) {
      if (error instanceof VaultDomainError) {
        return c.json({ ok: false, error: { code: error.code, message: error.message } }, error.status);
      }
      throw error;
    }
  });

  app.put(`${R25_F04_ROUTE_BASE}/entries/:id/rotate`, async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json(
        { ok: false, error: { code: 'OWN18_INVALID_JSON', message: 'Malformed JSON body.' } },
        400,
      );
    }

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    if (!repo) return unavailable(c);

    const validated = validateRotateVaultInput(rawBody);
    if (!validated.ok) {
      return c.json(
        { ok: false, error: { code: validated.code, message: validated.message } },
        400,
      );
    }

    try {
      const updated = await repo.rotateEntryKey(
        auth.principal.tenantId,
        c.req.param('id'),
        validated.value,
      );
      return c.json({ ok: true, entry: updated }, 200);
    } catch (err) {
      if (err instanceof VaultDomainError) {
        return c.json(
          { ok: false, error: { code: err.code, message: err.message } },
          err.status,
        );
      }
      throw err;
    }
  });

  app.delete(`${R25_F04_ROUTE_BASE}/entries/:id`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'admin',
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    if (!repo) return unavailable(c);

    const usage = await repo.getUsage(auth.principal.tenantId);
    const deleted = await repo.deleteEntryCascading(
      auth.principal.tenantId,
      c.req.param('id'),
    );
    if (!deleted) {
      return c.json(
        { ok: false, error: { code: 'OWN18_NOT_FOUND', message: 'Vault entry not found.' } },
        404,
      );
    }
    return c.json({
      ok: true,
      deletedId: c.req.param('id'),
      usage,
    });
  });

  return app;
}

export const e2eeMailboxVaultApi = createE2eeMailboxVaultApp();
export default e2eeMailboxVaultApi;
