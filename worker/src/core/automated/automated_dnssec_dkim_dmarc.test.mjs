import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import {
  R25_F05_FEATURE_ID,
  R25_F05_ROUTE_BASE,
} from './automated_dnssec_dkim_dmarc_schema.ts';
import {
  DnsAuthPolicyRepository,
  buildAuditCanonicalPayload,
  computeDnssecDsDigestSha256,
  verifyAuditHmacSha256,
} from './automated_dnssec_dkim_dmarc_adapter.ts';
import { createDnsAuthPolicyApp } from './automated_dnssec_dkim_dmarc_service.ts';

const TEST_SIGNING_SECRET = 'test-r25-f05-signing-secret-min-32-chars-ok';
const TEST_AUDIT_SECRET = 'test-r25-f05-audit-hmac-secret-min-32-chars';

const SAMPLE_DKIM_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAt7x5v8c7l4z9h2p0w1r4',
  'k9m3n6q2v5y8b1d4f7h0j3l6p9r2t5v8x1z4b7d0f3h6j9m2p5r8t1v4x7z0b3d6',
  '-----END PUBLIC KEY-----',
].join('\n');

const ROTATED_DKIM_PEM = [
  '-----BEGIN PUBLIC KEY-----',
  'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9999v8c7l4z9h2p0w1r4',
  'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6a7b8c9d0e1f2',
  '-----END PUBLIC KEY-----',
].join('\n');

async function authHeaders(payload) {
  const token = await signProdAuthToken(payload, TEST_SIGNING_SECRET);
  return {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
  };
}

function createTenantAwareMockD1(failingTenants = new Set()) {
  const policyRows = new Map();
  const usageRows = new Map();

  return {
    prepare(sql) {
      let bound = [];
      const stmt = {
        bind(...values) {
          bound = values;
          return stmt;
        },
        async first() {
          const tenantId = bound[0];
          if (failingTenants.has(tenantId)) {
            throw new Error(`Simulated D1 outage for ${tenantId}`);
          }
          if (sql.includes('COUNT(1)')) {
            let cnt = 0;
            for (const row of policyRows.values()) {
              if (row.tenant_id === tenantId) cnt += 1;
            }
            return { cnt };
          }
          if (sql.includes('FROM prod_r25_f05_usage')) {
            return usageRows.get(tenantId) ?? null;
          }
          if (sql.includes('idempotency_key = ?')) {
            const [, idem] = bound;
            for (const row of policyRows.values()) {
              if (row.tenant_id === tenantId && row.idempotency_key === idem) {
                return row;
              }
            }
            return null;
          }
          if (sql.includes('WHERE tenant_id = ? AND id = ?')) {
            const [, id] = bound;
            return policyRows.get(`${tenantId}::${id}`) ?? null;
          }
          return null;
        },
        async all() {
          const tenantId = bound[0];
          if (failingTenants.has(tenantId)) {
            throw new Error(`Simulated D1 outage for ${tenantId}`);
          }
          const results = [];
          for (const row of policyRows.values()) {
            if (row.tenant_id === tenantId) {
              results.push(row);
            }
          }
          return { results };
        },
        async run() {
          if (sql.includes('INSERT INTO prod_r25_f05_dns_policies')) {
            const [
              id,
              tenant_id,
              idempotency_key,
              domain,
              dkim_selector,
              dkim_public_key_pem,
              dmarc_policy,
              dnssec_ds_digest,
              verification_status,
              version,
              audit_checksum,
              created_at,
              updated_at,
            ] = bound;
            if (failingTenants.has(tenant_id)) {
              throw new Error(`Simulated D1 write outage for ${tenant_id}`);
            }
            policyRows.set(`${tenant_id}::${id}`, {
              id,
              tenant_id,
              idempotency_key,
              domain,
              dkim_selector,
              dkim_public_key_pem,
              dmarc_policy,
              dnssec_ds_digest,
              verification_status,
              version,
              audit_checksum,
              created_at,
              updated_at,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes('INSERT INTO prod_r25_f05_usage')) {
            const [tenant_id, updated_at] = bound;
            if (failingTenants.has(tenant_id)) {
              throw new Error(`Simulated D1 usage outage for ${tenant_id}`);
            }
            const existing = usageRows.get(tenant_id);
            usageRows.set(tenant_id, {
              tenant_id,
              total_verifications: (existing?.total_verifications ?? 0) + 1,
              updated_at,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes('UPDATE prod_r25_f05_dns_policies')) {
            const [
              dkim_selector,
              dkim_public_key_pem,
              dmarc_policy,
              dnssec_ds_digest,
              verification_status,
              version,
              audit_checksum,
              updated_at,
              tenant_id,
              id,
              expectedVersion,
            ] = bound;
            if (failingTenants.has(tenant_id)) {
              throw new Error(`Simulated D1 update outage for ${tenant_id}`);
            }
            const key = `${tenant_id}::${id}`;
            const existing = policyRows.get(key);
            if (!existing || existing.version !== expectedVersion) {
              return { success: true, meta: { changes: 0 } };
            }
            policyRows.set(key, {
              ...existing,
              dkim_selector,
              dkim_public_key_pem,
              dmarc_policy,
              dnssec_ds_digest,
              verification_status,
              version,
              audit_checksum,
              updated_at,
            });
            return { success: true, meta: { changes: 1 } };
          }
          if (sql.includes('DELETE FROM prod_r25_f05_dns_policies')) {
            const [tenant_id, id] = bound;
            if (failingTenants.has(tenant_id)) {
              throw new Error(`Simulated D1 delete outage for ${tenant_id}`);
            }
            const deleted = policyRows.delete(`${tenant_id}::${id}`);
            return { success: true, meta: { changes: deleted ? 1 : 0 } };
          }
          return { success: true, meta: { changes: 0 } };
        },
      };
      return stmt;
    },
  };
}

describe('R25-F05 Automated DNSSEC/DKIM/DMARC Setup', () => {
  it('synthesizes deterministic DKIM/DMARC/SPF/DNSSEC records and seals HMAC-SHA256 audit chain', async () => {
    const repo = new DnsAuthPolicyRepository({ auditSecret: TEST_AUDIT_SECRET });
    const app = createDnsAuthPolicyApp({
      repository: repo,
      authConfig: { signingSecret: TEST_SIGNING_SECRET },
    });

    const headers = await authHeaders({
      actorId: 'editor-1',
      tenantId: 'tenant-alpha',
      roles: ['editor'],
    });

    const createRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: { ...headers, 'idempotency-key': 'idem-synth-1' },
      body: JSON.stringify({
        domain: 'Mail.Example.COM.',
        dkimSelector: 's2026',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
        dmarcRua: 'mailto:secops@example.com',
        spfInclude: '_spf.example.com',
        enforceStrict: true,
      }),
    });

    assert.equal(createRes.status, 201);
    const body = await createRes.json();
    assert.equal(body.ok, true);
    assert.equal(body.featureId, R25_F05_FEATURE_ID);
    assert.equal(body.replayed, false);
    assert.equal(body.policy.domain, 'mail.example.com');
    assert.equal(body.policy.verificationStatus, 'verified');
    assert.equal(body.policy.version, 1);

    // Verify synthesized DNS records
    assert.equal(body.policy.records.dkimTxt.name, 's2026._domainkey.mail.example.com');
    assert.ok(body.policy.records.dkimTxt.value.startsWith('v=DKIM1; k=rsa; p='));
    assert.equal(body.policy.records.dmarcTxt.name, '_dmarc.mail.example.com');
    assert.ok(body.policy.records.dmarcTxt.value.includes('v=DMARC1; p=reject;'));
    assert.ok(body.policy.records.dmarcTxt.value.includes('rua=mailto:secops@example.com'));
    assert.equal(body.policy.records.spfTxt.value, 'v=spf1 include:_spf.example.com -all');

    // Verify real SHA-256 DNSSEC DS digest
    const expectedDigest = await computeDnssecDsDigestSha256(
      'mail.example.com',
      's2026',
      SAMPLE_DKIM_PEM,
    );
    assert.match(body.policy.dnssecDsDigest, /^[A-F0-9]{64}$/);
    assert.equal(body.policy.dnssecDsDigest, expectedDigest);
    assert.equal(body.policy.records.dnssecDs.digest, expectedDigest);
    assert.equal(body.policy.records.dnssecDs.digestType, 2);

    // Verify HMAC-SHA256 tamper-evident audit chain seal
    const verified = await repo.verifyPolicyAuditSeal(body.policy, 'GENESIS');
    assert.equal(verified, true);

    const tamperedPayload = buildAuditCanonicalPayload({
      tenantId: body.policy.tenantId,
      id: body.policy.id,
      domain: body.policy.domain,
      dkimSelector: body.policy.dkimSelector,
      dmarcPolicy: 'none',
      dnssecDsDigest: body.policy.dnssecDsDigest,
      verificationStatus: body.policy.verificationStatus,
      version: body.policy.version,
      previousChecksum: 'GENESIS',
    });
    const tamperedValid = await verifyAuditHmacSha256(
      TEST_AUDIT_SECRET,
      tamperedPayload,
      body.policy.auditChecksum,
    );
    assert.equal(tamperedValid, false);
  });

  it('supports idempotency replay, optimistic update, admin delete, non-resurrection, and immutable usage accounting', async () => {
    const repo = new DnsAuthPolicyRepository({ auditSecret: TEST_AUDIT_SECRET });
    const app = createDnsAuthPolicyApp({
      repository: repo,
      authConfig: { signingSecret: TEST_SIGNING_SECRET },
    });

    const editorHeaders = await authHeaders({
      actorId: 'editor-1',
      tenantId: 'tenant-beta',
      roles: ['editor'],
    });
    const adminHeaders = await authHeaders({
      actorId: 'admin-1',
      tenantId: 'tenant-beta',
      roles: ['admin'],
    });

    // 1. Initial POST
    const firstRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: { ...editorHeaders, 'idempotency-key': 'idem-replay-key' },
      body: JSON.stringify({
        domain: 'secure.example.org',
        dkimSelector: 'k1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
        enforceStrict: true,
      }),
    });
    assert.equal(firstRes.status, 201);
    const firstBody = await firstRes.json();
    assert.equal(firstBody.usage.totalVerifications, 1);

    // 2. Idempotent replay with same Idempotency-Key
    const replayRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: { ...editorHeaders, 'idempotency-key': 'idem-replay-key' },
      body: JSON.stringify({
        domain: 'secure.example.org',
        dkimSelector: 'k1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
        enforceStrict: true,
      }),
    });
    assert.equal(replayRes.status, 201);
    assert.equal(replayRes.headers.get('x-idempotency-replayed'), 'true');
    const replayBody = await replayRes.json();
    assert.equal(replayBody.replayed, true);
    assert.equal(replayBody.policy.id, firstBody.policy.id);
    assert.equal(replayBody.usage.totalVerifications, 1);

    // 3. Optimistic update (v1 -> v2)
    const updateRes = await app.request(
      `${R25_F05_ROUTE_BASE}/policies/${firstBody.policy.id}`,
      {
        method: 'PUT',
        headers: editorHeaders,
        body: JSON.stringify({
          expectedVersion: 1,
          dmarcPolicy: 'quarantine',
          dkimPublicKeyPem: ROTATED_DKIM_PEM,
        }),
      },
    );
    assert.equal(updateRes.status, 200);
    const updateBody = await updateRes.json();
    assert.equal(updateBody.policy.version, 2);
    assert.equal(updateBody.policy.dmarcPolicy, 'quarantine');
    assert.equal(updateBody.usage.totalVerifications, 2);
    const chainedValid = await repo.verifyPolicyAuditSeal(
      updateBody.policy,
      firstBody.policy.auditChecksum,
    );
    assert.equal(chainedValid, true);

    // 4. Stale expectedVersion -> 409 Conflict
    const conflictRes = await app.request(
      `${R25_F05_ROUTE_BASE}/policies/${firstBody.policy.id}`,
      {
        method: 'PUT',
        headers: editorHeaders,
        body: JSON.stringify({
          expectedVersion: 1,
          dmarcPolicy: 'reject',
        }),
      },
    );
    assert.equal(conflictRes.status, 409);
    const conflictBody = await conflictRes.json();
    assert.equal(conflictBody.error.code, 'VERSION_CONFLICT');

    // 5. Admin DELETE
    const delRes = await app.request(
      `${R25_F05_ROUTE_BASE}/policies/${firstBody.policy.id}`,
      {
        method: 'DELETE',
        headers: adminHeaders,
      },
    );
    assert.equal(delRes.status, 200);
    const delBody = await delRes.json();
    assert.equal(delBody.deletedPolicyId, firstBody.policy.id);
    // Immutable usage accounting: totalVerifications stays 2 after DELETE
    assert.equal(delBody.usage.totalVerifications, 2);

    // 6. Non-resurrection check: GET omits it, PUT and DELETE return 404
    const listRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'GET',
      headers: editorHeaders,
    });
    assert.equal(listRes.status, 200);
    const listBody = await listRes.json();
    assert.equal(listBody.policies.length, 0);
    assert.equal(listBody.usage.totalVerifications, 2);

    const postDeleteUpdate = await app.request(
      `${R25_F05_ROUTE_BASE}/policies/${firstBody.policy.id}`,
      {
        method: 'PUT',
        headers: editorHeaders,
        body: JSON.stringify({
          expectedVersion: 2,
          dmarcPolicy: 'reject',
        }),
      },
    );
    assert.equal(postDeleteUpdate.status, 404);

    const secondDelete = await app.request(
      `${R25_F05_ROUTE_BASE}/policies/${firstBody.policy.id}`,
      {
        method: 'DELETE',
        headers: adminHeaders,
      },
    );
    assert.equal(secondDelete.status, 404);
  });

  it('enforces fail-closed 401/403 auth, RBAC, and tenant isolation guards', async () => {
    const app = createDnsAuthPolicyApp({
      auditSecret: TEST_AUDIT_SECRET,
      authConfig: { signingSecret: TEST_SIGNING_SECRET },
    });

    // 401 on spoofed raw x-tenant-id / x-actor-roles headers without cryptographic credential
    const spoofedRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'GET',
      headers: {
        'x-tenant-id': 'tenant-victim',
        'x-actor-roles': 'owner',
      },
    });
    assert.equal(spoofedRes.status, 401);

    // 403 on x-tenant-id header mismatch
    const viewerHeaders = await authHeaders({
      actorId: 'viewer-1',
      tenantId: 'tenant-one',
      roles: ['viewer'],
    });
    const headerMismatchRes = await app.request(`${R25_F05_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: {
        ...viewerHeaders,
        'x-tenant-id': 'tenant-other',
      },
    });
    assert.equal(headerMismatchRes.status, 403);
    const headerMismatchBody = await headerMismatchRes.json();
    assert.equal(headerMismatchBody.error.code, 'TENANT_HEADER_MISMATCH');

    // 403 on cross-tenant body tenantId mismatch
    const editorHeaders = await authHeaders({
      actorId: 'editor-1',
      tenantId: 'tenant-one',
      roles: ['editor'],
    });
    const crossTenantRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: editorHeaders,
      body: JSON.stringify({
        tenantId: 'tenant-two',
        domain: 'cross.example.com',
        dkimSelector: 's1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
      }),
    });
    assert.equal(crossTenantRes.status, 403);
    const crossTenantBody = await crossTenantRes.json();
    assert.equal(crossTenantBody.error.code, 'TENANT_MISMATCH');

    // 403 on viewer attempting write (POST)
    const viewerWriteRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: viewerHeaders,
      body: JSON.stringify({
        domain: 'viewer.example.com',
        dkimSelector: 's1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
      }),
    });
    assert.equal(viewerWriteRes.status, 403);
    const viewerWriteBody = await viewerWriteRes.json();
    assert.equal(viewerWriteBody.error.code, 'FORBIDDEN_ROLE');

    // 403 on editor attempting admin DELETE
    const editorDeleteRes = await app.request(
      `${R25_F05_ROUTE_BASE}/policies/dnspol_missing`,
      {
        method: 'DELETE',
        headers: editorHeaders,
      },
    );
    assert.equal(editorDeleteRes.status, 403);

    // 403 on empty roles []
    const emptyRolesHeaders = await authHeaders({
      actorId: 'ghost-1',
      tenantId: 'tenant-one',
      roles: [],
    });
    const emptyRolesRes = await app.request(`${R25_F05_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: emptyRolesHeaders,
    });
    assert.equal(emptyRolesRes.status, 403);
    const emptyRolesBody = await emptyRolesRes.json();
    assert.equal(emptyRolesBody.error.code, 'FORBIDDEN_ROLE');
  });

  it('rejects invalid domains and strict-mode DMARC p=none with 400', async () => {
    const app = createDnsAuthPolicyApp({
      auditSecret: TEST_AUDIT_SECRET,
      authConfig: { signingSecret: TEST_SIGNING_SECRET },
    });
    const editorHeaders = await authHeaders({
      actorId: 'editor-1',
      tenantId: 'tenant-val',
      roles: ['editor'],
    });

    const badDomainRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: editorHeaders,
      body: JSON.stringify({
        domain: 'http://not valid domain',
        dkimSelector: 's1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
      }),
    });
    assert.equal(badDomainRes.status, 400);
    const badDomainBody = await badDomainRes.json();
    assert.equal(badDomainBody.error.code, 'INVALID_DOMAIN');

    const weakDmarcRes = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: editorHeaders,
      body: JSON.stringify({
        domain: 'strict.example.net',
        dkimSelector: 's1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'none',
        enforceStrict: true,
      }),
    });
    assert.equal(weakDmarcRes.status, 400);
    const weakDmarcBody = await weakDmarcRes.json();
    assert.equal(weakDmarcBody.error.code, 'WEAK_DMARC_POLICY');
  });

  it('isolates degraded fallback mode per tenant without contaminating healthy tenants', async () => {
    const mockDb = createTenantAwareMockD1(new Set(['tenant-outage']));
    const repo = new DnsAuthPolicyRepository({
      db: mockDb,
      auditSecret: TEST_AUDIT_SECRET,
    });
    const app = createDnsAuthPolicyApp({
      repository: repo,
      authConfig: { signingSecret: TEST_SIGNING_SECRET },
    });

    const outageHeaders = await authHeaders({
      actorId: 'editor-a',
      tenantId: 'tenant-outage',
      roles: ['editor'],
    });
    const healthyHeaders = await authHeaders({
      actorId: 'editor-b',
      tenantId: 'tenant-healthy',
      roles: ['editor'],
    });

    // Trigger D1 failure for tenant-outage -> degrades ONLY tenant-outage
    const degradedCreate = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: outageHeaders,
      body: JSON.stringify({
        domain: 'fallback.example.io',
        dkimSelector: 'f1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'quarantine',
      }),
    });
    assert.equal(degradedCreate.status, 201);
    const degradedBody = await degradedCreate.json();
    assert.equal(degradedBody.degraded, true);
    assert.equal(degradedBody.storageMode, 'local_fallback');

    // tenant-healthy must remain completely unaffected on D1
    const healthyCreate = await app.request(`${R25_F05_ROUTE_BASE}/policies`, {
      method: 'POST',
      headers: healthyHeaders,
      body: JSON.stringify({
        domain: 'primary.example.io',
        dkimSelector: 'p1',
        dkimPublicKeyPem: SAMPLE_DKIM_PEM,
        dmarcPolicy: 'reject',
      }),
    });
    assert.equal(healthyCreate.status, 201);
    const healthyBody = await healthyCreate.json();
    assert.equal(healthyBody.degraded, false);
    assert.equal(healthyBody.storageMode, 'd1');

    const outageHealthRes = await app.request(`${R25_F05_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: outageHeaders,
    });
    const outageHealth = await outageHealthRes.json();
    assert.equal(outageHealth.status, 'degraded');
    assert.equal(outageHealth.storageMode, 'local_fallback');

    const healthyHealthRes = await app.request(`${R25_F05_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: healthyHeaders,
    });
    const healthyHealth = await healthyHealthRes.json();
    assert.equal(healthyHealth.status, 'healthy');
    assert.equal(healthyHealth.storageMode, 'd1');
  });
});

it('requires an explicit audit key and labels outcomes as local-only', async () => {
  const authConfig = { signingSecret: TEST_SIGNING_SECRET };
  assert.throws(() => new DnsAuthPolicyRepository(), /AUDIT_SECRET_UNAVAILABLE/);
  const headers = await authHeaders({ actorId: 'fixture', tenantId: 'tenant-fixture', roles: ['editor'] });
  const health = `${R25_F05_ROUTE_BASE}/health`;
  const policies = `${R25_F05_ROUTE_BASE}/policies`;
  const request = { method: 'POST', headers, body: JSON.stringify({
    domain: 'example.test', dkimSelector: 's1', dkimPublicKeyPem: SAMPLE_DKIM_PEM, dmarcPolicy: 'reject',
  }) };
  for (const auditSecret of [undefined, 'too-short', ' '.repeat(32)]) {
    const app = createDnsAuthPolicyApp({ authConfig, auditSecret });
    assert.equal((await app.request(health)).status, 401);
    for (const res of [await app.request(health, { headers }), await app.request(policies, request)]) {
      assert.equal(res.status, 503);
      assert.equal(res.headers.get('cache-control'), 'no-store');
      assert.equal((await res.json()).error.code, 'DNS_POLICY_UNAVAILABLE');
    }
  }
  const configured = createDnsAuthPolicyApp({ authConfig, auditSecret: TEST_AUDIT_SECRET });
  const ready = await (await configured.request(health, { headers })).json();
  assert.equal(ready.storageMode, 'local_fallback');
  assert.equal(ready.status, 'degraded');
  const conflict = await configured.request(policies, {
    ...request, headers: { ...headers, 'Idempotency-Key': 'header-key' },
    body: JSON.stringify({ ...JSON.parse(request.body), idempotencyKey: 'body-key' }),
  });
  assert.equal(conflict.status, 400);
  assert.equal((await conflict.json()).error.code, 'IDEMPOTENCY_KEY_MISMATCH');
  const empty = await (await configured.request(health, { headers })).json();
  assert.equal(empty.policyCount, 0);
  const response = await configured.request(policies, request);
  assert.equal(response.status, 201);
  assert.equal((await response.json()).verificationScope, 'local_record_plan');
});
