import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  AgentInboxConflictError,
  AgentInboxNotFoundError,
  AgentInboxRepository,
} from './scoped_ai_agent_sandboxed_inboxes_adapter.ts';
import {
  validateCreateAgentInboxInput,
  validateUpdateAgentInboxInput,
} from './scoped_ai_agent_sandboxed_inboxes_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  return {
    prepare(sql) {
      return {
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first() {
          return sqlite.prepare(sql).get(...this._params) ?? null;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...this._params), success: true };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
    },
  };
}

describe('R25-F51 Scoped AI-Agent Sandboxed Inboxes', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreateAgentInboxInput(null).ok, false);
    assert.equal(validateCreateAgentInboxInput({ idempotencyKey: 'ab', agentName: 'Bot' }).ok, false);
    assert.equal(validateCreateAgentInboxInput({ idempotencyKey: 'idem-f51-1', agentName: 'A' }).ok, false);
    assert.equal(
      validateCreateAgentInboxInput({
        idempotencyKey: 'idem-f51-1',
        agentName: 'Billing Bot',
        allowedRecipients: ['not-an-email'],
      }).ok,
      false,
    );
    assert.equal(
      validateCreateAgentInboxInput({
        idempotencyKey: 'idem-f51-1',
        agentName: 'Billing Bot',
        hourlyOutboundCap: 0,
      }).ok,
      false,
    );
    assert.equal(
      validateCreateAgentInboxInput({
        idempotencyKey: 'idem-f51-1',
        agentName: 'Billing Bot',
        allowedRecipients: ['ops@example.com', '@trusted.org'],
        hourlyOutboundCap: 50,
        requireHumanApproval: false,
      }).ok,
      true,
    );
    assert.equal(validateUpdateAgentInboxInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateAgentInboxInput({ expectedVersion: 1, status: 'suspended' }).ok, true);
  });

  it('creates sandboxed inbox under @agents.10minuteremail.local, replays idempotently, and isolates tenants', async () => {
    const repo = new AgentInboxRepository(createTestD1());
    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-agt-1',
      agentName: 'Support Triage Bot',
      allowedRecipients: ['vip@example.com', '@internal.corp'],
      hourlyOutboundCap: 2,
      requireHumanApproval: false,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.agentAddress, 'support-triage-bot@agents.10minuteremail.local');
    assert.equal(created.record.status, 'active');
    assert.equal(created.record.auditChecksum.length, 64);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-agt-1',
      agentName: 'Support Triage Bot',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), AgentInboxNotFoundError);
  });

  it('enforces allowlist, hourly outbound cap, optimistic locking 409, and immutable usage on delete', async () => {
    const repo = new AgentInboxRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-agt-2',
      agentName: 'Outreach Agent',
      allowedRecipients: ['alice@example.com', '@acme.dev'],
      hourlyOutboundCap: 2,
      requireHumanApproval: false,
    });

    // Blocked by allowlist
    const blockedAllowlist = await repo.evaluateOutbound('tenant-a', record.id, 'evil@other.net');
    assert.equal(blockedAllowlist.allowed, false);
    assert.equal(blockedAllowlist.reason, 'RECIPIENT_NOT_ALLOWLISTED');

    // Allowed by exact email
    const allowedExact = await repo.evaluateOutbound('tenant-a', record.id, 'alice@example.com');
    assert.equal(allowedExact.allowed, true);
    assert.equal(allowedExact.remainingHourlyQuota, 1);

    // Allowed by @domain match
    const allowedDomain = await repo.evaluateOutbound('tenant-a', record.id, 'bob@acme.dev');
    assert.equal(allowedDomain.allowed, true);
    assert.equal(allowedDomain.remainingHourlyQuota, 0);

    // Blocked by hourly outbound cap
    const blockedCap = await repo.evaluateOutbound('tenant-a', record.id, 'alice@example.com');
    assert.equal(blockedCap.allowed, false);
    assert.equal(blockedCap.reason, 'HOURLY_OUTBOUND_CAP_EXCEEDED');
    assert.equal(blockedCap.record.status, 'throttled');

    // Optimistic locking conflict (stale expectedVersion)
    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'suspended' }),
      AgentInboxConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: blockedCap.record.version,
      status: 'suspended',
    });
    assert.equal(updated.status, 'suspended');

    // Immutable usage on delete
    await repo.delete('tenant-a', record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalAgentInboxes, 1);
    assert.equal(usage.totalOutboundAllowed, 2);
    assert.equal(usage.totalOutboundBlocked, 2);
  });
});
