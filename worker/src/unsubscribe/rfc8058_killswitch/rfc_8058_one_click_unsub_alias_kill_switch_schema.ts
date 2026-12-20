export type UnsubKillStatus = 'killed' | 'restored' | 'hard_purged';

export interface CreateUnsubKillInput {
  idempotencyKey: string;
  aliasAddress: string;
  listUnsubscribeUrl: string;
  smtpRejectCode?: number;
}

export interface UpdateUnsubKillInput {
  expectedVersion: number;
  status?: UnsubKillStatus;
}

export interface UnsubKillRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  aliasAddress: string;
  listUnsubscribeUrl: string;
  rfc8058PostStatus: string;
  smtpRejectCode: number;
  softRestoreUntil: string;
  status: UnsubKillStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface UnsubKillUsageSummary {
  tenantId: string;
  totalAliasesKilled: number;
  totalAliasesRestored: number;
  updatedAt: string;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateCreateUnsubKillInput(raw: unknown): CreateUnsubKillInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const aliasAddress = typeof obj.aliasAddress === 'string' ? obj.aliasAddress.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(aliasAddress)) throw new Error('aliasAddress must be a valid email address');
  const listUnsubscribeUrl = typeof obj.listUnsubscribeUrl === 'string' ? obj.listUnsubscribeUrl.trim() : '';
  if (!listUnsubscribeUrl.startsWith('https://')) {
    throw new Error('listUnsubscribeUrl must use https:// per RFC 8058');
  }
  const smtpRejectCode = obj.smtpRejectCode === undefined ? 550 : Number(obj.smtpRejectCode);
  if (![550, 554].includes(smtpRejectCode)) {
    throw new Error('smtpRejectCode must be 550 or 554');
  }
  return { idempotencyKey, aliasAddress, listUnsubscribeUrl, smtpRejectCode };
}

export function validateUpdateUnsubKillInput(raw: unknown): UpdateUnsubKillInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status === undefined ? undefined : (obj.status as UnsubKillStatus);
  if (status !== undefined && !['killed', 'restored', 'hard_purged'].includes(status)) {
    throw new Error('status must be killed, restored, or hard_purged');
  }
  return { expectedVersion, status };
}
