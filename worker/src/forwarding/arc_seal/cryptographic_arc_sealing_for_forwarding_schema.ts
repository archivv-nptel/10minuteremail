export type ArcChainValidation = 'none' | 'pass' | 'fail';
export type ArcUpstreamAuthStatus = 'pass' | 'fail' | 'neutral';
export type ArcSealStatus = 'sealed' | 'upstream_failed' | 'revoked';

export interface CreateArcSealInput {
  idempotencyKey: string;
  messageId: string;
  arcDomain: string;
  selector?: string;
  instanceIndex?: number;
  chainValidation?: ArcChainValidation;
  upstreamAuthStatus?: ArcUpstreamAuthStatus;
  headersDigest?: string;
  signingSecret?: string;
}

export interface UpdateArcSealInput {
  expectedVersion: number;
  status?: ArcSealStatus;
  chainValidation?: ArcChainValidation;
}

export interface ArcSealRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  messageId: string;
  arcDomain: string;
  selector: string;
  instanceIndex: number;
  chainValidation: ArcChainValidation;
  upstreamAuthStatus: ArcUpstreamAuthStatus;
  arcSealSignature: string;
  arcMessageSignature: string;
  status: ArcSealStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface ArcSealUsageSummary {
  tenantId: string;
  totalSealsIssued: number;
  totalUpstreamFailuresLogged: number;
  updatedAt: string;
}

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

export function validateCreateArcSealInput(raw: unknown): CreateArcSealInput {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Request body must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) {
    throw new Error('idempotencyKey must be 3-128 characters');
  }
  const messageId = typeof obj.messageId === 'string' ? obj.messageId.trim() : '';
  if (messageId.length < 3 || messageId.length > 256) {
    throw new Error('messageId must be 3-256 characters');
  }
  const arcDomain = typeof obj.arcDomain === 'string' ? obj.arcDomain.trim().toLowerCase() : '';
  if (!DOMAIN_RE.test(arcDomain)) {
    throw new Error('arcDomain must be a valid domain');
  }
  const selector = typeof obj.selector === 'string' && obj.selector.trim() ? obj.selector.trim().toLowerCase() : 'arc1';
  if (!/^[a-z0-9_-]{1,32}$/.test(selector)) {
    throw new Error('selector must be 1-32 alphanumeric characters');
  }
  const instanceIndex = obj.instanceIndex === undefined ? 1 : Number(obj.instanceIndex);
  if (!Number.isInteger(instanceIndex) || instanceIndex < 1 || instanceIndex > 50) {
    throw new Error('instanceIndex must be an integer between 1 and 50 (RFC 8617)');
  }
  const chainValidation = (obj.chainValidation ?? 'none') as ArcChainValidation;
  if (!['none', 'pass', 'fail'].includes(chainValidation)) {
    throw new Error('chainValidation must be none, pass, or fail');
  }
  const upstreamAuthStatus = (obj.upstreamAuthStatus ?? 'pass') as ArcUpstreamAuthStatus;
  if (!['pass', 'fail', 'neutral'].includes(upstreamAuthStatus)) {
    throw new Error('upstreamAuthStatus must be pass, fail, or neutral');
  }
  const headersDigest = typeof obj.headersDigest === 'string' ? obj.headersDigest.trim() : undefined;
  const signingSecret = typeof obj.signingSecret === 'string' ? obj.signingSecret : undefined;
  return {
    idempotencyKey,
    messageId,
    arcDomain,
    selector,
    instanceIndex,
    chainValidation,
    upstreamAuthStatus,
    headersDigest,
    signingSecret,
  };
}

export function validateUpdateArcSealInput(raw: unknown): UpdateArcSealInput {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Request body must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) {
    throw new Error('expectedVersion must be a positive integer');
  }
  const status = obj.status === undefined ? undefined : (obj.status as ArcSealStatus);
  if (status !== undefined && !['sealed', 'upstream_failed', 'revoked'].includes(status)) {
    throw new Error('status must be sealed, upstream_failed, or revoked');
  }
  const chainValidation = obj.chainValidation === undefined ? undefined : (obj.chainValidation as ArcChainValidation);
  if (chainValidation !== undefined && !['none', 'pass', 'fail'].includes(chainValidation)) {
    throw new Error('chainValidation must be none, pass, or fail');
  }
  return { expectedVersion, status, chainValidation };
}
