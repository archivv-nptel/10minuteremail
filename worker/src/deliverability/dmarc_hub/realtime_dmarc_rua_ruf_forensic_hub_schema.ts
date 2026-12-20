export type DmarcReportType = 'rua' | 'ruf';
export type DmarcReportStatus = 'ingested' | 'alerted' | 'resolved';

export interface DmarcReportRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domain: string;
  reportType: DmarcReportType;
  reporterOrg: string;
  totalMessages: number;
  passCount: number;
  failCount: number;
  spfPassRateBps: number;
  dkimPassRateBps: number;
  dnsFixSuggestion: string | null;
  status: DmarcReportStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateDmarcReportInput {
  idempotencyKey: string;
  domain: string;
  reportType?: DmarcReportType;
  reporterOrg: string;
  rawXml: string;
}

export interface UpdateDmarcReportInput {
  status?: DmarcReportStatus;
  dnsFixSuggestion?: string | null;
  expectedVersion: number;
}

export interface DmarcHubUsageSummary {
  tenantId: string;
  totalReportsIngested: number;
  totalFailedMessages: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_REPORT_TYPES = new Set<DmarcReportType>(['rua', 'ruf']);
const VALID_STATUSES = new Set<DmarcReportStatus>(['ingested', 'alerted', 'resolved']);
const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const MAX_RAW_XML_LENGTH = 200000;

export function validateCreateDmarcReportInput(input: unknown): ValidationOutcome<CreateDmarcReportInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }

  const domain = typeof obj.domain === 'string' ? obj.domain.trim().toLowerCase() : '';
  if (domain.length === 0 || domain.length > 253 || !DOMAIN_RE.test(domain)) {
    return {
      ok: false,
      code: 'INVALID_DOMAIN',
      message: 'domain must be a valid domain name.',
    };
  }

  const rawReportType = typeof obj.reportType === 'string' ? obj.reportType.trim().toLowerCase() : 'rua';
  if (!VALID_REPORT_TYPES.has(rawReportType as DmarcReportType)) {
    return {
      ok: false,
      code: 'INVALID_REPORT_TYPE',
      message: 'reportType must be rua or ruf.',
    };
  }

  const reporterOrg = typeof obj.reporterOrg === 'string' ? obj.reporterOrg.trim() : '';
  if (reporterOrg.length < 2 || reporterOrg.length > 128) {
    return {
      ok: false,
      code: 'INVALID_REPORTER_ORG',
      message: 'reporterOrg must be 2-128 characters.',
    };
  }

  const rawXml = typeof obj.rawXml === 'string' ? obj.rawXml : '';
  if (rawXml.trim().length === 0 || rawXml.length > MAX_RAW_XML_LENGTH) {
    return {
      ok: false,
      code: 'INVALID_RAW_XML',
      message: `rawXml must be a non-empty string up to ${MAX_RAW_XML_LENGTH} characters.`,
    };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      domain,
      reportType: rawReportType as DmarcReportType,
      reporterOrg,
      rawXml,
    },
  };
}

export function validateUpdateDmarcReportInput(input: unknown): ValidationOutcome<UpdateDmarcReportInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return {
      ok: false,
      code: 'INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateDmarcReportInput = { expectedVersion };

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as DmarcReportStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be ingested, alerted, or resolved.',
      };
    }
    out.status = obj.status as DmarcReportStatus;
  }

  if (obj.dnsFixSuggestion !== undefined) {
    if (obj.dnsFixSuggestion === null || obj.dnsFixSuggestion === '') {
      out.dnsFixSuggestion = null;
    } else if (typeof obj.dnsFixSuggestion === 'string') {
      out.dnsFixSuggestion = obj.dnsFixSuggestion.trim().slice(0, 1000);
    } else {
      return {
        ok: false,
        code: 'INVALID_DNS_FIX_SUGGESTION',
        message: 'dnsFixSuggestion must be a string or null.',
      };
    }
  }

  return { ok: true, value: out };
}
