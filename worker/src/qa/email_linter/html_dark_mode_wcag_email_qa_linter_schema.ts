export type EmailLintStatus = 'passed' | 'warnings' | 'failed';
export type TargetClient = 'outlook_win' | 'gmail_web' | 'apple_mail' | 'ios_mail' | 'all';

export interface EmailLintIssue {
  ruleId: string;
  severity: 'error' | 'warning';
  client: string;
  message: string;
  autoFixHint: string;
}

export interface EmailLintReportRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  templateName: string;
  targetClients: TargetClient[];
  outlookBugCount: number;
  darkModeIssues: number;
  wcagViolations: number;
  scorePct: number;
  issues: EmailLintIssue[];
  status: EmailLintStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateEmailLintInput {
  idempotencyKey: string;
  templateName: string;
  htmlSource: string;
  targetClients?: TargetClient[];
  enforceDarkMode?: boolean;
  enforceWcagAa?: boolean;
}

export interface UpdateEmailLintInput {
  templateName?: string;
  status?: EmailLintStatus;
  expectedVersion: number;
}

export interface EmailLinterUsageSummary {
  tenantId: string;
  totalLintRuns: number;
  totalIssuesFound: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<EmailLintStatus>(['passed', 'warnings', 'failed']);
const VALID_CLIENTS = new Set<TargetClient>(['outlook_win', 'gmail_web', 'apple_mail', 'ios_mail', 'all']);
const DEFAULT_TARGET_CLIENTS: TargetClient[] = ['outlook_win', 'gmail_web', 'apple_mail'];
const MAX_HTML_LENGTH = 200000;

export function validateCreateEmailLintInput(input: unknown): ValidationOutcome<CreateEmailLintInput> {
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

  const templateName = typeof obj.templateName === 'string' ? obj.templateName.trim() : '';
  if (templateName.length < 2 || templateName.length > 128) {
    return {
      ok: false,
      code: 'INVALID_TEMPLATE_NAME',
      message: 'templateName must be 2-128 characters.',
    };
  }

  if (typeof obj.htmlSource !== 'string' || obj.htmlSource.trim().length === 0) {
    return {
      ok: false,
      code: 'INVALID_HTML_SOURCE',
      message: 'htmlSource must be a non-empty string.',
    };
  }
  if (obj.htmlSource.length > MAX_HTML_LENGTH) {
    return {
      ok: false,
      code: 'HTML_SOURCE_TOO_LARGE',
      message: `htmlSource must not exceed ${MAX_HTML_LENGTH} characters.`,
    };
  }
  const htmlSource = obj.htmlSource;

  let targetClients: TargetClient[] = [...DEFAULT_TARGET_CLIENTS];
  if (obj.targetClients !== undefined) {
    if (!Array.isArray(obj.targetClients) || obj.targetClients.length === 0) {
      return {
        ok: false,
        code: 'INVALID_TARGET_CLIENTS',
        message: 'targetClients must be a non-empty array of valid email clients.',
      };
    }
    const normalized: TargetClient[] = [];
    for (const client of obj.targetClients) {
      if (typeof client !== 'string' || !VALID_CLIENTS.has(client.trim() as TargetClient)) {
        return {
          ok: false,
          code: 'INVALID_TARGET_CLIENT',
          message: 'Each targetClient must be outlook_win, gmail_web, apple_mail, ios_mail, or all.',
        };
      }
      const typed = client.trim() as TargetClient;
      if (!normalized.includes(typed)) {
        normalized.push(typed);
      }
    }
    targetClients = normalized;
  }

  const enforceDarkMode = obj.enforceDarkMode === undefined ? true : Boolean(obj.enforceDarkMode);
  const enforceWcagAa = obj.enforceWcagAa === undefined ? true : Boolean(obj.enforceWcagAa);

  return {
    ok: true,
    value: {
      idempotencyKey,
      templateName,
      htmlSource,
      targetClients,
      enforceDarkMode,
      enforceWcagAa,
    },
  };
}

export function validateUpdateEmailLintInput(input: unknown): ValidationOutcome<UpdateEmailLintInput> {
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

  const out: UpdateEmailLintInput = { expectedVersion };

  if (obj.templateName !== undefined) {
    if (typeof obj.templateName !== 'string') {
      return {
        ok: false,
        code: 'INVALID_TEMPLATE_NAME',
        message: 'templateName must be a string.',
      };
    }
    const trimmed = obj.templateName.trim();
    if (trimmed.length < 2 || trimmed.length > 128) {
      return {
        ok: false,
        code: 'INVALID_TEMPLATE_NAME',
        message: 'templateName must be 2-128 characters.',
      };
    }
    out.templateName = trimmed;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as EmailLintStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be passed, warnings, or failed.',
      };
    }
    out.status = obj.status as EmailLintStatus;
  }

  return { ok: true, value: out };
}
