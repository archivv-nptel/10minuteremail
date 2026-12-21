export type OnboardingStage =
  | 'started'
  | 'import_parsed'
  | 'template_selected'
  | 'domain_verified'
  | 'completed';

export type OnboardingStatus = 'in_progress' | 'completed' | 'abandoned';

export type StarterTemplateId =
  | 'saas_support'
  | 'security_ops'
  | 'ci_ephemeral'
  | 'founder_inbox';

export type ImportFormat = 'csv' | 'json';

export interface CreateOnboardingInput {
  workspaceName: string;
  templateId: StarterTemplateId;
  rawImportText?: string;
  importFormat?: ImportFormat;
}

export interface UpdateOnboardingInput {
  expectedVersion: number;
  stage?: OnboardingStage;
  templateId?: StarterTemplateId;
  status?: OnboardingStatus;
}

export interface OnboardingProgressRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  workspaceName: string;
  stage: OnboardingStage;
  templateId: StarterTemplateId;
  importedCount: number;
  invalidCount: number;
  importedAliases: string[];
  status: OnboardingStatus;
  auditChecksum: string;
  progressHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: string };

export interface StarterTemplateDefinition {
  id: StarterTemplateId;
  name: string;
  description: string;
  defaultAliases: readonly string[];
  retentionDays: number;
  autoForwardEnabled: boolean;
  recommendedStageOrder: readonly OnboardingStage[];
}

export interface ParsedAliasImportResult {
  validAliases: string[];
  invalidCount: number;
}

const ONBOARDING_STAGES: readonly OnboardingStage[] = [
  'started',
  'import_parsed',
  'template_selected',
  'domain_verified',
  'completed',
];

const ONBOARDING_STATUSES: readonly OnboardingStatus[] = [
  'in_progress',
  'completed',
  'abandoned',
];

const STARTER_TEMPLATE_IDS: readonly StarterTemplateId[] = [
  'saas_support',
  'security_ops',
  'ci_ephemeral',
  'founder_inbox',
];

const IMPORT_FORMATS: readonly ImportFormat[] = ['csv', 'json'];

export const STARTER_TEMPLATES: Readonly<
  Record<StarterTemplateId, StarterTemplateDefinition>
> = {
  saas_support: {
    id: 'saas_support',
    name: 'SaaS Support Desk',
    description:
      'Shared triage aliases for customer support, billing inquiries, and SLA-tracked escalations.',
    defaultAliases: ['support', 'billing', 'help', 'escalations'],
    retentionDays: 90,
    autoForwardEnabled: true,
    recommendedStageOrder: [
      'started',
      'import_parsed',
      'template_selected',
      'domain_verified',
      'completed',
    ],
  },
  security_ops: {
    id: 'security_ops',
    name: 'Security Operations',
    description:
      'Hardened intake aliases for vulnerability disclosures, abuse reports, and SOC alerts.',
    defaultAliases: ['security', 'abuse', 'soc-alerts', 'dmarc'],
    retentionDays: 365,
    autoForwardEnabled: false,
    recommendedStageOrder: [
      'started',
      'import_parsed',
      'template_selected',
      'domain_verified',
      'completed',
    ],
  },
  ci_ephemeral: {
    id: 'ci_ephemeral',
    name: 'CI Ephemeral Inboxes',
    description:
      'Short-lived disposable test aliases designed for automated end-to-end verification pipelines.',
    defaultAliases: ['ci-smoke', 'qa-verify', 'staging-hooks'],
    retentionDays: 7,
    autoForwardEnabled: false,
    recommendedStageOrder: ['started', 'template_selected', 'completed'],
  },
  founder_inbox: {
    id: 'founder_inbox',
    name: 'Founder Unified Inbox',
    description:
      'Lightweight alias routing for early-stage founders managing press, investors, and customer feedback.',
    defaultAliases: ['founders', 'press', 'investors', 'hello'],
    retentionDays: 180,
    autoForwardEnabled: true,
    recommendedStageOrder: [
      'started',
      'import_parsed',
      'template_selected',
      'domain_verified',
      'completed',
    ],
  },
};

export const VALID_STAGE_TRANSITIONS: Readonly<
  Record<OnboardingStage, readonly OnboardingStage[]>
> = {
  started: ['import_parsed', 'template_selected'],
  import_parsed: ['template_selected'],
  template_selected: ['domain_verified', 'completed'],
  domain_verified: ['completed'],
  completed: [],
};

export function isValidStageTransition(
  from: OnboardingStage,
  to: OnboardingStage,
): boolean {
  const allowed = VALID_STAGE_TRANSITIONS[from];
  return allowed.includes(to);
}

const RFC_EMAIL_REGEX =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const TLD_ALPHA_REGEX = /^[a-z]{2,63}$/i;

function isValidRfcEmail(candidate: string): boolean {
  if (candidate.length === 0 || candidate.length > 254) {
    return false;
  }
  if (!RFC_EMAIL_REGEX.test(candidate)) {
    return false;
  }
  const atIndex = candidate.indexOf('@');
  if (atIndex <= 0 || atIndex !== candidate.lastIndexOf('@')) {
    return false;
  }
  const local = candidate.slice(0, atIndex);
  const domain = candidate.slice(atIndex + 1);
  if (local.length > 64 || domain.length > 253) {
    return false;
  }
  if (
    local.startsWith('.') ||
    local.endsWith('.') ||
    local.includes('..')
  ) {
    return false;
  }
  const labels = domain.split('.');
  const tld = labels[labels.length - 1];
  if (!tld || !TLD_ALPHA_REGEX.test(tld)) {
    return false;
  }
  return true;
}

function stripCsvQuotes(cell: string): string {
  const trimmed = cell.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

const CSV_HEADER_NAMES = new Set([
  'email',
  'alias',
  'address',
  'email_address',
  'alias_email',
]);

const MAX_IMPORT_BYTES = 128 * 1024;
const MAX_IMPORT_ROWS = 2000;

function isWithinImportBudget(text: string): boolean {
  return text.length <= MAX_IMPORT_BYTES && new TextEncoder().encode(text).byteLength <= MAX_IMPORT_BYTES;
}

function parseCsvCandidates(rawText: string): string[] {
  const lines = rawText.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  const first = stripCsvQuotes(lines[0] ?? '').toLowerCase();
  const rows = CSV_HEADER_NAMES.has(first) ? lines.slice(1) : lines;
  if (rows.length > MAX_IMPORT_ROWS) throw new Error('Alias import exceeds 2000 rows.');
  if (lines.some(line => /[,;\t]/.test(line))) {
    throw new Error('Alias import accepts one address column only.');
  }
  return rows.map(stripCsvQuotes);
}

function extractJsonEntryCandidate(entry: unknown): string | null {
  if (typeof entry === 'string') {
    return entry.trim();
  }
  if (entry !== null && typeof entry === 'object' && !Array.isArray(entry)) {
    const record = entry as Record<string, unknown>;
    const keys = Object.keys(record);
    if (keys.length !== 1 || !['email', 'alias', 'address'].includes(keys[0])) {
      throw new Error('Alias import entries must contain one address field only.');
    }
    if (typeof record.email === 'string') {
      return record.email.trim();
    }
    if (typeof record.alias === 'string') {
      return record.alias.trim();
    }
    if (typeof record.address === 'string') {
      return record.address.trim();
    }
  }
  return null;
}

export function parseAliasImport(
  rawText: string,
  format: ImportFormat,
): ParsedAliasImportResult {
  if (!isWithinImportBudget(rawText)) throw new Error('Alias import exceeds 128 KiB.');
  const trimmed = rawText.trim();
  if (trimmed.length === 0) {
    return { validAliases: [], invalidCount: 0 };
  }

  const seen = new Set<string>();
  const validAliases: string[] = [];
  let invalidCount = 0;

  if (format === 'csv') {
    const candidates = parseCsvCandidates(trimmed);
    for (const candidate of candidates) {
      if (isValidRfcEmail(candidate)) {
        const normalized = candidate.toLowerCase();
        if (!seen.has(normalized)) {
          seen.add(normalized);
          validAliases.push(normalized);
        }
      } else {
        invalidCount += 1;
      }
    }
    return { validAliases, invalidCount };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { validAliases: [], invalidCount: 1 };
  }

  let entries: unknown[];
  if (Array.isArray(parsed)) {
    entries = parsed;
  } else if (parsed !== null && typeof parsed === 'object') {
    const obj = parsed as Record<string, unknown>;
    if (Object.keys(obj).length !== 1 || (!Array.isArray(obj.aliases) && !Array.isArray(obj.emails))) {
      throw new Error('Alias import requires an aliases or emails list with no other fields.');
    }
    if (Array.isArray(obj.aliases)) {
      entries = obj.aliases;
    } else if (Array.isArray(obj.emails)) {
      entries = obj.emails;
    } else {
      return { validAliases: [], invalidCount: 1 };
    }
  } else {
    return { validAliases: [], invalidCount: 1 };
  }

  if (entries.length > MAX_IMPORT_ROWS) throw new Error('Alias import exceeds 2000 rows.');
  for (const entry of entries) {
    const candidate = extractJsonEntryCandidate(entry);
    if (candidate !== null && isValidRfcEmail(candidate)) {
      const normalized = candidate.toLowerCase();
      if (!seen.has(normalized)) {
        seen.add(normalized);
        validAliases.push(normalized);
      }
    } else {
      invalidCount += 1;
    }
  }

  return { validAliases, invalidCount };
}

function isPlainRecord(raw: unknown): raw is Record<string, unknown> {
  return raw !== null && typeof raw === 'object' && !Array.isArray(raw);
}

function isStarterTemplateId(value: unknown): value is StarterTemplateId {
  return (
    typeof value === 'string' &&
    (STARTER_TEMPLATE_IDS as readonly string[]).includes(value)
  );
}

function isOnboardingStage(value: unknown): value is OnboardingStage {
  return (
    typeof value === 'string' &&
    (ONBOARDING_STAGES as readonly string[]).includes(value)
  );
}

function isOnboardingStatus(value: unknown): value is OnboardingStatus {
  return (
    typeof value === 'string' &&
    (ONBOARDING_STATUSES as readonly string[]).includes(value)
  );
}

function isImportFormat(value: unknown): value is ImportFormat {
  return (
    typeof value === 'string' &&
    (IMPORT_FORMATS as readonly string[]).includes(value)
  );
}

export function validateCreateOnboardingInput(
  raw: unknown,
): ValidationResult<CreateOnboardingInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, error: 'Payload must be a JSON object.' };
  }

  if (typeof raw.workspaceName !== 'string') {
    return { ok: false, error: 'workspaceName must be a string.' };
  }
  const workspaceName = raw.workspaceName.trim();
  if (workspaceName.length < 2 || workspaceName.length > 120) {
    return {
      ok: false,
      error: 'workspaceName must be between 2 and 120 characters.',
    };
  }

  if (!isStarterTemplateId(raw.templateId)) {
    return {
      ok: false,
      error: `templateId must be one of: ${STARTER_TEMPLATE_IDS.join(', ')}.`,
    };
  }

  let rawImportText: string | undefined;
  if (raw.rawImportText !== undefined) {
    if (typeof raw.rawImportText !== 'string') {
      return { ok: false, error: 'rawImportText must be a string.' };
    }
    if (!isWithinImportBudget(raw.rawImportText)) {
      return {
        ok: false,
        error: 'Alias import exceeds 128 KiB.',
      };
    }
    rawImportText = raw.rawImportText;
  }

  let importFormat: ImportFormat | undefined;
  if (raw.importFormat !== undefined) {
    if (!isImportFormat(raw.importFormat)) {
      return {
        ok: false,
        error: 'importFormat must be either "csv" or "json".',
      };
    }
    importFormat = raw.importFormat;
  }

  const value: CreateOnboardingInput = {
    workspaceName,
    templateId: raw.templateId,
  };
  if (rawImportText !== undefined) {
    value.rawImportText = rawImportText;
  }
  if (importFormat !== undefined) {
    value.importFormat = importFormat;
  }

  return { ok: true, value };
}

export function validateUpdateOnboardingInput(
  raw: unknown,
): ValidationResult<UpdateOnboardingInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, error: 'Payload must be a JSON object.' };
  }

  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    return {
      ok: false,
      error: 'expectedVersion must be a positive integer.',
    };
  }

  const value: UpdateOnboardingInput = {
    expectedVersion: raw.expectedVersion,
  };
  let hasMutation = false;

  if (raw.stage !== undefined) {
    if (!isOnboardingStage(raw.stage)) {
      return {
        ok: false,
        error: `stage must be one of: ${ONBOARDING_STAGES.join(', ')}.`,
      };
    }
    value.stage = raw.stage;
    hasMutation = true;
  }

  if (raw.templateId !== undefined) {
    if (!isStarterTemplateId(raw.templateId)) {
      return {
        ok: false,
        error: `templateId must be one of: ${STARTER_TEMPLATE_IDS.join(', ')}.`,
      };
    }
    value.templateId = raw.templateId;
    hasMutation = true;
  }

  if (raw.status !== undefined) {
    if (!isOnboardingStatus(raw.status)) {
      return {
        ok: false,
        error: `status must be one of: ${ONBOARDING_STATUSES.join(', ')}.`,
      };
    }
    value.status = raw.status;
    hasMutation = true;
  }

  if (!hasMutation) {
    return {
      ok: false,
      error: 'At least one of stage, templateId, or status must be provided.',
    };
  }

  return { ok: true, value };
}
