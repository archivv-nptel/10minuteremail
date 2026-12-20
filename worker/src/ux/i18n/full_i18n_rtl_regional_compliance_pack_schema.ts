export type TextDirection = 'ltr' | 'rtl';

export type ComplianceRegion = 'GDPR_EU' | 'DPDP_IN' | 'CCPA_US' | 'PDPA_SG' | 'GLOBAL';

export type I18nBundleStatus = 'published' | 'draft' | 'archived';

export interface CreateI18nBundleInput {
  locale: string;
  complianceRegion: ComplianceRegion;
  messages: Record<string, string>;
}

export interface UpdateI18nBundleInput {
  expectedVersion: number;
  status?: I18nBundleStatus;
  messages?: Record<string, string>;
}

export interface I18nBundleRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  locale: string;
  textDirection: TextDirection;
  complianceRegion: ComplianceRegion;
  messages: Record<string, string>;
  icuPlaceholders: string[];
  estimatedGzipBytes: number;
  meetsSizeSla: boolean;
  status: I18nBundleStatus;
  auditChecksum: string;
  bundleHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const RTL_BASE_SUBTAGS = new Set<string>(['ar', 'he', 'fa', 'ur']);

const VALID_COMPLIANCE_REGIONS: readonly ComplianceRegion[] = [
  'GDPR_EU',
  'DPDP_IN',
  'CCPA_US',
  'PDPA_SG',
  'GLOBAL',
];

const VALID_STATUSES: readonly I18nBundleStatus[] = ['published', 'draft', 'archived'];

const LOCALE_REGEX = /^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8}){0,3}$/;
const MESSAGE_KEY_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const ICU_PLACEHOLDER_REGEX = /\{([a-zA-Z0-9_]+)\}/g;

const MAX_MESSAGE_KEYS = 2000;
const MAX_MESSAGE_VALUE_LENGTH = 4000;

export function detectTextDirection(locale: string): TextDirection {
  const baseSubtag = locale.trim().split(/[-_]/)[0]?.toLowerCase() ?? '';
  return RTL_BASE_SUBTAGS.has(baseSubtag) ? 'rtl' : 'ltr';
}

export function extractIcuPlaceholders(messages: Record<string, string>): string[] {
  const tokens = new Set<string>();
  for (const value of Object.values(messages)) {
    ICU_PLACEHOLDER_REGEX.lastIndex = 0;
    let match = ICU_PLACEHOLDER_REGEX.exec(value);
    while (match !== null) {
      tokens.add(`{${match[1]}}`);
      match = ICU_PLACEHOLDER_REGEX.exec(value);
    }
  }
  return Array.from(tokens).sort((a, b) => a.localeCompare(b));
}

function validateMessagesMap(raw: unknown): { ok: true; value: Record<string, string> } | { ok: false; errors: string[] } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['messages must be a non-null JSON object mapping keys to strings.'] };
  }
  const entries = Object.entries(raw as Record<string, unknown>);
  if (entries.length === 0) {
    return { ok: false, errors: ['messages must contain at least one key-value pair.'] };
  }
  if (entries.length > MAX_MESSAGE_KEYS) {
    return { ok: false, errors: [`messages cannot contain more than ${MAX_MESSAGE_KEYS} keys.`] };
  }

  const errors: string[] = [];
  const normalized: Record<string, string> = {};
  for (const [key, value] of entries) {
    if (!MESSAGE_KEY_REGEX.test(key)) {
      errors.push(`Invalid message key: ${key}`);
      continue;
    }
    if (typeof value !== 'string') {
      errors.push(`Message value for key "${key}" must be a string.`);
      continue;
    }
    if (value.length > MAX_MESSAGE_VALUE_LENGTH) {
      errors.push(`Message value for key "${key}" exceeds ${MAX_MESSAGE_VALUE_LENGTH} characters.`);
      continue;
    }
    normalized[key] = value;
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: normalized };
}

export function validateCreateI18nBundleInput(raw: unknown): ValidationResult<CreateI18nBundleInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const locale = typeof obj.locale === 'string' ? obj.locale.trim() : '';
  if (!LOCALE_REGEX.test(locale)) {
    errors.push('locale must be a valid BCP-47 locale tag (e.g. en-US, ar-SA, he-IL).');
  }

  const complianceRegion = obj.complianceRegion;
  if (
    typeof complianceRegion !== 'string' ||
    !VALID_COMPLIANCE_REGIONS.includes(complianceRegion as ComplianceRegion)
  ) {
    errors.push(`complianceRegion must be one of: ${VALID_COMPLIANCE_REGIONS.join(', ')}.`);
  }

  const messagesResult = validateMessagesMap(obj.messages);
  if (!messagesResult.ok) {
    errors.push(...messagesResult.errors);
  }

  if (errors.length > 0 || !messagesResult.ok) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      locale,
      complianceRegion: complianceRegion as ComplianceRegion,
      messages: messagesResult.value,
    },
  };
}

export function validateUpdateI18nBundleInput(raw: unknown): ValidationResult<UpdateI18nBundleInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: I18nBundleStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as I18nBundleStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as I18nBundleStatus;
    }
  }

  let messages: Record<string, string> | undefined;
  if (obj.messages !== undefined) {
    const messagesResult = validateMessagesMap(obj.messages);
    if (!messagesResult.ok) {
      errors.push(...messagesResult.errors);
    } else {
      messages = messagesResult.value;
    }
  }

  if (status === undefined && messages === undefined) {
    errors.push('At least one of status or messages must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(messages !== undefined ? { messages } : {}),
    },
  };
}
