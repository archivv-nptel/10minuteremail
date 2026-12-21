import {
  validateCreateDocumentExportInput,
  validateUpdateDocumentExportInput,
} from './r01_deterministic_pdf_branded_report_export_schema.ts';
import type {
  CreateDocumentExportInput,
  DocumentExportRecord,
  ExportJobStatus,
  PdfProfile,
  ReportSection,
  UpdateDocumentExportInput,
} from './r01_deterministic_pdf_branded_report_export_schema.ts';

export class DocumentExportConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DocumentExportConflictError';
  }
}

export class DocumentExportNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DocumentExportNotFoundError';
  }
}

interface DocumentExportRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  template_name: string;
  brand_title: string;
  pdf_profile: string;
  serialized_html: string;
  ast_manifest_json: string;
  output_sha256: string;
  render_duration_ms: number;
  status: string;
  audit_checksum: string;
  export_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface AstManifestNodeHeader {
  type: 'header';
  title: string;
  profile: PdfProfile;
}

interface AstManifestNodeSection {
  type: 'section';
  index: number;
  heading: string;
  body: string;
}

interface AstManifest {
  schemaVersion: '1.0';
  templateName: string;
  brandTitle: string;
  pdfProfile: PdfProfile;
  sectionCount: number;
  nodes: Array<AstManifestNodeHeader | AstManifestNodeSection>;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

export function escapeHtml(text: string): string {
  return text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function normalizeLineEndings(text: string): string {
  return text.replaceAll('\r\n', '\n').replaceAll('\r', '\n').trim();
}

export function serializeBrandedHtmlAndAst(input: {
  templateName: string;
  brandTitle: string;
  pdfProfile: PdfProfile;
  sections: ReportSection[];
}): { serializedHtml: string; astManifestJson: string } {
  const templateName = normalizeLineEndings(input.templateName);
  const brandTitle = normalizeLineEndings(input.brandTitle);
  const pdfProfile = input.pdfProfile;
  const normalizedSections: ReportSection[] = input.sections.map((section) => ({
    heading: normalizeLineEndings(section.heading),
    body: normalizeLineEndings(section.body),
  }));

  const safeTemplate = escapeHtml(templateName);
  const safeTitle = escapeHtml(brandTitle);
  const safeProfile = escapeHtml(pdfProfile);

  const sectionMarkup = normalizedSections
    .map(
      (section, index) =>
        `<section data-section-index="${index}"><h2>${escapeHtml(section.heading)}</h2><p>${escapeHtml(section.body)}</p></section>`,
    )
    .join('');

  const serializedHtml = [
    '<!DOCTYPE html>',
    `<html lang="en" data-pdf-profile="${safeProfile}" data-template="${safeTemplate}">`,
    '<head>',
    '<meta charset="utf-8">',
    `<meta name="pdf-profile" content="${safeProfile}">`,
    `<title>${safeTitle}</title>`,
    '</head>',
    '<body>',
    `<header><h1>${safeTitle}</h1><p data-meta="template">${safeTemplate}</p><p data-meta="profile">${safeProfile}</p></header>`,
    `<main>${sectionMarkup}</main>`,
    '</body>',
    '</html>',
  ].join('');

  const manifest: AstManifest = {
    schemaVersion: '1.0',
    templateName,
    brandTitle,
    pdfProfile,
    sectionCount: normalizedSections.length,
    nodes: [
      { type: 'header', title: brandTitle, profile: pdfProfile },
      ...normalizedSections.map<AstManifestNodeSection>((section, index) => ({
        type: 'section',
        index,
        heading: section.heading,
        body: section.body,
      })),
    ],
  };

  return {
    serializedHtml,
    astManifestJson: JSON.stringify(manifest),
  };
}

function mapRow(row: DocumentExportRow): DocumentExportRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    templateName: row.template_name,
    brandTitle: row.brand_title,
    pdfProfile: row.pdf_profile as PdfProfile,
    artifactKind: 'html+ast',
    pdfReady: false,
    serializedHtml: row.serialized_html,
    astManifestJson: row.ast_manifest_json,
    outputSha256: row.output_sha256,
    renderDurationMs: row.render_duration_ms,
    status: row.status === 'archived' ? 'archived' : 'queued',
    auditChecksum: row.audit_checksum,
    exportHmac: row.export_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'template_name',
  'brand_title',
  'pdf_profile',
  'serialized_html',
  'ast_manifest_json',
  'output_sha256',
  'render_duration_ms',
  'status',
  'audit_checksum',
  'export_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class DocumentExportRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    exportId: string | null,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): Promise<void> {
    await this.db
      .prepare(
        'INSERT INTO f24_export_usage_ledger (id, tenant_id, export_id, action, latency_ms, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      )
      .bind(crypto.randomUUID(), tenantId, exportId, action, latencyMs, createdAt)
      .run();
  }

  async create(
    tenantId: string,
    input: CreateDocumentExportInput,
    idempotencyKey?: string,
  ): Promise<{ record: DocumentExportRecord; replayed: boolean; latencyMs: number }> {
    const validated = validateCreateDocumentExportInput(input);
    if (!validated.ok) throw new TypeError(validated.message);
    input = validated.value;
    const startedAt = Date.now();
    const normKey =
      idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;

    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f24_document_export_jobs WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<DocumentExportRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(
          tenantId,
          existing.id,
          'create_replay',
          latencyMs,
          new Date().toISOString(),
        );
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const renderStartedAt = Date.now();
    const { serializedHtml, astManifestJson } = serializeBrandedHtmlAndAst({
      templateName: input.templateName,
      brandTitle: input.brandTitle,
      pdfProfile: input.pdfProfile,
      sections: input.sections,
    });
    const outputSha256 = await sha256Hex(`${serializedHtml}\n--\n${astManifestJson}`);
    const renderDurationMs = Math.max(0, Date.now() - renderStartedAt);

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const status: ExportJobStatus = 'queued';
    const canonical = JSON.stringify({
      id,
      tenantId,
      templateName: input.templateName,
      brandTitle: input.brandTitle,
      pdfProfile: input.pdfProfile,
      outputSha256,
      status,
      version: 1,
    });
    const [auditChecksum, exportHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:1:${canonical}`),
    ]);

    await this.db
      .prepare(
        `INSERT INTO f24_document_export_jobs (${SELECT_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.templateName,
        input.brandTitle,
        input.pdfProfile,
        serializedHtml,
        astManifestJson,
        outputSha256,
        renderDurationMs,
        status,
        auditChecksum,
        exportHmac,
        1,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs, nowIso);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: normKey,
        templateName: input.templateName,
        brandTitle: input.brandTitle,
        pdfProfile: input.pdfProfile,
        artifactKind: 'html+ast',
        pdfReady: false,
        serializedHtml,
        astManifestJson,
        outputSha256,
        renderDurationMs,
        status,
        auditChecksum,
        exportHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<DocumentExportRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f24_document_export_jobs WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<DocumentExportRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<DocumentExportRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f24_document_export_jobs WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<DocumentExportRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateDocumentExportInput,
  ): Promise<DocumentExportRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new DocumentExportNotFoundError(`Document export job '${id}' not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new DocumentExportConflictError(
        `Version conflict for '${id}': expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const validated = validateUpdateDocumentExportInput(input);
    if (!validated.ok) throw new TypeError(validated.message);
    input = validated.value;

    const nextBrandTitle = input.brandTitle ?? existing.brandTitle;
    const nextPdfProfile = input.pdfProfile ?? existing.pdfProfile;
    const nextStatus = input.status ?? existing.status;
    let nextSerializedHtml = existing.serializedHtml;
    let nextAstManifestJson = existing.astManifestJson;
    let nextOutputSha256 = existing.outputSha256;
    let nextRenderDurationMs = existing.renderDurationMs;

    const shouldRerender =
      input.brandTitle !== undefined ||
      input.pdfProfile !== undefined ||
      input.sections !== undefined;

    if (shouldRerender) {
      const renderStartedAt = Date.now();
      let sectionsToRender: ReportSection[];
      if (input.sections !== undefined) {
        sectionsToRender = input.sections;
      } else {
        const parsed = JSON.parse(existing.astManifestJson) as AstManifest;
        sectionsToRender = parsed.nodes
          .filter((node): node is AstManifestNodeSection => node.type === 'section')
          .map((node) => ({ heading: node.heading, body: node.body }));
      }
      const rendered = serializeBrandedHtmlAndAst({
        templateName: existing.templateName,
        brandTitle: nextBrandTitle,
        pdfProfile: nextPdfProfile,
        sections: sectionsToRender,
      });
      nextSerializedHtml = rendered.serializedHtml;
      nextAstManifestJson = rendered.astManifestJson;
      nextOutputSha256 = await sha256Hex(`${nextSerializedHtml}\n--\n${nextAstManifestJson}`);
      nextRenderDurationMs = Math.max(0, Date.now() - renderStartedAt);
    }

    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const canonical = JSON.stringify({
      id,
      tenantId,
      templateName: existing.templateName,
      brandTitle: nextBrandTitle,
      pdfProfile: nextPdfProfile,
      outputSha256: nextOutputSha256,
      status: nextStatus,
      version: nextVersion,
    });
    const [auditChecksum, exportHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${nextVersion}:${canonical}`),
    ]);

    const res = await this.db
      .prepare(
        `UPDATE f24_document_export_jobs
         SET brand_title = ?, pdf_profile = ?, serialized_html = ?, ast_manifest_json = ?,
             output_sha256 = ?, render_duration_ms = ?, status = ?, audit_checksum = ?,
             export_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextBrandTitle,
        nextPdfProfile,
        nextSerializedHtml,
        nextAstManifestJson,
        nextOutputSha256,
        nextRenderDurationMs,
        nextStatus,
        auditChecksum,
        exportHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if (res.meta.changes === 0) {
      throw new DocumentExportConflictError(`Concurrent modification detected for '${id}'.`);
    }

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'update', latencyMs, nowIso);

    return {
      ...existing,
      brandTitle: nextBrandTitle,
      pdfProfile: nextPdfProfile,
      serializedHtml: nextSerializedHtml,
      astManifestJson: nextAstManifestJson,
      outputSha256: nextOutputSha256,
      renderDurationMs: nextRenderDurationMs,
      status: nextStatus,
      auditChecksum,
      exportHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        'UPDATE f24_document_export_jobs SET deleted_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL',
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if (res.meta.changes === 0) {
      throw new DocumentExportNotFoundError(`Document export job '${id}' not found.`);
    }
    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'delete', latencyMs, nowIso);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f24_export_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
