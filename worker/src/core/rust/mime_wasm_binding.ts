import type { ParsedMimePart } from './rust_wasm_mime_smime_parser_schema.ts';
import { MimeParserDomainError } from './rust_wasm_mime_smime_parser_adapter.ts';

export interface MimeHeaderSummary {
  subject: string;
  sender: string;
  parts: ParsedMimePart[];
}

export interface MimeParserBinding {
  fetch(input: Request): Promise<Response>;
}

function isMimePart(value: unknown, index: number): value is ParsedMimePart {
  if (!value || typeof value !== 'object') return false;
  const part = value as Partial<ParsedMimePart>;
  return part.partIndex === index &&
    typeof part.contentType === 'string' && part.contentType.length <= 128 &&
    typeof part.transferEncoding === 'string' && part.transferEncoding.length <= 24 &&
    (part.filename === null || (typeof part.filename === 'string' && part.filename.length <= 256)) &&
    typeof part.byteSize === 'number' && Number.isSafeInteger(part.byteSize) &&
    part.byteSize >= 0 && part.byteSize <= 3_145_728 &&
    typeof part.sha256Hex === 'string' && /^[a-f0-9]{64}$/.test(part.sha256Hex) &&
    typeof part.textPreview === 'string' && part.textPreview.length <= 120;
}

export function boundMimeHeaderParser(binding: MimeParserBinding) {
  return async (rawMime: string): Promise<MimeHeaderSummary> => {
    try {
      const response = await binding.fetch(new Request('https://mime-parser.internal/header-summary', {
        method: 'POST', headers: { 'Content-Type': 'message/rfc822' },
        body: rawMime, signal: AbortSignal.timeout(1500),
      }));
      if (!response.ok) throw new Error('Parser unavailable.');
      const result: unknown = await response.json();
      if (!result || typeof result !== 'object' || !('subject' in result) || !('sender' in result) ||
          typeof result.subject !== 'string' || typeof result.sender !== 'string' ||
          result.subject.length > 1024 || result.sender.length > 512 ||
          !('parts' in result) || !Array.isArray(result.parts) || result.parts.length > 256 ||
          !result.parts.every(isMimePart)) {
        throw new Error('Invalid parser response.');
      }
      return { subject: result.subject, sender: result.sender, parts: result.parts };
    } catch {
      throw new MimeParserDomainError('MIME_WASM_UNAVAILABLE', 'The Rust MIME parser is unavailable.', 503);
    }
  };
}
