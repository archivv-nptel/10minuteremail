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

const MAX_SIDECAR_BYTES = 1_048_576;
const SIDECAR_TIMEOUT_MS = 1_500;

async function readSummary(response: Response, signal: AbortSignal): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Empty parser response.');
  const abort = () => { void reader.cancel().catch(() => undefined); };
  signal.addEventListener('abort', abort, { once: true });
  try {
    signal.throwIfAborted();
    if (!response.ok || Number(response.headers.get('content-length')) > MAX_SIDECAR_BYTES) {
      throw new Error('Invalid parser response.');
    }
    let bytes = 0;
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
    const chunks: string[] = [];
    while (true) {
      const next = await reader.read();
      signal.throwIfAborted();
      if (next.done) break;
      bytes += next.value.byteLength;
      if (bytes > MAX_SIDECAR_BYTES) throw new Error('Oversized parser response.');
      if (next.value.byteLength > 0) chunks.push(decoder.decode(next.value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return JSON.parse(chunks.join(''));
  } catch (error) {
    abort();
    throw error;
  } finally {
    signal.removeEventListener('abort', abort);
    reader.releaseLock();
  }
}

export function boundMimeHeaderParser(binding: MimeParserBinding) {
  return async (rawMime: string): Promise<MimeHeaderSummary> => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const deadline = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          controller.abort();
          reject(new Error('Parser deadline exceeded.'));
        }, SIDECAR_TIMEOUT_MS);
      });
      const summary = binding.fetch(new Request('https://mime-parser.internal/header-summary', {
        method: 'POST', headers: { 'Content-Type': 'message/rfc822' },
        body: rawMime, signal: controller.signal,
      })).then(response => readSummary(response, controller.signal));
      const result = await Promise.race([deadline, summary]);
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
    } finally {
      clearTimeout(timer);
    }
  };
}
