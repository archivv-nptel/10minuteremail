import { MimeParserDomainError } from './rust_wasm_mime_smime_parser_adapter.ts';

export interface MimeHeaderSummary {
  subject: string;
  sender: string;
}

export interface MimeParserBinding {
  fetch(input: Request): Promise<Response>;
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
          result.subject.length > 1024 || result.sender.length > 512) {
        throw new Error('Invalid parser response.');
      }
      return { subject: result.subject, sender: result.sender };
    } catch {
      throw new MimeParserDomainError('MIME_WASM_UNAVAILABLE', 'The Rust MIME parser is unavailable.', 503);
    }
  };
}
