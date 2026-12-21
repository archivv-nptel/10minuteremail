const MAX_BYTES = 1048576;

export function headerSummaryHandler(parse, parseLeaves) {
  return async function fetch(request) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/header-summary') {
      return new Response(null, { status: 404 });
    }
    const reader = request.body?.getReader();
    if (!reader) return new Response(null, { status: 400 });
    const decoder = new TextDecoder('utf-8', { fatal: true });
    let mime = '';
    let size = 0;
    try {
      for (;;) {
        const next = await reader.read();
        if (next.done) break;
        size += next.value.byteLength;
        if (size > MAX_BYTES) {
          await reader.cancel();
          return new Response(null, { status: 413 });
        }
        mime += decoder.decode(next.value, { stream: true });
      }
      mime += decoder.decode();
      if (!mime.trim()) return new Response(null, { status: 400 });
      const parsed = parse(mime);
      try {
        const leaves = parseLeaves(mime);
        try {
          const parts = [];
          for (const [partIndex, part] of leaves.entries()) {
            const content = part.content;
            const contentType = part.content_type.toLowerCase().slice(0, 128);
            const digest = await crypto.subtle.digest('SHA-256', content);
            parts.push({
              partIndex,
              contentType,
              transferEncoding: part.transfer_encoding.toLowerCase().slice(0, 24),
              filename: part.filename?.slice(0, 256) ?? null,
              byteSize: content.byteLength,
              sha256Hex: [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join(''),
              textPreview: contentType.startsWith('text/')
                ? new TextDecoder().decode(content.subarray(0, 480)).slice(0, 120) : '',
            });
          }
          return Response.json({ subject: parsed.subject.slice(0, 1024), sender: parsed.sender.slice(0, 512), parts }, {
            headers: { 'Cache-Control': 'no-store' },
          });
        } finally {
          for (const part of leaves) part.free();
        }
      } finally {
        parsed.free?.();
      }
    } catch {
      return new Response(null, { status: 422 });
    } finally {
      reader.releaseLock();
    }
  };
}
