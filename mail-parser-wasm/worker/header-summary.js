const MAX_BYTES = 1048576;

export function headerSummaryHandler(parse) {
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
        return Response.json({ subject: parsed.subject.slice(0, 1024), sender: parsed.sender.slice(0, 512) }, {
          headers: { 'Cache-Control': 'no-store' },
        });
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
