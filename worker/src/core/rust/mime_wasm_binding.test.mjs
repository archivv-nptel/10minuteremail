import assert from 'node:assert/strict';
import { test } from 'node:test';
import { boundMimeHeaderParser } from './mime_wasm_binding.ts';

const unavailable = error => error.code === 'MIME_WASM_UNAVAILABLE';

test('private binding decodes a UTF-8 character split across chunks', async () => {
  const bytes = new TextEncoder().encode('{"subject":"Café","sender":"","parts":[]}');
  const split = bytes.indexOf(0xc3) + 1;
  const parse = boundMimeHeaderParser({
    fetch: async () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(bytes.slice(0, split));
        controller.enqueue(bytes.slice(split));
        controller.close();
      },
    })),
  });
  assert.equal((await parse('fixture')).subject, 'Café');
});

test('private binding rejects and cancels a body over its byte cap even without content length', async () => {
  let cancelled = false;
  const parse = boundMimeHeaderParser({
    fetch: async () => new Response(new ReadableStream({
      pull(controller) { controller.enqueue(new Uint8Array(600_000)); },
      cancel() { cancelled = true; },
    })),
  });
  await assert.rejects(parse('fixture'), unavailable);
  assert.equal(cancelled, true);
});

test('private binding deadline covers a stalled body and a binding that ignores abort', async () => {
  let cancelled = false;
  let signal;
  const [body, headers] = await Promise.allSettled([
    boundMimeHeaderParser({
      fetch: async () => new Response(new ReadableStream({ cancel() { cancelled = true; } })),
    })('fixture'),
    boundMimeHeaderParser({
      fetch: async request => { signal = request.signal; return new Promise(() => {}); },
    })('fixture'),
  ]);
  assert.equal(body.status, 'rejected');
  assert.equal(headers.status, 'rejected');
  assert.ok(unavailable(body.reason));
  assert.ok(unavailable(headers.reason));
  assert.equal(cancelled, true);
  assert.equal(signal.aborted, true);
});
