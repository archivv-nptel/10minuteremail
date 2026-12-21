// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { createApp, h, nextTick } from 'vue';
import ProdControlPlane from '../../../views/ProdControlPlane.vue';

it('submits MIME with a body idempotency key, shows stored jobs, and archives by PUT', async () => {
  const root = '/api/v2/10minuteremail/rust-wasm-mime-s-mime-parser-v2';
  let status = 'completed';
  let version = 1;
  let saved = false;
  const rawMime = 'Subject: Billing\n\nExample payload';
  const fetchImpl = vi.fn(async (url: RequestInfo | URL, options?: RequestInit) => {
    if (options?.method === 'POST') {
      expect(url).toBe(root + '/parse');
      const payload = JSON.parse(String(options.body));
      expect(payload.rawMime).toBe(rawMime);
      expect(payload.idempotencyKey).toBe((options.headers as Record<string, string>)['Idempotency-Key']);
      expect(payload.idempotencyKey).toBeTruthy();
      saved = true;
      return Response.json({ ok: true }, { status: 201 });
    }
    if (options?.method === 'PUT') {
      expect(url).toBe(root + '/jobs/mime_1');
      expect(JSON.parse(String(options.body))).toEqual({ status: 'archived', expectedVersion: 1 });
      status = 'archived';
      version += 1;
      return Response.json({ ok: true });
    }
    expect(url).toBe(root + '/jobs');
    return Response.json({ ok: true, usage: { totalParsedMessages: 1 }, jobs: saved ? [{
      id: 'mime_1', subject: 'Billing', sender: 'billing@example.test', partCount: 2,
      attachmentCount: 1, status, version, smime: { signed: true, verified: false },
    }] : [] });
  });
  const container = document.createElement('div');
  document.body.appendChild(container);
  const app = createApp({ render: () => h(ProdControlPlane, { fetchImpl, initialTab: 'mimeParser' }) });
  app.mount(container);
  try {
    const input = container.querySelector<HTMLTextAreaElement>('#f02-raw-mime')!;
    input.value = rawMime;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    await nextTick();
    input.closest('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    const jobs = () => container.querySelector('[data-testid="jobs-table"]');
    await vi.waitFor(() => expect(jobs()?.textContent).toContain('Unverified'));
    expect(container.querySelector('[data-testid="usage-count"]')?.textContent).toContain('1');
    container.querySelector<HTMLButtonElement>('[aria-label="Archive Billing"]')!.click();
    await vi.waitFor(() => expect(jobs()?.textContent).toContain('archived (v2)'));
  } finally {
    app.unmount();
    container.remove();
  }
});
