// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { createApp, h, nextTick } from 'vue';
import ProdControlPlane from '../../../views/ProdControlPlane.vue';

it('renders live route records and saves a versioned edit using the Worker contract', async () => {
  let status = 'active';
  let version = 3;
  const route = () => ({
    id: 'rt_1', domain: 'inbound.example.test', direction: 'inbound',
    targetPool: 'standard', status, version,
  });
  const fetchImpl = vi.fn(async (_input: RequestInfo | URL, options?: RequestInit) => {
    if (options?.method === 'PUT') {
      const patch = JSON.parse(String(options.body));
      expect(patch).toEqual({ status: 'paused', expectedVersion: 3 });
      status = patch.status;
      version += 1;
      return Response.json({ ok: true, route: route() });
    }
    return Response.json({ ok: true, routes: [route()], usageCount: 9, storageMode: 'd1' });
  });
  const container = document.createElement('div');
  document.body.appendChild(container);
  const app = createApp({ render: () => h(ProdControlPlane, { fetchImpl }) });
  app.mount(container);
  try {
    const auth = container.querySelector<HTMLInputElement>('#auth-token-input')!;
    auth.value = 'fixture-tenant-token';
    auth.dispatchEvent(new Event('input', { bubbles: true }));
    await nextTick();
    const load = Array.from(container.querySelectorAll('button')).find((btn) => btn.textContent?.includes('Load Active Feature'))!;
    load.click();
    const get = () => container.querySelector('[data-testid="router-row-rt_1"]');
    await vi.waitFor(() => expect(get()?.textContent).toContain('inbound.example.test'));
    expect(container.querySelector('[data-testid="router-usage-count"]')?.textContent).toContain('9');
    expect(fetchImpl.mock.calls[0][1]?.headers).toMatchObject({ Authorization: 'Bearer fixture-tenant-token' });

    container.querySelector<HTMLButtonElement>('[data-testid="router-inspect-rt_1"]')!.click();
    await nextTick();
    const editor = container.querySelector('[data-testid="edit-patch-modal"]')!;
    Array.from(editor.querySelectorAll('button')).find((btn) => btn.textContent?.includes('Submit Patch'))!.click();
    await vi.waitFor(() => expect(get()?.textContent).toContain('paused'));
    expect(get()?.textContent).toContain('v4');
    expect(fetchImpl.mock.calls[1][0]).toBe('/api/v2/10minuteremail/multi-domain-inbound-outbound-router/routes/rt_1');

    auth.value = '';
    auth.dispatchEvent(new Event('input', { bubbles: true }));
    await nextTick();
    expect(get()).toBeNull();
  } finally {
    app.unmount();
    container.remove();
  }
});
