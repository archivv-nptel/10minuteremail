// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import { type Component, createApp, h } from 'vue';
import E2eeMailboxVaultPanel from '../E2eeMailboxVaultPanel.vue';

function mountVault(props: Record<string, unknown>) {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const app = createApp({ render: () => h(E2eeMailboxVaultPanel as Component, props) });
  app.mount(container);
  return {
    container,
    unmount: () => {
      app.unmount();
      container.remove();
    },
  };
}

describe('E2eeMailboxVaultPanel (R25-F04 Layer 4 UI)', () => {
  it('renders loading, empty, and alert error states accessibly', () => {
    const loading = mountVault({ state: 'loading', entries: [], totalSealedItems: 0 });
    expect(loading.container.querySelector('section')?.getAttribute('aria-busy')).toBe('true');
    loading.unmount();

    const empty = mountVault({ state: 'empty', entries: [], totalSealedItems: 0 });
    expect(empty.container.querySelector('[data-testid="state-empty"]')).not.toBeNull();
    expect(empty.container.querySelector('[data-testid="encryption-mode"]')?.textContent).toContain(
      'The server manages the keys and can decrypt entries.',
    );
    expect(empty.container.querySelector('h2')?.textContent).not.toMatch(/zero.knowledge|E2EE/i);
    empty.unmount();

    const err = mountVault({
      state: 'error',
      entries: [],
      totalSealedItems: 0,
      error: { code: 'FORBIDDEN_ROLE', message: 'Editor role required' },
    });
    expect(err.container.querySelector('[role="alert"]')?.textContent).toContain('FORBIDDEN_ROLE');
    err.unmount();
  });

  it('renders healthy/degraded table and emits optimistic key rotation', () => {
    const onRotate = vi.fn();
    const mounted = mountVault({
      state: 'healthy',
      totalSealedItems: 5,
      entries: [
        {
          id: 'vault_1',
          mailboxId: 'mbx-01',
          keyId: 'key-2026-q1',
          status: 'sealed',
          version: 2,
          updatedAt: '2026-12-18T12:00:00.000Z',
        },
      ],
      onRotate,
    });
    expect(mounted.container.querySelector('[data-testid="vault-table"]')?.textContent).toContain(
      'key-2026-q1',
    );
    (mounted.container.querySelector('tbody button') as HTMLButtonElement).click();
    expect(onRotate).toHaveBeenCalledWith({ id: 'vault_1', expectedVersion: 2 });
    mounted.unmount();
  });
});
