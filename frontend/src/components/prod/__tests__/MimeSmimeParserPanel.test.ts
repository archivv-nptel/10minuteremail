// @vitest-environment jsdom
import { describe, expect, it, vi } from 'vitest';
import { type Component, createApp, h } from 'vue';
import MimeSmimeParserPanel from '../MimeSmimeParserPanel.vue';

function mountPanel(props: Record<string, unknown>) {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const app = createApp({
    render: () => h(MimeSmimeParserPanel as Component, props),
  });
  app.mount(container);
  return {
    container,
    unmount: () => {
      app.unmount();
      container.remove();
    },
  };
}

describe('MimeSmimeParserPanel (R25-F02 Layer 4 UI)', () => {
  it('renders loading, empty, and error states with ARIA landmarks', () => {
    const loading = mountPanel({ state: 'loading', jobs: [], totalParsedMessages: 0 });
    expect(loading.container.querySelector('section')?.getAttribute('aria-busy')).toBe('true');
    expect(loading.container.querySelector('[data-testid="state-loading"]')).not.toBeNull();
    loading.unmount();

    const empty = mountPanel({ state: 'empty', jobs: [], totalParsedMessages: 0 });
    expect(empty.container.querySelector('[data-testid="state-empty"]')).not.toBeNull();
    empty.unmount();

    const err = mountPanel({
      state: 'error',
      jobs: [],
      totalParsedMessages: 0,
      error: { code: 'UNAUTHENTICATED', message: 'Bearer token required' },
    });
    const alert = err.container.querySelector('[role="alert"]');
    expect(alert?.textContent).toContain('UNAUTHENTICATED');
    err.unmount();
  });

  it('renders degraded banner, healthy table rows, and emits optimistic archive payload', () => {
    const onArchive = vi.fn();
    const mounted = mountPanel({
      state: 'degraded',
      totalParsedMessages: 12,
      jobs: [
        {
          id: 'mime_1',
          subject: 'Quarterly Receipt',
          sender: 'billing@example.com',
          partCount: 2,
          attachmentCount: 1,
          smimeVerified: true,
          status: 'completed',
          version: 3,
        },
      ],
      onArchive,
    });

    expect(mounted.container.querySelector('[data-testid="state-degraded"]')).not.toBeNull();
    expect(mounted.container.querySelector('[data-testid="jobs-table"]')?.textContent).toContain(
      'Quarterly Receipt',
    );
    const btn = mounted.container.querySelector('tbody button') as HTMLButtonElement;
    btn.click();
    expect(onArchive).toHaveBeenCalledWith({ id: 'mime_1', expectedVersion: 3 });
    mounted.unmount();
  });
});
