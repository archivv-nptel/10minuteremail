// @vitest-environment jsdom
import { describe, it, expect, vi } from 'vitest';
import { createApp, h, nextTick, ref } from 'vue';
import MultiDomainRouterPanel, {
  type MultiDomainRouteItem,
} from '../MultiDomainRouterPanel.vue';
import type { PanelViewState, ProdPanelError } from '../../../types/prod';

const SAMPLE_ROUTES: MultiDomainRouteItem[] = [
  {
    id: 'rt_1',
    domain: 'inbound.acme.example',
    direction: 'inbound',
    targetPool: 'eu-pool-01',
    status: 'active',
    version: 2,
  },
  {
    id: 'rt_2',
    domain: 'outbound.acme.example',
    direction: 'outbound',
    targetPool: 'us-pool-02',
    status: 'draining',
    version: 1,
  },
];

describe('MultiDomainRouterPanel.vue', () => {
  it('renders accessible loading, empty, error, degraded, and healthy states and transitions cleanly', async () => {
    const state = ref<PanelViewState>('loading');
    const routes = ref<MultiDomainRouteItem[]>([]);
    const error = ref<ProdPanelError | null>(null);
    const usageCount = ref<number>(0);

    const onRefresh = vi.fn();
    const onSelectRoute = vi.fn();
    const onDeleteRoute = vi.fn();

    const container = document.createElement('div');
    document.body.appendChild(container);

    const app = createApp({
      render() {
        return h(MultiDomainRouterPanel, {
          state: state.value,
          routes: routes.value,
          error: error.value,
          usageCount: usageCount.value,
          onRefresh,
          onSelectRoute,
          onDeleteRoute,
        });
      },
    });

    app.mount(container);

    // 1. Loading state
    const region = container.querySelector(
      'section[role="region"][aria-label="Multi-Domain Inbound/Outbound Router"]',
    );
    expect(region).not.toBeNull();
    expect(region?.getAttribute('aria-busy')).toBe('true');
    const loadingEl = container.querySelector('[data-testid="router-loading"]');
    expect(loadingEl?.getAttribute('aria-busy')).toBe('true');

    // 2. Empty state
    state.value = 'empty';
    await nextTick();
    expect(region?.getAttribute('aria-busy')).toBe('false');
    expect(container.querySelector('[data-testid="router-empty"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="router-table"]')).toBeNull();

    // 3. Error state
    state.value = 'error';
    error.value = { code: 'FORBIDDEN_ROLE', message: 'Editor role required.' };
    await nextTick();
    const alertEl = container.querySelector('[role="alert"][data-testid="router-error"]');
    expect(alertEl).not.toBeNull();
    expect(alertEl?.textContent).toContain('FORBIDDEN_ROLE');
    expect(alertEl?.textContent).toContain('Editor role required.');

    // 4. Degraded state with routes preserved
    state.value = 'degraded';
    error.value = null;
    routes.value = SAMPLE_ROUTES;
    usageCount.value = 5;
    await nextTick();
    const degradedEl = container.querySelector('[role="status"][data-testid="router-degraded"]');
    expect(degradedEl).not.toBeNull();
    expect(container.querySelectorAll('tbody tr').length).toBe(2);

    // 5. Healthy state with table, immutable usageCount, and keyboard-accessible action buttons
    state.value = 'healthy';
    await nextTick();
    expect(container.querySelector('[data-testid="router-degraded"]')).toBeNull();
    expect(container.querySelector('[data-testid="router-usage-count"]')?.textContent).toContain(
      '5',
    );

    const inspectBtn = container.querySelector(
      'button[data-testid="router-inspect-rt_1"]',
    ) as HTMLButtonElement | null;
    const deleteBtn = container.querySelector(
      'button[data-testid="router-delete-rt_2"]',
    ) as HTMLButtonElement | null;
    const refreshBtn = container.querySelector(
      'button[data-testid="router-refresh-btn"]',
    ) as HTMLButtonElement | null;

    expect(inspectBtn?.getAttribute('aria-label')).toBe(
      'Inspect route inbound.acme.example',
    );
    expect(deleteBtn?.getAttribute('aria-label')).toBe(
      'Delete route outbound.acme.example',
    );

    inspectBtn?.click();
    deleteBtn?.click();
    refreshBtn?.click();

    expect(onSelectRoute).toHaveBeenCalledWith('rt_1');
    expect(onDeleteRoute).toHaveBeenCalledWith('rt_2');
    expect(onRefresh).toHaveBeenCalledTimes(1);

    app.unmount();
    container.remove();
  });
});
