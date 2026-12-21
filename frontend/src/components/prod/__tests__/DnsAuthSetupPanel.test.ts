// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createApp, h, nextTick, type App as VueApp } from 'vue';
import DnsAuthSetupPanel, { type DnsPolicyViewItem } from '../DnsAuthSetupPanel.vue';
import type { PanelViewState, ProdPanelError } from '../../../types/prod';

const SAMPLE_POLICY: DnsPolicyViewItem = {
  id: 'dnspol_001',
  domain: 'mail.example.com',
  dkimSelector: 's2026',
  dmarcPolicy: 'reject',
  dnssecDsDigest: 'A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90',
  verificationStatus: 'verified',
  version: 2,
  updatedAt: '2026-12-18T12:00:00.000Z',
};

let activeApp: VueApp<Element> | null = null;
let container: HTMLDivElement | null = null;

function mountPanel(props: {
  state: PanelViewState;
  policies?: DnsPolicyViewItem[];
  error?: ProdPanelError | null;
  degradedReason?: string;
  totalVerifications?: number;
  onRetry?: () => void;
  onCreatePolicy?: () => void;
  onDeletePolicy?: (id: string) => void;
}): HTMLElement {
  container = document.createElement('div');
  document.body.appendChild(container);
  activeApp = createApp({
    render: () => h(DnsAuthSetupPanel, props),
  });
  activeApp.mount(container);
  return container;
}

afterEach(() => {
  if (activeApp) {
    activeApp.unmount();
    activeApp = null;
  }
  if (container && container.parentNode) {
    container.parentNode.removeChild(container);
  }
  container = null;
});

describe('DnsAuthSetupPanel', () => {
  it('renders accessible region and loading state with aria-busy', async () => {
    const root = mountPanel({ state: 'loading' });
    await nextTick();

    const region = root.querySelector('section[role="region"]');
    expect(region).not.toBeNull();
    expect(region?.getAttribute('aria-label')).toBe(
      'Automated DNSSEC DKIM DMARC Setup',
    );
    expect(region?.getAttribute('aria-busy')).toBe('true');

    const status = root.querySelector('[data-testid="dns-auth-loading"]');
    expect(status?.getAttribute('role')).toBe('status');
    expect(status?.textContent).toContain('Loading DNS authentication policies');
  });

  it('renders empty state and emits createPolicy on click', async () => {
    const onCreatePolicy = vi.fn();
    const root = mountPanel({ state: 'empty', onCreatePolicy });
    await nextTick();

    const empty = root.querySelector('[data-testid="dns-auth-empty"]');
    expect(empty?.textContent).toContain('No DNSSEC, DKIM, or DMARC policies');

    const btn = root.querySelector(
      '[data-testid="dns-auth-create"]',
    ) as HTMLButtonElement | null;
    expect(btn).not.toBeNull();
    btn?.click();
    expect(onCreatePolicy).toHaveBeenCalledTimes(1);
  });

  it('renders error state with role="alert" and emits retry on click', async () => {
    const onRetry = vi.fn();
    const root = mountPanel({
      state: 'error',
      error: {
        code: 'FORBIDDEN_ROLE',
        message: 'Editor role required to configure DNS policies.',
      },
      onRetry,
    });
    await nextTick();

    const alert = root.querySelector('[data-testid="dns-auth-error"]');
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('FORBIDDEN_ROLE');
    expect(alert?.textContent).toContain('Editor role required');

    const retryBtn = root.querySelector(
      '[data-testid="dns-auth-retry"]',
    ) as HTMLButtonElement | null;
    retryBtn?.click();
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('renders degraded state with role="status" banner and fallback policies table', async () => {
    const root = mountPanel({
      state: 'degraded',
      policies: [SAMPLE_POLICY],
      degradedReason: 'Tenant D1 shard temporarily degraded.',
      totalVerifications: 5,
    });
    await nextTick();

    const banner = root.querySelector('[data-testid="dns-auth-degraded"]');
    expect(banner?.getAttribute('role')).toBe('status');
    expect(banner?.textContent).toContain('Tenant D1 shard temporarily degraded.');

    const table = root.querySelector('[data-testid="dns-auth-table"]');
    expect(table?.textContent).toContain('mail.example.com');
  });

  it('renders healthy DNS policy table with all columns and delete action', async () => {
    const onDeletePolicy = vi.fn();
    const root = mountPanel({
      state: 'healthy',
      policies: [SAMPLE_POLICY],
      totalVerifications: 12,
      onDeletePolicy,
    });
    await nextTick();

    const region = root.querySelector('section[role="region"]');
    expect(region?.getAttribute('aria-busy')).toBe('false');

    const usage = root.querySelector('[data-testid="total-verifications"]');
    expect(usage?.textContent).toContain('12');

    const table = root.querySelector('[data-testid="dns-auth-table"]');
    expect(table?.textContent).toContain('mail.example.com');
    expect(table?.textContent).toContain('s2026');
    expect(table?.textContent).toContain('reject');
    expect(table?.textContent).toContain('locally verified');
    expect(root.querySelector('[data-testid="dns-plan-scope"]')?.textContent).toContain('No live DNS records are checked or changed');
    expect(table?.textContent).toContain('v2');

    const deleteBtn = root.querySelector(
      'button[aria-label="Delete policy for mail.example.com"]',
    ) as HTMLButtonElement | null;
    expect(deleteBtn).not.toBeNull();
    deleteBtn?.click();
    expect(onDeletePolicy).toHaveBeenCalledWith('dnspol_001');
  });
});
