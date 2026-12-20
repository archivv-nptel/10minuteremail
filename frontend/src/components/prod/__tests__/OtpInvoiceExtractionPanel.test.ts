// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import { createApp, h } from 'vue';
import OtpInvoiceExtractionPanel, {
  type OtpInvoiceExtractionItem,
} from '../OtpInvoiceExtractionPanel.vue';
import type { PanelViewState, ProdPanelError } from '../../../types/prod';

function mountPanel(props: {
  viewState: PanelViewState;
  extractions?: ReadonlyArray<OtpInvoiceExtractionItem>;
  totalExtractions?: number;
  serverLatencyMs?: number | null;
  error?: ProdPanelError | null;
  degradedReason?: string;
}) {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const app = createApp({
    render() {
      return h(OtpInvoiceExtractionPanel, props);
    },
  });
  app.mount(container);
  return {
    container,
    unmount() {
      app.unmount();
      container.remove();
    },
  };
}

const SAMPLE_ITEMS: ReadonlyArray<OtpInvoiceExtractionItem> = [
  {
    id: 'ext_001',
    mailboxId: 'mbx-billing-01',
    otpCode: '482910',
    invoiceNumber: 'INV-2026-8841',
    invoiceTotalCents: 124950,
    currency: 'USD',
    lamportClock: 3,
    confidence: 0.94,
    version: 2,
    auditChecksum:
      'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
    updatedAt: '2026-12-18T12:00:00.000Z',
  },
];

describe('OtpInvoiceExtractionPanel', () => {
  it('renders accessible region landmark and loading state', () => {
    const mounted = mountPanel({ viewState: 'loading' });
    const region = mounted.container.querySelector('section[role="region"]');
    expect(region).not.toBeNull();
    expect(region?.getAttribute('aria-label')).toBe(
      'Structured OTP and Invoice Extraction',
    );

    const loading = mounted.container.querySelector('[data-testid="state-loading"]');
    expect(loading).not.toBeNull();
    expect(loading?.getAttribute('role')).toBe('status');
    expect(loading?.getAttribute('aria-busy')).toBe('true');
    mounted.unmount();
  });

  it('renders empty state with polite status role', () => {
    const mounted = mountPanel({ viewState: 'empty', totalExtractions: 0 });
    const empty = mounted.container.querySelector('[data-testid="state-empty"]');
    expect(empty).not.toBeNull();
    expect(empty?.getAttribute('role')).toBe('status');
    expect(empty?.textContent).toContain('No OTP or invoice extractions found');
    mounted.unmount();
  });

  it('renders error state with role="alert"', () => {
    const mounted = mountPanel({
      viewState: 'error',
      error: {
        code: 'FORBIDDEN_ROLE',
        message: 'Principal lacks required role.',
        status: 403,
      },
    });
    const alert = mounted.container.querySelector('[data-testid="state-error"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('FORBIDDEN_ROLE');
    expect(alert?.textContent).toContain('Principal lacks required role.');
    mounted.unmount();
  });

  it('renders degraded banner with role="status" alongside cached extractions', () => {
    const mounted = mountPanel({
      viewState: 'degraded',
      extractions: SAMPLE_ITEMS,
      totalExtractions: 1,
      degradedReason: 'Tenant shard fallback active.',
    });
    const banner = mounted.container.querySelector('[data-testid="state-degraded"]');
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('role')).toBe('status');
    expect(banner?.textContent).toContain('Tenant shard fallback active.');

    const table = mounted.container.querySelector('[data-testid="extractions-table"]');
    expect(table).not.toBeNull();
    expect(mounted.container.querySelectorAll('tbody tr').length).toBe(1);
    mounted.unmount();
  });

  it('renders healthy extraction table with formatted fields and metadata', () => {
    const mounted = mountPanel({
      viewState: 'healthy',
      extractions: SAMPLE_ITEMS,
      totalExtractions: 5,
      serverLatencyMs: 2.45,
    });
    expect(mounted.container.querySelector('[data-testid="state-degraded"]')).toBeNull();
    expect(
      mounted.container.querySelector('[data-testid="total-extractions"]')?.textContent,
    ).toContain('5');
    expect(
      mounted.container.querySelector('[data-testid="server-latency"]')?.textContent,
    ).toContain('2.45 ms');

    const row = mounted.container.querySelector('[data-testid="extraction-row-ext_001"]');
    expect(row).not.toBeNull();
    expect(row?.textContent).toContain('mbx-billing-01');
    expect(row?.textContent).toContain('482910');
    expect(row?.textContent).toContain('INV-2026-8841');
    expect(row?.textContent).toContain('USD 1249.50');
    expect(row?.textContent).toContain('94%');
    expect(row?.textContent).toContain('v2');
    mounted.unmount();
  });
});
