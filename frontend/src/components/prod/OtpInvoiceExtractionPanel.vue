<script setup lang="ts">
import type { PanelViewState, ProdPanelError } from '../../types/prod';

export interface OtpInvoiceExtractionItem {
  id: string;
  mailboxId: string;
  otpCode: string | null;
  invoiceNumber: string | null;
  invoiceTotalCents: number | null;
  currency: string | null;
  lamportClock: number;
  confidence: number;
  version: number;
  auditChecksum: string;
  updatedAt: string;
}

const props = withDefaults(
  defineProps<{
    viewState: PanelViewState;
    extractions?: ReadonlyArray<OtpInvoiceExtractionItem>;
    totalExtractions?: number;
    serverLatencyMs?: number | null;
    error?: ProdPanelError | null;
    degradedReason?: string;
  }>(),
  {
    extractions: () => [],
    totalExtractions: 0,
    serverLatencyMs: null,
    error: null,
    degradedReason:
      'Running in isolated local fallback mode while primary storage recovers.',
  },
);

function formatAmount(cents: number | null, currency: string | null): string {
  if (cents === null || !currency) {
    return '—';
  }
  const major = (cents / 100).toFixed(2);
  return `${currency} ${major}`;
}

function formatConfidence(confidence: number): string {
  return `${Math.round(confidence * 100)}%`;
}

function shortChecksum(checksum: string): string {
  return checksum.length > 12 ? `${checksum.slice(0, 12)}…` : checksum;
}
</script>

<template>
  <section
    role="region"
    aria-label="Structured OTP and Invoice Extraction"
    class="otp-invoice-extraction-panel"
    data-testid="otp-invoice-extraction-panel"
  >
    <header class="panel-header">
      <h2>Structured OTP and Invoice Extraction</h2>
      <div class="panel-meta">
        <span data-testid="total-extractions">
          Total Extractions: {{ props.totalExtractions }}
        </span>
        <span v-if="props.serverLatencyMs !== null" data-testid="server-latency">
          Latency: {{ props.serverLatencyMs }} ms
        </span>
      </div>
    </header>

    <div
      v-if="props.viewState === 'loading'"
      role="status"
      aria-busy="true"
      aria-live="polite"
      data-testid="state-loading"
    >
      Loading structured OTP and invoice extractions…
    </div>

    <div
      v-else-if="props.viewState === 'error'"
      role="alert"
      data-testid="state-error"
    >
      <strong>{{ props.error?.code ?? 'EXTRACTION_ERROR' }}</strong>:
      {{ props.error?.message ?? 'Unable to load structured extractions.' }}
    </div>

    <div
      v-else-if="props.viewState === 'empty'"
      role="status"
      aria-live="polite"
      data-testid="state-empty"
    >
      No OTP or invoice extractions found for this tenant.
    </div>

    <template v-else>
      <div
        v-if="props.viewState === 'degraded'"
        role="status"
        aria-live="polite"
        data-testid="state-degraded"
        class="degraded-banner"
      >
        Degraded mode active: {{ props.degradedReason }}
      </div>

      <table
        aria-label="Extracted OTP and Invoice records"
        data-testid="extractions-table"
        class="extractions-table"
      >
        <thead>
          <tr>
            <th scope="col">Mailbox</th>
            <th scope="col">OTP Code</th>
            <th scope="col">Invoice #</th>
            <th scope="col">Total</th>
            <th scope="col">Lamport Clock</th>
            <th scope="col">Confidence</th>
            <th scope="col">Version</th>
            <th scope="col">Audit Seal</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="item in props.extractions"
            :key="item.id"
            :data-testid="`extraction-row-${item.id}`"
          >
            <td>{{ item.mailboxId }}</td>
            <td>{{ item.otpCode ?? '—' }}</td>
            <td>{{ item.invoiceNumber ?? '—' }}</td>
            <td>{{ formatAmount(item.invoiceTotalCents, item.currency) }}</td>
            <td>{{ item.lamportClock }}</td>
            <td>{{ formatConfidence(item.confidence) }}</td>
            <td>v{{ item.version }}</td>
            <td><code>{{ shortChecksum(item.auditChecksum) }}</code></td>
          </tr>
        </tbody>
      </table>
    </template>
  </section>
</template>
