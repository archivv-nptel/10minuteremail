<script setup lang="ts">
import type { PanelViewState, ProdPanelError } from '../../types/prod';

export interface DnsPolicyViewItem {
  id: string;
  domain: string;
  dkimSelector: string;
  dmarcPolicy: 'none' | 'quarantine' | 'reject';
  dnssecDsDigest: string;
  verificationStatus: 'pending' | 'verified' | 'failed';
  version: number;
  updatedAt: string;
}

const props = withDefaults(
  defineProps<{
    state: PanelViewState;
    policies?: DnsPolicyViewItem[];
    error?: ProdPanelError | null;
    degradedReason?: string;
    totalVerifications?: number;
  }>(),
  {
    policies: () => [],
    error: null,
    degradedReason: 'Primary D1 storage is temporarily unavailable; operating in isolated local fallback mode.',
    totalVerifications: 0,
  },
);

const emit = defineEmits<{
  retry: [];
  createPolicy: [];
  deletePolicy: [id: string];
}>();

function formatDigestPreview(digest: string): string {
  if (digest.length <= 16) {
    return digest;
  }
  return `${digest.slice(0, 12)}...${digest.slice(-4)}`;
}
</script>

<template>
  <section
    role="region"
    aria-label="Automated DNSSEC DKIM DMARC Setup"
    class="dns-auth-setup-panel"
    :aria-busy="props.state === 'loading' ? 'true' : 'false'"
  >
    <header class="dns-auth-header">
      <h2>Automated DNSSEC, DKIM &amp; DMARC Setup</h2>
      <p class="dns-auth-usage" data-testid="total-verifications">
        Total Verifications: {{ props.totalVerifications }}
      </p>
      <p data-testid="dns-plan-scope">Local record plan only. No live DNS records are checked or changed.</p>
    </header>

    <div
      v-if="props.state === 'loading'"
      role="status"
      aria-live="polite"
      class="dns-auth-loading"
      data-testid="dns-auth-loading"
    >
      Loading DNS authentication policies...
    </div>

    <div
      v-else-if="props.state === 'error'"
      role="alert"
      aria-live="assertive"
      class="dns-auth-error"
      data-testid="dns-auth-error"
    >
      <p>
        <strong>{{ props.error?.code ?? 'LOAD_ERROR' }}:</strong>
        {{ props.error?.message ?? 'Unable to load DNS authentication policies.' }}
      </p>
      <button type="button" data-testid="dns-auth-retry" @click="emit('retry')">
        Retry
      </button>
    </div>

    <div
      v-else-if="props.state === 'empty'"
      class="dns-auth-empty"
      data-testid="dns-auth-empty"
    >
      <p>No DNSSEC, DKIM, or DMARC policies configured yet.</p>
      <button
        type="button"
        data-testid="dns-auth-create"
        @click="emit('createPolicy')"
      >
        Configure Domain Policy
      </button>
    </div>

    <div v-else class="dns-auth-content">
      <div
        v-if="props.state === 'degraded'"
        role="status"
        aria-live="polite"
        class="dns-auth-degraded-banner"
        data-testid="dns-auth-degraded"
      >
        <strong>Degraded Mode:</strong> {{ props.degradedReason }}
      </div>

      <table class="dns-auth-table" data-testid="dns-auth-table">
        <caption>Configured DNSSEC, DKIM, and DMARC Domain Policies</caption>
        <thead>
          <tr>
            <th scope="col">Domain</th>
            <th scope="col">DKIM Selector</th>
            <th scope="col">DMARC Policy</th>
            <th scope="col">DNSSEC DS (SHA-256)</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="policy in props.policies" :key="policy.id">
            <td>{{ policy.domain }}</td>
            <td>{{ policy.dkimSelector }}</td>
            <td>{{ policy.dmarcPolicy }}</td>
            <td :title="policy.dnssecDsDigest">
              <code>{{ formatDigestPreview(policy.dnssecDsDigest) }}</code>
            </td>
            <td>{{ policy.verificationStatus === 'verified' ? 'locally verified' : policy.verificationStatus }}</td>
            <td>v{{ policy.version }}</td>
            <td>
              <button
                type="button"
                :aria-label="`Delete policy for ${policy.domain}`"
                @click="emit('deletePolicy', policy.id)"
              >
                Delete
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
