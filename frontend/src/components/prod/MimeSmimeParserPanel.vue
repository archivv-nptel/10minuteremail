<script setup lang="ts">
import type { PanelViewState, ProdPanelError } from '../../types/prod';

export interface MimeJobRow {
  id: string;
  subject: string;
  sender: string;
  partCount: number;
  attachmentCount: number;
  smimeVerified: boolean;
  status: 'completed' | 'quarantined' | 'archived';
  version: number;
}

const props = defineProps<{
  state: PanelViewState;
  jobs: MimeJobRow[];
  totalParsedMessages: number;
  error?: ProdPanelError | null;
  busy?: boolean;
}>();

const emit = defineEmits<{
  (e: 'refresh'): void;
  (e: 'delete', id: string): void;
  (e: 'archive', payload: { id: string; expectedVersion: number }): void;
}>();
</script>

<template>
  <section
    class="prod-panel"
    role="region"
    aria-label="MIME and S/MIME Parser"
    :aria-busy="props.state === 'loading'"
  >
    <header class="prod-panel__header">
      <h2>MIME &amp; S/MIME Parser v2 (R25-F02)</h2>
      <span class="prod-panel__usage" data-testid="usage-count">
        Processed: {{ props.totalParsedMessages }}
      </span>
      <button type="button" @click="emit('refresh')">Refresh</button>
    </header>

    <div v-if="props.state === 'loading'" role="status" data-testid="state-loading">
      Loading MIME parse jobs...
    </div>

    <div v-else-if="props.state === 'error'" role="alert" data-testid="state-error">
      <strong>{{ props.error?.code ?? 'ERROR' }}:</strong>
      {{ props.error?.message ?? 'Unable to load MIME parse jobs.' }}
    </div>

    <div v-else>
      <div
        v-if="props.state === 'degraded'"
        role="status"
        data-testid="state-degraded"
      >
        Tenant degraded fallback active — reads and writes served from isolated local cache.
      </div>

      <div
        v-if="props.state === 'empty' || props.jobs.length === 0"
        data-testid="state-empty"
      >
        No parsed MIME messages found for this tenant.
      </div>

      <table v-else aria-label="Parsed MIME jobs" data-testid="jobs-table">
        <thead>
          <tr>
            <th scope="col">Subject</th>
            <th scope="col">Sender</th>
            <th scope="col">Parts</th>
            <th scope="col">S/MIME</th>
            <th scope="col">Status</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="job in props.jobs" :key="job.id">
            <td>{{ job.subject }}</td>
            <td>{{ job.sender }}</td>
            <td>{{ job.partCount }} ({{ job.attachmentCount }} files)</td>
            <td>{{ job.smimeVerified ? 'Verified' : 'Unverified' }}</td>
            <td>{{ job.status }} (v{{ job.version }})</td>
            <td>
              <button
                type="button"
                :aria-label="`Archive ${job.subject}`"
                :disabled="props.busy || job.status === 'archived'"
                @click="emit('archive', { id: job.id, expectedVersion: job.version })"
              >
                Archive
              </button>
              <button type="button" :aria-label="`Delete ${job.subject}`"
                :disabled="props.busy" @click="emit('delete', job.id)">
                Delete
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
