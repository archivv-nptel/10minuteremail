<script setup lang="ts">
import type { PanelViewState, ProdPanelError } from '../../types/prod';

export interface VaultEntryRow {
  id: string;
  mailboxId: string;
  keyId: string;
  status: 'sealed' | 'rotated' | 'locked';
  version: number;
  updatedAt: string;
}

const props = defineProps<{
  state: PanelViewState;
  entries: VaultEntryRow[];
  totalSealedItems: number;
  error?: ProdPanelError | null;
}>();

const emit = defineEmits<{
  (e: 'refresh'): void;
  (e: 'rotate', payload: { id: string; expectedVersion: number }): void;
}>();
</script>

<template>
  <section
    class="prod-panel"
    role="region"
    aria-label="R08 Encrypted Mailbox Vault"
    :aria-busy="props.state === 'loading'"
  >
    <header class="prod-panel__header">
      <h2>Encrypted Mailbox Vault (R25-F04)</h2>
      <span data-testid="sealed-count">Total Sealed: {{ props.totalSealedItems }}</span>
      <button type="button" @click="emit('refresh')">Refresh</button>
    </header>
    <p data-testid="encryption-mode">
      Encrypted at rest. The server manages the keys and can decrypt entries.
    </p>

    <div v-if="props.state === 'loading'" role="status" data-testid="state-loading">
      Loading encrypted vault entries...
    </div>

    <div v-else-if="props.state === 'error'" role="alert" data-testid="state-error">
      <strong>{{ props.error?.code ?? 'ERROR' }}:</strong>
      {{ props.error?.message ?? 'Vault unavailable.' }}
    </div>

    <div v-else>
      <div
        v-if="props.state === 'degraded'"
        role="status"
        data-testid="state-degraded"
      >
        Vault operating in isolated per-tenant degraded fallback mode.
      </div>

      <div
        v-if="props.state === 'empty' || props.entries.length === 0"
        data-testid="state-empty"
      >
        No sealed vault entries yet.
      </div>

      <table v-else aria-label="Encrypted vault entries" data-testid="vault-table">
        <thead>
          <tr>
            <th scope="col">Mailbox</th>
            <th scope="col">Key ID</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Action</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="entry in props.entries" :key="entry.id">
            <td>{{ entry.mailboxId }}</td>
            <td>{{ entry.keyId }}</td>
            <td>{{ entry.status }}</td>
            <td>v{{ entry.version }}</td>
            <td>
              <button
                type="button"
                :aria-label="`Rotate key for ${entry.mailboxId}`"
                @click="emit('rotate', { id: entry.id, expectedVersion: entry.version })"
              >
                Rotate Key
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
