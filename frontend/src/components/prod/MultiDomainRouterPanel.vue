<script setup lang="ts">
import type { PanelViewState, ProdPanelError } from '../../types/prod';

export interface MultiDomainRouteItem {
  id: string;
  domain: string;
  direction: 'inbound' | 'outbound' | 'bidirectional';
  targetPool: string;
  status: 'active' | 'paused' | 'draining';
  version: number;
}

const props = withDefaults(
  defineProps<{
    state: PanelViewState;
    routes?: ReadonlyArray<MultiDomainRouteItem>;
    error?: ProdPanelError | null;
    usageCount?: number;
    busy?: boolean;
  }>(),
  {
    routes: () => [],
    error: null,
    usageCount: 0,
    busy: false,
  },
);

const emit = defineEmits<{
  refresh: [];
  selectRoute: [routeId: string];
  deleteRoute: [routeId: string];
}>();

function handleRefresh(): void {
  emit('refresh');
}

function handleSelect(routeId: string): void {
  emit('selectRoute', routeId);
}

function handleDelete(routeId: string): void {
  emit('deleteRoute', routeId);
}
</script>

<template>
  <section
    role="region"
    aria-label="Multi-Domain Inbound/Outbound Router"
    class="prod-router-panel"
    :aria-busy="props.state === 'loading' ? 'true' : 'false'"
  >
    <header class="prod-router-header">
      <div>
        <h2 class="prod-router-title">Multi-Domain Inbound/Outbound Router</h2>
        <p class="prod-router-usage" data-testid="router-usage-count">
          Recorded route creations: <strong>{{ props.usageCount }}</strong>
        </p>
      </div>
      <button
        type="button"
        class="prod-router-btn"
        aria-label="Refresh domain routes"
        data-testid="router-refresh-btn"
        @click="handleRefresh"
      >
        Refresh
      </button>
    </header>

    <div
      v-if="props.state === 'loading'"
      role="status"
      aria-busy="true"
      aria-live="polite"
      data-testid="router-loading"
      class="prod-router-state"
    >
      Loading multi-domain routing rules...
    </div>

    <div
      v-else-if="props.state === 'error'"
      role="alert"
      aria-live="assertive"
      data-testid="router-error"
      class="prod-router-error"
    >
      <strong>{{ props.error?.code ?? 'ROUTER_ERROR' }}</strong>:
      {{ props.error?.message ?? 'Unable to load domain routes.' }}
    </div>

    <template v-else>
      <div
        v-if="props.state === 'degraded'"
        role="status"
        aria-live="polite"
        data-testid="router-degraded"
        class="prod-router-degraded"
      >
        Degraded mode active for this tenant: serving from isolated local fallback.
      </div>

      <div
        v-if="props.state === 'empty' || props.routes.length === 0"
        role="status"
        data-testid="router-empty"
        class="prod-router-state"
      >
        No multi-domain routes configured for this tenant.
      </div>

      <table
        v-else
        class="prod-router-table"
        aria-label="Active domain routes"
        data-testid="router-table"
      >
        <thead>
          <tr>
            <th scope="col">Domain</th>
            <th scope="col">Direction</th>
            <th scope="col">Target Pool</th>
            <th scope="col">Status</th>
            <th scope="col">Version</th>
            <th scope="col">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="route in props.routes"
            :key="route.id"
            :data-testid="`router-row-${route.id}`"
          >
            <td>{{ route.domain }}</td>
            <td>{{ route.direction }}</td>
            <td>{{ route.targetPool }}</td>
            <td>{{ route.status }}</td>
            <td>v{{ route.version }}</td>
            <td class="prod-router-actions">
              <button
                type="button"
                class="prod-router-btn"
                :aria-label="`Inspect route ${route.domain}`"
                :data-testid="`router-inspect-${route.id}`"
                @click="handleSelect(route.id)"
              >
                Inspect
              </button>
              <button
                type="button"
                class="prod-router-btn prod-router-btn--danger"
                :aria-label="`Delete route ${route.domain}`"
                :data-testid="`router-delete-${route.id}`"
                :disabled="props.busy"
                @click="handleDelete(route.id)"
              >
                Delete
              </button>
            </td>
          </tr>
        </tbody>
      </table>
    </template>
  </section>
</template>

<style scoped>
.prod-router-panel {
  border: 1px solid #d0d7de;
  border-radius: 8px;
  padding: 16px;
}

.prod-router-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}

.prod-router-title {
  margin: 0;
  font-size: 1.125rem;
}

.prod-router-usage {
  margin: 4px 0 0;
  font-size: 0.875rem;
}

.prod-router-state,
.prod-router-degraded,
.prod-router-error {
  padding: 12px;
  border-radius: 6px;
  margin-bottom: 12px;
}

.prod-router-degraded {
  background-color: #fff8c5;
  border: 1px solid #d4a72c;
}

.prod-router-error {
  background-color: #ffebe9;
  border: 1px solid #cf222e;
}

.prod-router-table {
  width: 100%;
  border-collapse: collapse;
}

.prod-router-table th,
.prod-router-table td {
  text-align: left;
  padding: 8px;
  border-bottom: 1px solid #e5e7eb;
}

.prod-router-actions {
  display: flex;
  gap: 8px;
}

.prod-router-btn {
  cursor: pointer;
  padding: 4px 10px;
  border-radius: 4px;
  border: 1px solid #8c959f;
  background: transparent;
}
</style>
