/**
 * Shared Layer 4 UI state & accessibility types for 10minuteremail production panels.
 */
export type PanelViewState = 'loading' | 'empty' | 'error' | 'healthy' | 'degraded';

export interface ProdPanelError {
  code: string;
  message: string;
  status?: number;
}

export interface ProdFeatureHealth {
  featureId: string;
  status: 'healthy' | 'degraded';
  storageMode: 'd1' | 'local_fallback';
  serverLatencyMs: number;
}
