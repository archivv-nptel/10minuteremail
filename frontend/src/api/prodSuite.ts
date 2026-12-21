export interface ProdAuthCredentials {
  mode: 'bearer' | 'apikey';
  token: string;
  tenantId?: string;
}

export class ProdApiError extends Error {
  status: number;
  code: string;
  retryable: boolean;

  constructor(status: number, code: string, message: string, retryable = false) {
    super(message);
    this.name = 'ProdApiError';
    this.status = status;
    this.code = code;
    this.retryable = retryable;
  }
}

export const PROD_BATCH1_ENDPOINTS = {
  domains: '/api/v2/10minuteremail/multi-domain-inbound-outbound-router',
  mimeParser: '/api/v2/10minuteremail/rust-wasm-mime-s-mime-parser-v2',
  otpExtract: '/api/v2/10minuteremail/r38-structured-otp-invoice-extraction',
  e2eeVault: '/api/v2/10minuteremail/r08-zero-knowledge-e2ee-mailbox-vault',
  dnsAuth: '/api/v2/10minuteremail/automated-dnssec-dkim-dmarc-setup',
} as const;

export const PROD_BATCH2_ENDPOINTS = {
  phishingSandbox: '/api/v2/10minuteremail/phishing-abuse-edge-sandbox',
  transactionalBatch: '/api/v2/10minuteremail/transactional-template-batch-api',
  jmapBridge: '/api/v2/10minuteremail/jmap-imap-edge-bridge-protocol',
  rebacIsolation: '/api/v2/10minuteremail/r22-authzed-rebac-tenant-isolation',
  aiRouterDlp: '/api/v2/10minuteremail/r38-unified-ai-router-dlp-guardrails',
} as const;

export const PROD_BATCH3_ENDPOINTS = {
  telemetryHook: '/api/v2/10minuteremail/r07-telemetry-error-usage-metering-hook',
  mcpContract: '/api/v2/10minuteremail/typed-mcp-server-tool-schema-contract',
  cloudeventsBridge: '/api/v2/10minuteremail/r03-cloudevents-durable-workflow-bridge',
  hybridSearch: '/api/v2/10minuteremail/r24-hybrid-lexical-vector-search-adapter',
  ciQualitySuite: '/api/v2/10minuteremail/automated-contract-load-regression-ci-suite',
} as const;

export const PROD_BATCH4_ENDPOINTS = {
  sdkV1Grants: '/api/v2/10minuteremail/frozen-v1-0-openapi-grpc-typed-client-sdks',
  storagePartitions: '/api/v2/10minuteremail/postgres-object-store-partitioning-backup',
  sensitiveVault: '/api/v2/10minuteremail/r08-zero-knowledge-e2ee-sensitive-vault-mode',
  onboardingImporter: '/api/v2/10minuteremail/zero-friction-importer-interactive-templates',
  billingMetering: '/api/v2/10minuteremail/stripe-usage-metering-self-serve-billing',
} as const;

export const PROD_BATCH5_ENDPOINTS = {
  edgePerf: '/api/v2/10minuteremail/edge-caching-streaming-latency-optimization',
  crdtSnapshots: '/api/v2/10minuteremail/r11-crdt-multiplayer-co-editing-presence',
  biReportSchedules: '/api/v2/10minuteremail/r37-embedded-analytics-executive-dashboards',
  pdfExports: '/api/v2/10minuteremail/r01-deterministic-pdf-branded-report-export',
  featureFlags: '/api/v2/10minuteremail/r16-feature-flags-controlled-rollout-sdk',
} as const;

export const PROD_BATCH6_ENDPOINTS = {
  brandedEmails: '/api/v2/10minuteremail/r25-branded-email-edge-inbound-reply-pipe',
  enterpriseScim: '/api/v2/10minuteremail/sso-saml-oidc-scim-immutable-audit-log',
  graphRag: '/api/v2/10minuteremail/r42-lightrag-multi-hop-context-enrichment',
  voiceSessions: '/api/v2/10minuteremail/r02-multilingual-tts-r10-voice-command-mode',
  ocrJobs: '/api/v2/10minuteremail/r34-neural-ocr-r43-attachment-ingestion',
} as const;

export const PROD_BATCH7_ENDPOINTS = {
  sovereignDeploy: '/api/v2/10minuteremail/air-gapped-sovereign-docker-helm-bundle',
  pluginRuntime: '/api/v2/10minuteremail/sandboxed-plugin-marketplace-hook-runtime',
  i18nBundles: '/api/v2/10minuteremail/full-i18n-rtl-regional-compliance-pack',
  pwaSync: '/api/v2/10minuteremail/offline-first-responsive-pwa-push-alerts',
  autonomousAgent: '/api/v2/10minuteremail/self-optimizing-autonomous-domain-agent-v2',
} as const;

export const PROD_BATCH8_ENDPOINTS = {
  geoReplication: '/api/v2/10minuteremail/active-active-multi-region-geo-replication',
  federationLinks: '/api/v2/10minuteremail/cross-org-federated-sharing-data-marketplace',
  standaloneWeb: '/api/v2/10minuteremail/standalone-web-application',
  desktopClients: '/api/v2/10minuteremail/standalone-desktop-application',
  platformIntegration: '/api/v2/10minuteremail/final-platform-integration',
} as const;

export const PROD_BATCH9_ENDPOINTS = {
  dualEdge: '/api/v2/10minuteremail/dual-edge',
  reverseAlias: '/api/v2/10minuteremail/reverse-alias',
  breachRadar: '/api/v2/10minuteremail/breach-radar',
  otpMagicLink: '/api/v2/10minuteremail/otp-magic-link',
  ciEphemeralInbox: '/api/v2/10minuteremail/ci-ephemeral-inbox',
} as const;

export const PROD_BATCH10_ENDPOINTS = {
  emailQaLinter: '/api/v2/10minuteremail/email-qa-linter',
  dmarcForensicHub: '/api/v2/10minuteremail/dmarc-forensic-hub',
  dkimRotation: '/api/v2/10minuteremail/dkim-rotation',
  trackerProxy: '/api/v2/10minuteremail/tracker-proxy',
  pgpMlsRelay: '/api/v2/10minuteremail/pgp-mls-relay',
} as const;

export const PROD_BATCH11_ENDPOINTS = {
  agentInboxes: '/api/v2/10minuteremail/agent-inboxes',
  transactionalStreams: '/api/v2/10minuteremail/transactional-streams',
  bimiMtasts: '/api/v2/10minuteremail/bimi-mtasts',
  mimeWebhooks: '/api/v2/10minuteremail/mime-webhooks',
  becQuarantine: '/api/v2/10minuteremail/bec-quarantine',
} as const;

export const PROD_BATCH12_ENDPOINTS = {
  attachmentCdr: '/api/v2/10minuteremail/attachment-cdr',
  smartAliases: '/api/v2/10minuteremail/smart-aliases',
  burnAliases: '/api/v2/10minuteremail/burn-aliases',
  ipWarmup: '/api/v2/10minuteremail/ip-warmup',
  emailApiShim: '/api/v2/10minuteremail/email-api-shim',
} as const;

export const PROD_BATCH13_ENDPOINTS = {
  statelessRelays: '/api/v2/10minuteremail/stateless-relays',
  presendGates: '/api/v2/10minuteremail/presend-gates',
  bounceSuppressions: '/api/v2/10minuteremail/bounce-suppressions',
  domainOnboarding: '/api/v2/10minuteremail/domain-onboarding',
  virtualSmtp: '/api/v2/10minuteremail/virtual-smtp',
} as const;

export const PROD_BATCH14_ENDPOINTS = {
  autoAliases: '/api/v2/10minuteremail/auto-aliases',
  s3Streamer: '/api/v2/10minuteremail/s3-streamer',
  seedMonitors: '/api/v2/10minuteremail/seed-monitors',
  sovereignPins: '/api/v2/10minuteremail/sovereign-pins',
  newsletterDigests: '/api/v2/10minuteremail/newsletter-digests',
} as const;

export const PROD_BATCH15_ENDPOINTS = {
  arcSeals: '/api/v2/10minuteremail/arc-seals',
  oneClickUnsub: '/api/v2/10minuteremail/one-click-unsub',
  webhookFanout: '/api/v2/10minuteremail/webhook-fanout',
  promptFirewall: '/api/v2/10minuteremail/prompt-firewall',
  wormArchives: '/api/v2/10minuteremail/worm-archives',
} as const;

export const PROD_BATCH16_ENDPOINTS = {
  abuseBreakers: '/api/v2/10minuteremail/abuse-breakers',
  mcpInboxes: '/api/v2/10minuteremail/mcp-inboxes',
  edgeMxRouter: '/api/v2/10minuteremail/edge-mx-router',
  openWeightModels: '/api/v2/10minuteremail/open-weight-models',
  nlExecutions: '/api/v2/10minuteremail/nl-executions',
} as const;

export const PROD_ALL_ENDPOINTS = {
  ...PROD_BATCH1_ENDPOINTS,
  ...PROD_BATCH2_ENDPOINTS,
  ...PROD_BATCH3_ENDPOINTS,
  ...PROD_BATCH4_ENDPOINTS,
  ...PROD_BATCH5_ENDPOINTS,
  ...PROD_BATCH6_ENDPOINTS,
  ...PROD_BATCH7_ENDPOINTS,
  ...PROD_BATCH8_ENDPOINTS,
  ...PROD_BATCH9_ENDPOINTS,
  ...PROD_BATCH10_ENDPOINTS,
  ...PROD_BATCH11_ENDPOINTS,
  ...PROD_BATCH12_ENDPOINTS,
  ...PROD_BATCH13_ENDPOINTS,
  ...PROD_BATCH14_ENDPOINTS,
  ...PROD_BATCH15_ENDPOINTS,
  ...PROD_BATCH16_ENDPOINTS,
} as const;

export type ProdFeatureKey = keyof typeof PROD_ALL_ENDPOINTS;

export interface ProdRequestInit {
  method?: string;
  body?: unknown;
  idempotencyKey?: string;
}

export interface ProdSuiteClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

interface ErrorEnvelope {
  code?: string;
  message?: string;
  retryable?: boolean;
  error?: {
    code?: string;
    message?: string;
    retryable?: boolean;
  };
}

export function buildAuthHeaders(
  creds: ProdAuthCredentials,
  idempotencyKey?: string
): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };

  const trimmedToken = creds.token.trim();
  if (trimmedToken) {
    if (creds.mode === 'bearer') {
      headers.Authorization = `Bearer ${trimmedToken}`;
    } else if (creds.mode === 'apikey') {
      headers.Authorization = `ApiKey ${trimmedToken}`;
    }
  }

  if (idempotencyKey && idempotencyKey.trim()) {
    headers['Idempotency-Key'] = idempotencyKey.trim();
  }

  return headers;
}

function parseErrorEnvelope(raw: unknown): ErrorEnvelope | undefined {
  if (raw !== null && typeof raw === 'object') {
    return raw as ErrorEnvelope;
  }
  return undefined;
}

function parseSseDataLines(rawText: string): string[] {
  return rawText
    .split(/\r?\n/)
    .filter((line) => line.startsWith('data:'))
    .map((line) => line.slice(5).trim())
    .filter((line) => line.length > 0);
}

export function createProdSuiteClient(options?: ProdSuiteClientOptions) {
  const baseUrl = (options?.baseUrl ?? '').replace(/\/+$/, '');
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;

  async function request<T>(
    path: string,
    creds: ProdAuthCredentials,
    init?: ProdRequestInit
  ): Promise<T> {
    const requestInit: RequestInit = {
      method: init?.method ?? 'GET',
      headers: buildAuthHeaders(creds, init?.idempotencyKey),
    };

    if (init?.body !== undefined) {
      requestInit.body = JSON.stringify(init.body);
    }

    const res = await fetchFn(`${baseUrl}${path}`, requestInit);

    let parsed: unknown = undefined;
    if (typeof res.json === 'function') {
      try {
        parsed = await res.json();
      } catch {
        parsed = undefined;
      }
    }

    if (!res.ok) {
      const body = parseErrorEnvelope(parsed);
      const code = body?.error?.code || body?.code || `HTTP_${res.status}`;
      const message = body?.error?.message || body?.message || res.statusText;
      const retryable = Boolean(body?.error?.retryable ?? body?.retryable);
      throw new ProdApiError(res.status, code, message, retryable);
    }

    return parsed as T;
  }

  return {
    request,

    // Session & API Key Management
    getSessionBootstrap<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>('/api/v2/session/bootstrap', creds, { method: 'GET' });
    },
    listApiKeys<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>('/api/v2/10minuteremail/auth/api-keys', creds, { method: 'GET' });
    },
    issueApiKey<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>('/api/v2/10minuteremail/auth/api-keys', creds, {
        method: 'POST',
        body: payload,
      });
    },
    revokeApiKey<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `/api/v2/10minuteremail/auth/api-keys/${encodeURIComponent(id)}`,
        creds,
        { method: 'DELETE' }
      );
    },

    // Multi-domain inbound/outbound router (Batch 1 live suffix: /routes)
    listDomains<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.domains}/routes`, creds, { method: 'GET' });
    },
    createDomain<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.domains}/routes`, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateDomain<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.domains}/routes/${encodeURIComponent(id)}`,
        creds,
        {
          method: 'PATCH',
          body: payload,
        }
      );
    },
    deleteDomain<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.domains}/routes/${encodeURIComponent(id)}`,
        creds,
        { method: 'DELETE' }
      );
    },

    // Rust WASM MIME / S/MIME parser v2 (Batch 1 live suffixes: /parse, /jobs)
    listMimeJobs<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.mimeParser}/jobs`, creds, { method: 'GET' });
    },
    parseMime<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.mimeParser}/parse`, creds, {
        method: 'POST',
        body: idempotencyKey !== undefined ? { ...payload, idempotencyKey } : payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateMimeJob<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.mimeParser}/jobs/${encodeURIComponent(id)}`,
        creds,
        {
          method: 'PUT',
          body: payload,
        }
      );
    },
    deleteMimeJob<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.mimeParser}/jobs/${encodeURIComponent(id)}`,
        creds,
        { method: 'DELETE' }
      );
    },

    // Structured OTP & invoice extraction (Batch 1 live suffixes: /extract, /extractions)
    listOtpExtractions<T = Record<string, unknown>>(
      creds: ProdAuthCredentials
    ): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.otpExtract}/extractions`, creds, { method: 'GET' });
    },
    extractOtp<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.otpExtract}/extract`, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateOtpExtraction<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.otpExtract}/extractions/${encodeURIComponent(id)}`,
        creds,
        {
          method: 'PATCH',
          body: payload,
        }
      );
    },
    deleteOtpExtraction<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.otpExtract}/extractions/${encodeURIComponent(id)}`,
        creds,
        { method: 'DELETE' }
      );
    },

    // Zero-knowledge E2EE mailbox vault (Batch 1 live suffix: /items)
    listVaultItems<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.e2eeVault}/items`, creds, { method: 'GET' });
    },
    sealVaultItem<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.e2eeVault}/items`, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    unsealVaultEntry<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.e2eeVault}/items/${encodeURIComponent(id)}/unseal`,
        creds,
        { method: 'POST' }
      );
    },
    updateVaultItem<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.e2eeVault}/items/${encodeURIComponent(id)}`,
        creds,
        {
          method: 'PATCH',
          body: payload,
        }
      );
    },
    deleteVaultItem<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.e2eeVault}/items/${encodeURIComponent(id)}`,
        creds,
        { method: 'DELETE' }
      );
    },

    // Automated DNSSEC / DKIM / DMARC setup (Batch 1 live suffix: /policies)
    listDnsPolicies<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.dnsAuth}/policies`, creds, { method: 'GET' });
    },
    createDnsPolicy<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(`${PROD_BATCH1_ENDPOINTS.dnsAuth}/policies`, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateDnsPolicy<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.dnsAuth}/policies/${encodeURIComponent(id)}`,
        creds,
        {
          method: 'PATCH',
          body: payload,
        }
      );
    },
    deleteDnsPolicy<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string
    ): Promise<T> {
      return request<T>(
        `${PROD_BATCH1_ENDPOINTS.dnsAuth}/policies/${encodeURIComponent(id)}`,
        creds,
        { method: 'DELETE' }
      );
    },

    // R25-F06 Phishing & Abuse Edge Sandbox
    listPhishingScans<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.phishingSandbox, creds, { method: 'GET' });
    },
    createPhishingScan<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.phishingSandbox, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updatePhishingScan<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.phishingSandbox}/${encodeURIComponent(id)}`, creds, {
        method: 'PATCH',
        body: payload,
      });
    },
    deletePhishingScan<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.phishingSandbox}/${encodeURIComponent(id)}`, creds, {
        method: 'DELETE',
      });
    },

    // R25-F07 Transactional Template & Batch API
    listTransactionalBatches<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.transactionalBatch, creds, { method: 'GET' });
    },
    createTransactionalBatch<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.transactionalBatch, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateTransactionalBatch<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.transactionalBatch}/${encodeURIComponent(id)}`, creds, {
        method: 'PATCH',
        body: payload,
      });
    },
    deleteTransactionalBatch<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.transactionalBatch}/${encodeURIComponent(id)}`, creds, {
        method: 'DELETE',
      });
    },

    // R25-F08 JMAP/IMAP Edge Bridge Protocol
    listJmapSessions<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.jmapBridge, creds, { method: 'GET' });
    },
    createJmapSession<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.jmapBridge, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateJmapSession<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.jmapBridge}/${encodeURIComponent(id)}`, creds, {
        method: 'PATCH',
        body: payload,
      });
    },
    deleteJmapSession<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.jmapBridge}/${encodeURIComponent(id)}`, creds, {
        method: 'DELETE',
      });
    },

    // R25-F09 R22 Authzed ReBAC & Tenant Isolation
    listRebacTuples<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.rebacIsolation, creds, { method: 'GET' });
    },
    createRebacTuple<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.rebacIsolation, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateRebacTuple<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.rebacIsolation}/${encodeURIComponent(id)}`, creds, {
        method: 'PATCH',
        body: payload,
      });
    },
    deleteRebacTuple<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.rebacIsolation}/${encodeURIComponent(id)}`, creds, {
        method: 'DELETE',
      });
    },
    checkRebacPermission<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.rebacIsolation}/check`, creds, {
        method: 'POST',
        body: payload,
      });
    },

    // R25-F10 R38 Unified AI Router & DLP Guardrails
    listAiRoutes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.aiRouterDlp, creds, { method: 'GET' });
    },
    createAiRoute<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      payload: Record<string, unknown>,
      idempotencyKey?: string
    ): Promise<T> {
      return request<T>(PROD_BATCH2_ENDPOINTS.aiRouterDlp, creds, {
        method: 'POST',
        body: payload,
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    },
    updateAiRoute<T = Record<string, unknown>>(
      creds: ProdAuthCredentials,
      id: string,
      payload: Record<string, unknown>
    ): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.aiRouterDlp}/${encodeURIComponent(id)}`, creds, {
        method: 'PATCH',
        body: payload,
      });
    },
    deleteAiRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH2_ENDPOINTS.aiRouterDlp}/${encodeURIComponent(id)}`, creds, {
        method: 'DELETE',
      });
    },

    // R25-F11 R07 Telemetry, Error & Usage Metering Hook
    listTelemetryWindows<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.telemetryHook, creds, { method: 'GET' });
    },
    ingestTelemetryWindow<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.telemetryHook, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateTelemetryWindow<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.telemetryHook}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteTelemetryWindow<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.telemetryHook}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F12 Typed MCP Server & Tool-Schema Contract
    listMcpInvocations<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.mcpContract, creds, { method: 'GET' });
    },
    invokeMcpTool<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.mcpContract, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateMcpInvocation<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.mcpContract}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteMcpInvocation<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.mcpContract}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F13 R03 CloudEvents & Durable Workflow Bridge
    listCloudEvents<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.cloudeventsBridge, creds, { method: 'GET' });
    },
    listPendingOutbox<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>('/api/v2/10minuteremail/cloudevents-bridge/outbox/pending', creds, { method: 'GET' });
    },
    enqueueCloudEvent<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.cloudeventsBridge, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateCloudEvent<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.cloudeventsBridge}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteCloudEvent<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.cloudeventsBridge}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F14 R24 Hybrid Lexical-Vector Search Adapter
    listSearchCheckpoints<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.hybridSearch, creds, { method: 'GET' });
    },
    indexSearchDocument<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.hybridSearch, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    runHybridSearch<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.hybridSearch}/query`, creds, { method: 'POST', body: payload });
    },
    updateSearchCheckpoint<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.hybridSearch}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSearchCheckpoint<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.hybridSearch}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F15 Automated Contract, Load & Regression CI Suite
    listCiSnapshots<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.ciQualitySuite, creds, { method: 'GET' });
    },
    createCiSnapshot<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH3_ENDPOINTS.ciQualitySuite, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateCiSnapshot<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.ciQualitySuite}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteCiSnapshot<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH3_ENDPOINTS.ciQualitySuite}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F16 Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs
    listSdkGrants<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.sdkV1Grants, creds, { method: 'GET' });
    },
    createSdkGrant<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.sdkV1Grants, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateSdkGrant<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.sdkV1Grants}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSdkGrant<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.sdkV1Grants}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F17 Postgres/Object-Store Partitioning & Backup
    listStoragePartitions<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.storagePartitions, creds, { method: 'GET' });
    },
    createStoragePartition<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.storagePartitions, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateStoragePartition<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.storagePartitions}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteStoragePartition<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.storagePartitions}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F18 R08 Zero-Knowledge E2EE Sensitive Vault Mode
    listSensitiveVaultEntries<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.sensitiveVault, creds, { method: 'GET' });
    },
    sealSensitiveVaultEntry<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.sensitiveVault, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    unsealSensitiveVaultEntry<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.sensitiveVault}/${encodeURIComponent(id)}/unseal`, creds, { method: 'POST' });
    },
    updateSensitiveVaultEntry<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.sensitiveVault}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSensitiveVaultEntry<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.sensitiveVault}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F19 Zero-Friction Importer & Interactive Templates
    listOnboardingProgress<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.onboardingImporter, creds, { method: 'GET' });
    },
    createOnboardingProgress<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.onboardingImporter, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateOnboardingProgress<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.onboardingImporter}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteOnboardingProgress<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.onboardingImporter}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F20 Stripe/Usage Metering & Self-Serve Billing
    listBillingEntitlements<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.billingMetering, creds, { method: 'GET' });
    },
    createBillingEntitlement<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH4_ENDPOINTS.billingMetering, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateBillingEntitlement<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.billingMetering}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBillingEntitlement<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH4_ENDPOINTS.billingMetering}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },


    // R25-F21 Edge Caching, Streaming & Latency Optimization
    listPerfBenchmarks<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.edgePerf, creds, { method: 'GET' });
    },
    createPerfBenchmark<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.edgePerf, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePerfBenchmark<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.edgePerf}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePerfBenchmark<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.edgePerf}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F22 R11 CRDT Multiplayer Co-Editing & Presence
    listCrdtSnapshots<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.crdtSnapshots, creds, { method: 'GET' });
    },
    createCrdtSnapshot<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.crdtSnapshots, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateCrdtSnapshot<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.crdtSnapshots}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteCrdtSnapshot<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.crdtSnapshots}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F23 R37 Embedded Analytics & Executive Dashboards
    listReportSchedules<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.biReportSchedules, creds, { method: 'GET' });
    },
    createReportSchedule<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.biReportSchedules, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    mintReportEmbedToken<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown> = {}): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.biReportSchedules}/${encodeURIComponent(id)}/mint-token`, creds, { method: 'POST', body: payload });
    },
    updateReportSchedule<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.biReportSchedules}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteReportSchedule<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.biReportSchedules}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F24 R01 Deterministic PDF & Branded Report Export
    listPdfExports<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.pdfExports, creds, { method: 'GET' });
    },
    createPdfExport<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.pdfExports, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePdfExport<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.pdfExports}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePdfExport<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.pdfExports}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F25 R16 Feature Flags & Controlled Rollout SDK
    listFeatureFlags<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.featureFlags, creds, { method: 'GET' });
    },
    createFeatureFlag<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH5_ENDPOINTS.featureFlags, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    evaluateFeatureFlag<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.featureFlags}/${encodeURIComponent(id)}/evaluate`, creds, { method: 'POST', body: payload });
    },
    updateFeatureFlag<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.featureFlags}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteFeatureFlag<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH5_ENDPOINTS.featureFlags}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },


    // R25-F26 R25 Branded Email Edge & Inbound Reply Pipe
    listBrandedEmails<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.brandedEmails, creds, { method: 'GET' });
    },
    createBrandedEmail<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.brandedEmails, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    verifyBrandedEmailReply<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.brandedEmails}/${encodeURIComponent(id)}/verify-reply`, creds, { method: 'POST', body: payload });
    },
    updateBrandedEmail<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.brandedEmails}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBrandedEmail<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.brandedEmails}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F27 SSO (SAML/OIDC), SCIM & Immutable Audit Log
    listScimSyncs<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.enterpriseScim, creds, { method: 'GET' });
    },
    createScimSync<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.enterpriseScim, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateScimSync<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.enterpriseScim}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteScimSync<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.enterpriseScim}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F28 R42 LightRAG Multi-Hop Context Enrichment
    listGraphIndexes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.graphRag, creds, { method: 'GET' });
    },
    createGraphIndex<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.graphRag, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    queryGraphHops<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.graphRag}/${encodeURIComponent(id)}/query-hops`, creds, { method: 'POST', body: payload });
    },
    updateGraphIndex<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.graphRag}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteGraphIndex<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.graphRag}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F29 R02 Multilingual TTS & R10 Voice Command Mode
    listVoiceSessions<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.voiceSessions, creds, { method: 'GET' });
    },
    createVoiceSession<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.voiceSessions, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateVoiceSession<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.voiceSessions}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteVoiceSession<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.voiceSessions}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F30 R34 Neural OCR & R43 Attachment Ingestion
    listOcrJobs<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.ocrJobs, creds, { method: 'GET' });
    },
    createOcrJob<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH6_ENDPOINTS.ocrJobs, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateOcrJob<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.ocrJobs}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteOcrJob<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH6_ENDPOINTS.ocrJobs}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },


    // R25-F31 Air-Gapped Sovereign Docker/Helm Bundle
    listSovereignReleases<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.sovereignDeploy, creds, { method: 'GET' });
    },
    createSovereignRelease<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.sovereignDeploy, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateSovereignRelease<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.sovereignDeploy}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSovereignRelease<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.sovereignDeploy}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F32 Sandboxed Plugin & Marketplace Hook Runtime
    listInstalledPlugins<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.pluginRuntime, creds, { method: 'GET' });
    },
    createInstalledPlugin<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.pluginRuntime, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateInstalledPlugin<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.pluginRuntime}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteInstalledPlugin<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.pluginRuntime}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F33 Full i18n, RTL & Regional Compliance Pack
    listI18nBundles<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.i18nBundles, creds, { method: 'GET' });
    },
    createI18nBundle<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.i18nBundles, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateI18nBundle<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.i18nBundles}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteI18nBundle<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.i18nBundles}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F34 Offline-First Responsive PWA & Push Alerts
    listPwaSyncCursors<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.pwaSync, creds, { method: 'GET' });
    },
    createPwaSyncCursor<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.pwaSync, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePwaSyncCursor<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.pwaSync}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePwaSyncCursor<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.pwaSync}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F35 Self-Optimizing Autonomous Domain Agent v2
    listAgentRuns<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.autonomousAgent, creds, { method: 'GET' });
    },
    createAgentRun<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH7_ENDPOINTS.autonomousAgent, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateAgentRun<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.autonomousAgent}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteAgentRun<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH7_ENDPOINTS.autonomousAgent}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },


    // R25-F36 Active-Active Multi-Region Geo-Replication
    listRegionalShards<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.geoReplication, creds, { method: 'GET' });
    },
    createRegionalShard<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.geoReplication, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateRegionalShard<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.geoReplication}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteRegionalShard<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.geoReplication}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F37 Cross-Org Federated Sharing & Data Marketplace
    listFederationLinks<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.federationLinks, creds, { method: 'GET' });
    },
    createFederationLink<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.federationLinks, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateFederationLink<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.federationLinks}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteFederationLink<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.federationLinks}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F38 Standalone Web Application
    listWebWorkspaces<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.standaloneWeb, creds, { method: 'GET' });
    },
    createWebWorkspace<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.standaloneWeb, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateWebWorkspace<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.standaloneWeb}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteWebWorkspace<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.standaloneWeb}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F39 Standalone Desktop Application
    listDesktopClients<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.desktopClients, creds, { method: 'GET' });
    },
    createDesktopClient<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.desktopClients, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateDesktopClient<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.desktopClients}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteDesktopClient<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.desktopClients}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // R25-F40 Final Platform Integration
    listPlatformIntegrations<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.platformIntegration, creds, { method: 'GET' });
    },
    createPlatformIntegration<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH8_ENDPOINTS.platformIntegration, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePlatformIntegration<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.platformIntegration}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePlatformIntegration<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH8_ENDPOINTS.platformIntegration}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 9: Issue #2 (R25-F41 .. R25-F45)
    listDualEdgeRoutes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.dualEdge, creds, { method: 'GET' });
    },
    createDualEdgeRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.dualEdge, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateDualEdgeRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.dualEdge}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteDualEdgeRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.dualEdge}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listReverseAliases<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.reverseAlias, creds, { method: 'GET' });
    },
    createReverseAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.reverseAlias, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateReverseAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.reverseAlias}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteReverseAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.reverseAlias}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listBreachAlerts<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.breachRadar, creds, { method: 'GET' });
    },
    createBreachAlert<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.breachRadar, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateBreachAlert<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.breachRadar}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBreachAlert<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.breachRadar}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listOtpMagicLinks<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.otpMagicLink, creds, { method: 'GET' });
    },
    createOtpMagicLink<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.otpMagicLink, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateOtpMagicLink<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.otpMagicLink}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteOtpMagicLink<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.otpMagicLink}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listCiEphemeralInboxes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.ciEphemeralInbox, creds, { method: 'GET' });
    },
    createCiEphemeralInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH9_ENDPOINTS.ciEphemeralInbox, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateCiEphemeralInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.ciEphemeralInbox}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteCiEphemeralInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH9_ENDPOINTS.ciEphemeralInbox}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 10: Issue #2 (R25-F46 .. R25-F50)
    listEmailLintReports<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.emailQaLinter, creds, { method: 'GET' });
    },
    createEmailLintReport<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.emailQaLinter, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateEmailLintReport<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.emailQaLinter}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteEmailLintReport<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.emailQaLinter}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listDmarcReports<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.dmarcForensicHub, creds, { method: 'GET' });
    },
    createDmarcReport<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.dmarcForensicHub, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateDmarcReport<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.dmarcForensicHub}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteDmarcReport<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.dmarcForensicHub}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listDkimRotations<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.dkimRotation, creds, { method: 'GET' });
    },
    createDkimRotation<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.dkimRotation, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateDkimRotation<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.dkimRotation}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteDkimRotation<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.dkimRotation}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listTrackerPolicies<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.trackerProxy, creds, { method: 'GET' });
    },
    createTrackerPolicy<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.trackerProxy, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateTrackerPolicy<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.trackerProxy}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteTrackerPolicy<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.trackerProxy}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listPgpMlsRelays<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.pgpMlsRelay, creds, { method: 'GET' });
    },
    createPgpMlsRelay<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH10_ENDPOINTS.pgpMlsRelay, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePgpMlsRelay<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.pgpMlsRelay}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePgpMlsRelay<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH10_ENDPOINTS.pgpMlsRelay}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 11: Issue #2 (R25-F51 .. R25-F55)
    listAgentInboxes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.agentInboxes, creds, { method: 'GET' });
    },
    createAgentInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.agentInboxes, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateAgentInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.agentInboxes}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteAgentInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.agentInboxes}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listTransactionalStreams<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.transactionalStreams, creds, { method: 'GET' });
    },
    createTransactionalStream<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.transactionalStreams, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateTransactionalStream<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.transactionalStreams}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteTransactionalStream<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.transactionalStreams}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listBimiMtastsChecks<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.bimiMtasts, creds, { method: 'GET' });
    },
    createBimiMtastsCheck<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.bimiMtasts, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateBimiMtastsCheck<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.bimiMtasts}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBimiMtastsCheck<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.bimiMtasts}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listMimeWebhooks<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.mimeWebhooks, creds, { method: 'GET' });
    },
    createMimeWebhook<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.mimeWebhooks, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateMimeWebhook<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.mimeWebhooks}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteMimeWebhook<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.mimeWebhooks}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listBecQuarantines<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.becQuarantine, creds, { method: 'GET' });
    },
    createBecQuarantine<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH11_ENDPOINTS.becQuarantine, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateBecQuarantine<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.becQuarantine}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBecQuarantine<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH11_ENDPOINTS.becQuarantine}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 12: Issue #2 (R25-F56 .. R25-F60)
    listAttachmentCdrJobs<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.attachmentCdr, creds, { method: 'GET' });
    },
    createAttachmentCdrJob<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.attachmentCdr, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateAttachmentCdrJob<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.attachmentCdr}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteAttachmentCdrJob<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.attachmentCdr}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listSmartAliases<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.smartAliases, creds, { method: 'GET' });
    },
    createSmartAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.smartAliases, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateSmartAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.smartAliases}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSmartAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.smartAliases}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listBurnAliases<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.burnAliases, creds, { method: 'GET' });
    },
    createBurnAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.burnAliases, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateBurnAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.burnAliases}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBurnAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.burnAliases}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listIpWarmups<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.ipWarmup, creds, { method: 'GET' });
    },
    createIpWarmup<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.ipWarmup, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateIpWarmup<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.ipWarmup}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteIpWarmup<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.ipWarmup}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listEmailApiDispatches<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.emailApiShim, creds, { method: 'GET' });
    },
    createEmailApiDispatch<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH12_ENDPOINTS.emailApiShim, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateEmailApiDispatch<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.emailApiShim}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteEmailApiDispatch<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH12_ENDPOINTS.emailApiShim}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 13: Issue #2 (R25-F61 .. R25-F65)
    listStatelessRelays<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.statelessRelays, creds, { method: 'GET' });
    },
    createStatelessRelay<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.statelessRelays, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateStatelessRelay<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.statelessRelays}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteStatelessRelay<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.statelessRelays}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listPresendGates<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.presendGates, creds, { method: 'GET' });
    },
    createPresendGate<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.presendGates, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePresendGate<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.presendGates}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePresendGate<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.presendGates}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listBounceSuppressions<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.bounceSuppressions, creds, { method: 'GET' });
    },
    createBounceSuppression<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.bounceSuppressions, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateBounceSuppression<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.bounceSuppressions}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteBounceSuppression<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.bounceSuppressions}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listDomainOnboardings<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.domainOnboarding, creds, { method: 'GET' });
    },
    createDomainOnboarding<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.domainOnboarding, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateDomainOnboarding<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.domainOnboarding}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteDomainOnboarding<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.domainOnboarding}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listVirtualSmtpBoxes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.virtualSmtp, creds, { method: 'GET' });
    },
    createVirtualSmtpBox<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH13_ENDPOINTS.virtualSmtp, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateVirtualSmtpBox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.virtualSmtp}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteVirtualSmtpBox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH13_ENDPOINTS.virtualSmtp}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 14: Issue #2 (R25-F66 .. R25-F70)
    listAutoAliases<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.autoAliases, creds, { method: 'GET' });
    },
    createAutoAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.autoAliases, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateAutoAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.autoAliases}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteAutoAlias<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.autoAliases}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listS3Streams<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.s3Streamer, creds, { method: 'GET' });
    },
    createS3Stream<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.s3Streamer, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateS3Stream<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.s3Streamer}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteS3Stream<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.s3Streamer}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listSeedMonitors<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.seedMonitors, creds, { method: 'GET' });
    },
    createSeedMonitor<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.seedMonitors, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateSeedMonitor<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.seedMonitors}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSeedMonitor<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.seedMonitors}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listSovereignPins<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.sovereignPins, creds, { method: 'GET' });
    },
    createSovereignPin<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.sovereignPins, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateSovereignPin<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.sovereignPins}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteSovereignPin<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.sovereignPins}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listNewsletterDigests<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.newsletterDigests, creds, { method: 'GET' });
    },
    createNewsletterDigest<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH14_ENDPOINTS.newsletterDigests, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateNewsletterDigest<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.newsletterDigests}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteNewsletterDigest<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH14_ENDPOINTS.newsletterDigests}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 15 (R25-F71..R25-F75)
    listArcSeals<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.arcSeals, creds, { method: 'GET' });
    },
    createArcSeal<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.arcSeals, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateArcSeal<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.arcSeals}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteArcSeal<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.arcSeals}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listOneClickUnsubs<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.oneClickUnsub, creds, { method: 'GET' });
    },
    createOneClickUnsub<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.oneClickUnsub, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateOneClickUnsub<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.oneClickUnsub}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteOneClickUnsub<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.oneClickUnsub}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listWebhookFanouts<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.webhookFanout, creds, { method: 'GET' });
    },
    createWebhookFanout<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.webhookFanout, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateWebhookFanout<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.webhookFanout}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteWebhookFanout<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.webhookFanout}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listPromptInspections<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.promptFirewall, creds, { method: 'GET' });
    },
    createPromptInspection<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.promptFirewall, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updatePromptInspection<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.promptFirewall}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deletePromptInspection<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.promptFirewall}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listWormArchives<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.wormArchives, creds, { method: 'GET' });
    },
    createWormArchive<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH15_ENDPOINTS.wormArchives, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateWormArchive<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.wormArchives}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteWormArchive<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH15_ENDPOINTS.wormArchives}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    // Batch 16 (R25-F76..R25-F80)
    listAbuseBreakers<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.abuseBreakers, creds, { method: 'GET' });
    },
    createAbuseBreaker<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.abuseBreakers, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateAbuseBreaker<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.abuseBreakers}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteAbuseBreaker<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.abuseBreakers}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listMcpInboxes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.mcpInboxes, creds, { method: 'GET' });
    },
    createMcpInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.mcpInboxes, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateMcpInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.mcpInboxes}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteMcpInbox<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.mcpInboxes}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listEdgeMxRoutes<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.edgeMxRouter, creds, { method: 'GET' });
    },
    createEdgeMxRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.edgeMxRouter, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateEdgeMxRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.edgeMxRouter}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteEdgeMxRoute<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.edgeMxRouter}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listOpenWeightModels<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.openWeightModels, creds, { method: 'GET' });
    },
    createOpenWeightModel<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.openWeightModels, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateOpenWeightModel<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.openWeightModels}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteOpenWeightModel<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.openWeightModels}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },
    listNlExecutions<T = Record<string, unknown>>(creds: ProdAuthCredentials): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.nlExecutions, creds, { method: 'GET' });
    },
    createNlExecution<T = Record<string, unknown>>(creds: ProdAuthCredentials, payload: Record<string, unknown>, idempotencyKey?: string): Promise<T> {
      return request<T>(PROD_BATCH16_ENDPOINTS.nlExecutions, creds, { method: 'POST', body: payload, ...(idempotencyKey !== undefined ? { idempotencyKey } : {}) });
    },
    updateNlExecution<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string, payload: Record<string, unknown>): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.nlExecutions}/${encodeURIComponent(id)}`, creds, { method: 'PATCH', body: payload });
    },
    deleteNlExecution<T = Record<string, unknown>>(creds: ProdAuthCredentials, id: string): Promise<T> {
      return request<T>(`${PROD_BATCH16_ENDPOINTS.nlExecutions}/${encodeURIComponent(id)}`, creds, { method: 'DELETE' });
    },

    // SSE progress stream reader (incremental ReadableStream with res.text() fallback)
    async readProgressStream(
      featureKey: ProdFeatureKey,
      creds: ProdAuthCredentials
    ): Promise<string[]> {
      const headers = buildAuthHeaders(creds);
      headers.Accept = 'text/event-stream';

      const res = await fetchFn(
        `${baseUrl}${PROD_ALL_ENDPOINTS[featureKey]}/stream`,
        {
          method: 'GET',
          headers,
        }
      );

      if (!res.ok) {
        let parsed: unknown = undefined;
        if (typeof res.json === 'function') {
          try {
            parsed = await res.json();
          } catch {
            parsed = undefined;
          }
        }
        const body = parseErrorEnvelope(parsed);
        const code = body?.error?.code || body?.code || `HTTP_${res.status}`;
        const message = body?.error?.message || body?.message || res.statusText;
        const retryable = Boolean(body?.error?.retryable ?? body?.retryable);
        throw new ProdApiError(res.status, code, message, retryable);
      }

      if (res.body && typeof res.body.getReader === 'function') {
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        const events: string[] = [];
        let buffer = '';

        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) {
              break;
            }
            if (value) {
              buffer += decoder.decode(value, { stream: true });
              const lines = buffer.split(/\r?\n/);
              buffer = lines.pop() ?? '';
              for (const line of lines) {
                if (line.startsWith('data:')) {
                  const data = line.slice(5).trim();
                  if (data.length > 0) {
                    events.push(data);
                  }
                }
              }
            }
          }
          buffer += decoder.decode();
          if (buffer.trim().length > 0) {
            events.push(...parseSseDataLines(buffer));
          }
          return events;
        } finally {
          reader.releaseLock();
        }
      }

      const rawText = await res.text();
      return parseSseDataLines(rawText);
    },
  };
}
