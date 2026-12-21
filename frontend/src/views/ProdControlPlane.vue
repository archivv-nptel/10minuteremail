<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue';
import {
  createProdSuiteClient,
  ProdApiError,
  PROD_ALL_ENDPOINTS,
  type ProdAuthCredentials,
} from '../api/prodSuite';
import MimeSmimeParserPanel, { type MimeJobRow } from '../components/prod/MimeSmimeParserPanel.vue';

type FeatureKey = 'domains' | 'mimeParser' | 'otpExtract' | 'e2eeVault' | 'dnsAuth' | 'phishingSandbox' | 'transactionalBatch' | 'jmapBridge' | 'rebacIsolation' | 'aiRouterDlp' | 'telemetryHook' | 'mcpContract' | 'cloudeventsBridge' | 'hybridSearch' | 'ciQualitySuite' | 'sdkV1Grants' | 'storagePartitions' | 'sensitiveVault' | 'onboardingImporter' | 'billingMetering' | 'edgePerf' | 'crdtSnapshots' | 'biReportSchedules' | 'pdfExports' | 'featureFlags' | 'brandedEmails' | 'enterpriseScim' | 'graphRag' | 'voiceSessions' | 'ocrJobs' | 'sovereignDeploy' | 'pluginRuntime' | 'i18nBundles' | 'pwaSync' | 'autonomousAgent' | 'geoReplication' | 'federationLinks' | 'standaloneWeb' | 'desktopClients' | 'platformIntegration' | 'dualEdge' | 'reverseAlias' | 'breachRadar' | 'otpMagicLink' | 'ciEphemeralInbox' | 'emailQaLinter' | 'dmarcForensicHub' | 'dkimRotation' | 'trackerProxy' | 'pgpMlsRelay' | 'agentInboxes' | 'transactionalStreams' | 'bimiMtasts' | 'mimeWebhooks' | 'becQuarantine' | 'attachmentCdr' | 'smartAliases' | 'burnAliases' | 'ipWarmup' | 'emailApiShim' | 'statelessRelays' | 'presendGates' | 'bounceSuppressions' | 'domainOnboarding' | 'virtualSmtp' | 'autoAliases' | 's3Streamer' | 'seedMonitors' | 'sovereignPins' | 'newsletterDigests' | 'arcSeals' | 'oneClickUnsub' | 'webhookFanout' | 'promptFirewall' | 'wormArchives' | 'abuseBreakers' | 'mcpInboxes' | 'edgeMxRouter' | 'openWeightModels' | 'nlExecutions';
type ViewState = 'loading' | 'error' | 'empty' | 'healthy';

interface FeatureTabMeta {
  key: FeatureKey;
  code: string;
  label: string;
  submitLabel: string;
}

interface ProdRecord {
  id: string;
  title: string;
  detail: string;
  status: string;
  version: number;
  updatedAt: string;
}

interface ErrorDisplay {
  status: number;
  code: string;
  message: string;
}

interface ApiKeySummary {
  id: string;
  name: string;
  role: string;
  prefix: string;
  createdAt: string;
}

const props = withDefaults(
  defineProps<{
    fetchImpl?: typeof fetch;
    initialTab?: FeatureKey;
  }>(),
  {
    fetchImpl: undefined,
    initialTab: undefined,
  }
);

const FEATURE_TABS: readonly FeatureTabMeta[] = [
  { key: 'domains', code: 'R25-F01', label: 'R25-F01 Multi-Domain Router', submitLabel: 'Create Domain Route' },
  { key: 'mimeParser', code: 'R25-F02', label: 'R25-F02 MIME & S/MIME Parser', submitLabel: 'Parse MIME Payload' },
  { key: 'otpExtract', code: 'R25-F03', label: 'R25-F03 OTP & Invoice Extraction', submitLabel: 'Extract OTP / Invoice' },
  { key: 'e2eeVault', code: 'R25-F04', label: 'R25-F04 E2EE Mailbox Vault', submitLabel: 'Seal Vault Entry' },
  { key: 'dnsAuth', code: 'R25-F05', label: 'R25-F05 DNSSEC/DKIM/DMARC Setup', submitLabel: 'Create DNS Auth Config' },
  { key: 'phishingSandbox', code: 'R25-F06', label: 'R25-F06 Phishing Edge Sandbox', submitLabel: 'Run Phishing Scan' },
  { key: 'transactionalBatch', code: 'R25-F07', label: 'R25-F07 Transactional Batch API', submitLabel: 'Queue Transactional Batch' },
  { key: 'jmapBridge', code: 'R25-F08', label: 'R25-F08 JMAP/IMAP Edge Bridge', submitLabel: 'Create Bridge Session' },
  { key: 'rebacIsolation', code: 'R25-F09', label: 'R25-F09 Authzed ReBAC Isolation', submitLabel: 'Create ReBAC Tuple' },
  { key: 'aiRouterDlp', code: 'R25-F10', label: 'R25-F10 AI Router & DLP Guardrails', submitLabel: 'Route & Redact Prompt' },
  { key: 'telemetryHook', code: 'R25-F11', label: 'R25-F11 R07 Telemetry & SLO Hook', submitLabel: 'Ingest Telemetry Span' },
  { key: 'mcpContract', code: 'R25-F12', label: 'R25-F12 Typed MCP Tool Contract', submitLabel: 'Invoke MCP Tool' },
  { key: 'cloudeventsBridge', code: 'R25-F13', label: 'R25-F13 CloudEvents Workflow Outbox', submitLabel: 'Enqueue CloudEvent' },
  { key: 'hybridSearch', code: 'R25-F14', label: 'R25-F14 Hybrid Lexical-Vector Search', submitLabel: 'Index Document' },
  { key: 'ciQualitySuite', code: 'R25-F15', label: 'R25-F15 Contract & IDOR CI Suite', submitLabel: 'Run CI Quality Gate' },
  { key: 'sdkV1Grants', code: 'R25-F16', label: 'R25-F16 OpenAPI/gRPC SDK Grants', submitLabel: 'Issue Typed SDK Grant' },
  { key: 'storagePartitions', code: 'R25-F17', label: 'R25-F17 Storage Partition & Backup', submitLabel: 'Provision Partition' },
  { key: 'sensitiveVault', code: 'R25-F18', label: 'R25-F18 Zero-Knowledge Sensitive Vault', submitLabel: 'Seal Sensitive Secret' },
  { key: 'onboardingImporter', code: 'R25-F19', label: 'R25-F19 Importer & Starter Templates', submitLabel: 'Import & Start Onboarding' },
  { key: 'billingMetering', code: 'R25-F20', label: 'R25-F20 Stripe Usage & Billing', submitLabel: 'Create Billing Entitlement' },
  { key: 'edgePerf', code: 'R25-F21', label: 'R25-F21 Edge Caching & Latency', submitLabel: 'Record Perf Benchmark' },
  { key: 'crdtSnapshots', code: 'R25-F22', label: 'R25-F22 R11 CRDT Presence', submitLabel: 'Create CRDT Snapshot' },
  { key: 'biReportSchedules', code: 'R25-F23', label: 'R25-F23 R37 Embedded BI', submitLabel: 'Create Report Schedule' },
  { key: 'pdfExports', code: 'R25-F24', label: 'R25-F24 R01 PDF Export', submitLabel: 'Render Branded PDF' },
  { key: 'featureFlags', code: 'R25-F25', label: 'R25-F25 R16 Feature Flags', submitLabel: 'Create Feature Flag' },
  { key: 'brandedEmails', code: 'R25-F26', label: 'R25-F26 Branded Email Edge', submitLabel: 'Dispatch Branded Email' },
  { key: 'enterpriseScim', code: 'R25-F27', label: 'R25-F27 SSO & SCIM Audit', submitLabel: 'Sync SCIM Identity' },
  { key: 'graphRag', code: 'R25-F28', label: 'R25-F28 R42 LightRAG Graph', submitLabel: 'Index Knowledge Graph' },
  { key: 'voiceSessions', code: 'R25-F29', label: 'R25-F29 R02 TTS & Voice', submitLabel: 'Start Voice Session' },
  { key: 'ocrJobs', code: 'R25-F30', label: 'R25-F30 R34 Neural OCR', submitLabel: 'Run OCR Extraction' },
  { key: 'sovereignDeploy', code: 'R25-F31', label: 'R25-F31 Sovereign Bundle', submitLabel: 'Reconcile Release' },
  { key: 'pluginRuntime', code: 'R25-F32', label: 'R25-F32 Plugin Runtime', submitLabel: 'Install Sandboxed Plugin' },
  { key: 'i18nBundles', code: 'R25-F33', label: 'R25-F33 i18n & RTL Pack', submitLabel: 'Publish Locale Bundle' },
  { key: 'pwaSync', code: 'R25-F34', label: 'R25-F34 Offline PWA Sync', submitLabel: 'Commit Sync Cursor' },
  { key: 'autonomousAgent', code: 'R25-F35', label: 'R25-F35 Autonomous Agent v2', submitLabel: 'Launch Agent Run' },
  { key: 'geoReplication', code: 'R25-F36', label: 'R25-F36 Multi-Region Geo', submitLabel: 'Provision Geo Shard' },
  { key: 'federationLinks', code: 'R25-F37', label: 'R25-F37 Cross-Org Federation', submitLabel: 'Negotiate Federation' },
  { key: 'standaloneWeb', code: 'R25-F38', label: 'R25-F38 Standalone Web App', submitLabel: 'Create Web Workspace' },
  { key: 'desktopClients', code: 'R25-F39', label: 'R25-F39 Desktop Tauri App', submitLabel: 'Pair Desktop Client' },
  { key: 'platformIntegration', code: 'R25-F40', label: 'R25-F40 P8 Platform Link', submitLabel: 'Register Platform Link' },
  { key: 'dualEdge', code: 'R25-F41', label: 'R25-F41 Dual-Edge MX', submitLabel: 'Create Dual-Edge Route' },
  { key: 'reverseAlias', code: 'R25-F42', label: 'R25-F42 Reverse-Alias', submitLabel: 'Create Reverse Alias' },
  { key: 'breachRadar', code: 'R25-F43', label: 'R25-F43 Breach Radar', submitLabel: 'Scan Alias Leak' },
  { key: 'otpMagicLink', code: 'R25-F44', label: 'R25-F44 OTP/Magic-Link', submitLabel: 'Extract OTP / Link' },
  { key: 'ciEphemeralInbox', code: 'R25-F45', label: 'R25-F45 CI Inbox SDK', submitLabel: 'Create CI Inbox' },
  { key: 'emailQaLinter', code: 'R25-F46', label: 'R25-F46 Email QA Linter', submitLabel: 'Run Email QA Lint' },
  { key: 'dmarcForensicHub', code: 'R25-F47', label: 'R25-F47 DMARC Hub', submitLabel: 'Ingest DMARC RUA/RUF' },
  { key: 'dkimRotation', code: 'R25-F48', label: 'R25-F48 DKIM Rotation', submitLabel: 'Register DKIM Key' },
  { key: 'trackerProxy', code: 'R25-F49', label: 'R25-F49 Tracker Proxy', submitLabel: 'Create Tracker Policy' },
  { key: 'pgpMlsRelay', code: 'R25-F50', label: 'R25-F50 PGP/MLS Relay', submitLabel: 'Configure ZK Relay' },
  { key: 'agentInboxes', code: 'R25-F51', label: 'R25-F51 Agent Inboxes', submitLabel: 'Provision Agent Inbox' },
  { key: 'transactionalStreams', code: 'R25-F52', label: 'R25-F52 Tx Streams', submitLabel: 'Create Tx Stream' },
  { key: 'bimiMtasts', code: 'R25-F53', label: 'R25-F53 BIMI/MTA-STS', submitLabel: 'Verify BIMI & TLS' },
  { key: 'mimeWebhooks', code: 'R25-F54', label: 'R25-F54 MIME Webhooks', submitLabel: 'Create MIME Webhook' },
  { key: 'becQuarantine', code: 'R25-F55', label: 'R25-F55 BEC Quarantine', submitLabel: 'Scan BEC/Homoglyph' },
  { key: 'attachmentCdr', code: 'R25-F56', label: 'R25-F56 Attachment CDR', submitLabel: 'Sanitize Attachment' },
  { key: 'smartAliases', code: 'R25-F57', label: 'R25-F57 Smart Aliases', submitLabel: 'Create Regex Alias' },
  { key: 'burnAliases', code: 'R25-F58', label: 'R25-F58 Burn Aliases', submitLabel: 'Mint Burn Alias' },
  { key: 'ipWarmup', code: 'R25-F59', label: 'R25-F59 IP Warmup', submitLabel: 'Create IP Warmup' },
  { key: 'emailApiShim', code: 'R25-F60', label: 'R25-F60 Resend/Postmark', submitLabel: 'Dispatch Compat Mail' },
  { key: 'statelessRelays', code: 'R25-F61', label: 'R25-F61 Stateless Relay', submitLabel: 'Configure RAM Relay' },
  { key: 'presendGates', code: 'R25-F62', label: 'R25-F62 Pre-Send Gate', submitLabel: 'Score Template' },
  { key: 'bounceSuppressions', code: 'R25-F63', label: 'R25-F63 Bounce Sync', submitLabel: 'Add Suppression' },
  { key: 'domainOnboarding', code: 'R25-F64', label: 'R25-F64 Domain Kit', submitLabel: 'Onboard Domain' },
  { key: 'virtualSmtp', code: 'R25-F65', label: 'R25-F65 Virtual SMTP', submitLabel: 'Create Dev Box' },
  { key: 'autoAliases', code: 'R25-F66', label: 'R25-F66 Auto-Alias', submitLabel: 'Generate Masked Alias' },
  { key: 's3Streamer', code: 'R25-F67', label: 'R25-F67 S3 Streamer', submitLabel: 'Stream Attachment' },
  { key: 'seedMonitors', code: 'R25-F68', label: 'R25-F68 Seed Monitor', submitLabel: 'Run Seed Probe' },
  { key: 'sovereignPins', code: 'R25-F69', label: 'R25-F69 Sovereign Pin', submitLabel: 'Pin Regional MX' },
  { key: 'newsletterDigests', code: 'R25-F70', label: 'R25-F70 AI Digest', submitLabel: 'Roll Up Digest' },
  { key: 'arcSeals', code: 'R25-F71', label: 'R25-F71 ARC Seal', submitLabel: 'Sign ARC Seal' },
  { key: 'oneClickUnsub', code: 'R25-F72', label: 'R25-F72 1-Click Unsub', submitLabel: 'Kill Alias' },
  { key: 'webhookFanout', code: 'R25-F73', label: 'R25-F73 Webhook DLQ', submitLabel: 'Fan-Out Webhook' },
  { key: 'promptFirewall', code: 'R25-F74', label: 'R25-F74 Prompt WAF', submitLabel: 'Inspect Agent Mail' },
  { key: 'wormArchives', code: 'R25-F75', label: 'R25-F75 WORM Journal', submitLabel: 'Archive to WORM' },
  { key: 'abuseBreakers', code: 'R25-F76', label: 'R25-F76 Abuse Breaker', submitLabel: 'Check Abuse Rate' },
  { key: 'mcpInboxes', code: 'R25-F77', label: 'R25-F77 MCP Inbox', submitLabel: 'Run MCP Tool' },
  { key: 'edgeMxRouter', code: 'R25-F78', label: 'R25-F78 Edge MX Router', submitLabel: 'Evaluate MX Route' },
  { key: 'openWeightModels', code: 'R25-F79', label: 'R25-F79 Model Audit', submitLabel: 'Audit AI Model' },
  { key: 'nlExecutions', code: 'R25-F80', label: 'R25-F80 NL Execution', submitLabel: 'Execute NL Plan' },
] as const;

function resolveInitialTab(tab?: FeatureKey): FeatureKey {
  if (tab && FEATURE_TABS.some((item) => item.key === tab)) {
    return tab;
  }
  return 'domains';
}

const auth = reactive<ProdAuthCredentials>({
  mode: 'bearer',
  token: '',
});

const activeTab = ref<FeatureKey>(resolveInitialTab(props.initialTab));
const viewState = ref<ViewState>('empty');
const items = ref<ProdRecord[]>([]);
const isDegraded = ref<boolean>(false);
const storageMode = ref<string>('primary');
const errorState = ref<ErrorDisplay | null>(null);
const actionInFlight = ref<boolean>(false);
const lastIdempotencyKey = ref<string>('');

const sseLoading = ref<boolean>(false);
const sseFrames = ref<string[]>([]);

// Inline JSON Patch Editor state
const editingRecord = ref<ProdRecord | null>(null);
const editExpectedVersion = ref<number>(1);
const editPatchJson = ref<string>('{\n  "status": "active"\n}');
const editPatchError = ref<string>('');

// API Key Management bar state
const apiKeyForm = reactive({
  name: 'prod-cli-key',
  role: 'editor' as 'viewer' | 'editor' | 'admin',
});
const apiKeys = ref<ApiKeySummary[]>([]);
const apiKeyResultText = ref<string>('');
const apiKeyLoading = ref<boolean>(false);

// Specialized sub-endpoint state
const subActionResult = ref<string>('');
const rebacCheckForm = reactive({
  objectType: 'mailbox',
  objectId: 'mbx_001',
  relation: 'editor' as 'owner' | 'editor' | 'viewer' | 'member',
  subjectId: 'user_alice',
});
const hybridSearchForm = reactive({
  indexName: 'mailboxes',
  query: 'invoice',
  topK: 5,
});
const flagEvalForm = reactive({
  flagId: '',
  subjectKey: 'tenant-main',
});
const graphQueryForm = reactive({
  graphId: '',
  startEntityId: 'e1',
  maxHops: 2,
});

const domainForm = reactive({
  domain: '',
  direction: 'inbound' as 'inbound' | 'outbound' | 'bidirectional',
  targetRoute: '',
});

const mimeJobs = ref<MimeJobRow[]>([]);
const mimeUsage = ref(0);
let mimeListGeneration = 0;
watch(() => [auth.mode, auth.token, activeTab.value] as const, () => {
  mimeListGeneration += 1;
  mimeJobs.value = [];
  mimeUsage.value = 0;
  if (activeTab.value === 'mimeParser') {
    items.value = [];
    errorState.value = null;
    viewState.value = 'empty';
  }
}, { flush: 'sync' });

const mimeForm = reactive({ rawMime: '' });

const otpForm = reactive({
  sender: '',
  rawText: '',
});

const vaultForm = reactive({
  label: '',
  ciphertext: '',
});

const dnsForm = reactive({
  domain: '',
  dkimSelector: 'default',
  dmarcPolicy: 'quarantine' as 'none' | 'quarantine' | 'reject',
});

const phishingForm = reactive({
  senderEmail: '',
  subject: '',
  bodyText: '',
});

const batchForm = reactive({
  templateName: '',
  subjectTemplate: 'Hello {{name}}',
  htmlTemplate: '<p>Welcome {{name}}</p>',
  recipientEmail: '',
});

const jmapForm = reactive({
  protocol: 'jmap' as 'jmap' | 'imap' | 'dual',
  accountId: '',
  cpuQuotaMs: 50,
});

const rebacForm = reactive({
  objectType: 'mailbox',
  objectId: '',
  relation: 'editor' as 'owner' | 'editor' | 'viewer' | 'member',
  subjectId: '',
});

const aiRouterForm = reactive({
  taskType: 'summarize' as 'classify' | 'extract' | 'summarize' | 'redact' | 'reply_draft',
  routingPolicy: 'pareto_balanced' as 'pareto_balanced' | 'lowest_cost' | 'lowest_latency' | 'highest_quality',
  prompt: '',
});

const telemetryForm = reactive({
  serviceName: 'mail-edge',
  traceId: '',
  spanName: 'inbound.receive',
  latencyMs: 42,
});

const mcpForm = reactive({
  toolName: 'mailbox.list_messages',
  grantedScope: 'mcp:read',
});

const cloudEventForm = reactive({
  eventType: 'com.aether.r25.mail.received.v1',
  subject: 'inbox/msg-1',
  targetWebhookUrl: 'https://hooks.example.com/events',
});

const searchForm = reactive({
  indexName: 'mailboxes',
  documentId: '',
  title: '',
  bodyText: '',
});

const sdkGrantForm = reactive({ grantName: 'edge-ts-sdk', sdkTarget: 'typescript', scopesCsv: 'mail:read,mail:send' });
const storagePartForm = reactive({ timeWindowStart: '2026-12-01T00:00:00Z', timeWindowEnd: '2026-12-31T23:59:59Z', storageTier: 'hot', retentionDays: 30 });
const sensitiveVaultForm = reactive({ vaultLabel: 'prod-dkim-seed', plaintextSecret: '', sensitivityTier: 'restricted' });
const onboardingForm = reactive({ workspaceName: 'Acme MailOps', templateId: 'saas_support', rawImportText: 'ops@acme.com,support@acme.com' });
const edgePerfForm = reactive({ routePattern: '/api/v2/inbox', cacheStrategy: 'adaptive_lru', baselineP95Ms: 200, optimizedP95Ms: 80 });
const crdtForm = reactive({ documentKey: 'inbox-draft-1', subject: 'Collaborative draft' });
const biForm = reactive({ dashboardSlug: 'exec-deliverability', scheduleCron: '0 9 * * 1', embedTtlSeconds: 300 });
const pdfForm = reactive({ templateName: 'monthly-audit', brandTitle: '10MinuteREmail Report', pdfProfile: 'PDF/A-1b' });
const flagForm = reactive({ flagKey: 'edge-router-v2', rolloutPercentage: 50, defaultVariant: 'control' });
const brandedEmailForm = reactive({
  brandedDomain: 'mail.acme.com',
  fromAddress: 'alerts@mail.acme.com',
  toAddress: 'user@example.com',
  subject: 'Invoice Ready',
});
const scimForm = reactive({
  idpProtocol: 'oidc' as 'saml' | 'oidc',
  idpIssuer: 'https://idp.acme.com',
  scimExternalId: 'usr-1001',
  scimGroupsCsv: 'Security-Admin, Engineering',
});
const graphRagForm = reactive({
  corpusKey: 'inbox-threads-q4',
  entityLabel: 'Project Orion',
});
const voiceForm = reactive({
  locale: 'en-US',
  voiceProfile: 'neural-aria',
  codec: 'opus' as 'opus' | 'pcm_s16le',
});
const ocrForm = reactive({
  filename: 'receipt.pdf',
  mimeType: 'application/pdf',
  pageCount: 1,
  estimatedConfidence: 0.94,
});
const sovereignForm = reactive({
  releaseName: 'sovereign-eu-1',
  chartVersion: '2.4.0',
  airgapRegistry: 'registry.local/mail',
  replicas: 3,
});
const pluginForm = reactive({
  pluginSlug: 'spam-tagger',
  pluginVersion: '1.2.0',
  hookEvent: 'mail.received',
});
const i18nForm = reactive({
  locale: 'ar-SA',
  complianceRegion: 'GDPR_EU' as 'GDPR_EU' | 'DPDP_IN' | 'CCPA_US' | 'PDPA_SG' | 'GLOBAL',
  sampleMessage: 'Hello {name}',
});
const pwaForm = reactive({
  deviceId: 'ios-device-1',
  pushEndpointUrl: 'https://push.example.com/sub/123',
});
const agentForm = reactive({
  objective: 'Audit DKIM rotation across tenant domains',
  maxSteps: 4,
  toolsCsv: 'dns_lookup, dkim_rotate',
});
const geoForm = reactive({
  homeRegion: 'eu-central' as 'us-east' | 'us-west' | 'eu-central' | 'ap-south' | 'ap-northeast',
  residencyPolicy: 'EU_ONLY' as 'EU_ONLY' | 'IN_ONLY' | 'US_ONLY' | 'GLOBAL',
});
const federationForm = reactive({
  partnerOrgId: 'org-partner-1',
  partnerDomain: 'partner.example.com',
});
const webWorkspaceForm = reactive({
  workspaceSlug: 'acme-mail',
});
const desktopForm = reactive({
  osPlatform: 'macos' as 'macos' | 'windows' | 'linux',
  appVersion: '2.0.0',
  globalHotkey: 'Cmd+Shift+M',
});
const platformForm = reactive({
  platformCode: 'P8_AETHER' as 'P8_AETHER' | 'P1_MERIDIAN' | 'P3_KESTREL',
  sdkVersion: '1.0.0',
});
const billingForm = reactive({ planTier: 'pro', billingPeriod: '2026-12', meteredUnits: 12000 });
const ciSuiteForm = reactive({
  suiteName: 'prod-regression-gate',
  gitSha: '180d3e5',
  latencyBudgetMs: 120,
});

const client = computed(() =>
  createProdSuiteClient({
    fetchImpl: props.fetchImpl ?? globalThis.fetch,
  })
);

const activeTabMeta = computed<FeatureTabMeta>(() => {
  const found = FEATURE_TABS.find((tab) => tab.key === activeTab.value);
  return found ?? FEATURE_TABS[0];
});

const activeEndpoint = computed<string>(() => PROD_ALL_ENDPOINTS[activeTab.value]);

const sseOutputText = computed<string>(() => {
  if (sseFrames.value.length === 0) {
    return 'No SSE progress events received yet.';
  }
  return sseFrames.value.join('\n');
});

watch(
  () => props.initialTab,
  (nextTab) => {
    if (nextTab && FEATURE_TABS.some((item) => item.key === nextTab)) {
      selectTab(nextTab);
    }
  }
);

function getCredentials(): ProdAuthCredentials {
  return {
    mode: auth.mode,
    token: auth.token.trim(),
  };
}

function generateIdempotencyKey(feature: FeatureKey): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${feature}-${crypto.randomUUID()}`;
  }
  const randomSuffix = Math.random().toString(36).slice(2, 10);
  return `${feature}-${Date.now()}-${randomSuffix}`;
}

function isRecordObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isAsyncIterable(value: unknown): value is AsyncIterable<unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    Symbol.asyncIterator in value &&
    typeof (value as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === 'function'
  );
}

function readStringField(obj: Record<string, unknown>, keys: readonly string[]): string {
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === 'string' && value.trim().length > 0) {
      return value;
    }
  }
  return '';
}

function readNumberField(
  obj: Record<string, unknown>,
  keys: readonly string[],
  fallback: number
): number {
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === 'number' && Number.isFinite(value)) {
      return value;
    }
  }
  return fallback;
}

function normalizeTargetPool(raw: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^a-zA-Z0-9._:-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 128);
  return cleaned.length >= 2 ? cleaned : 'default-pool';
}

function toProdRecord(raw: unknown, index: number): ProdRecord {
  if (!isRecordObject(raw)) {
    return {
      id: `record-${index + 1}`,
      title: String(raw),
      detail: '—',
      status: 'active',
      version: 1,
      updatedAt: '—',
    };
  }

  const id =
    readStringField(raw, ['id', 'recordId', 'domainId', 'vaultId', 'configId']) ||
    `record-${index + 1}`;
  const title =
    readStringField(raw, [
      'domain',
      'subject',
      'label',
      'otpCode',
      'invoiceNumber',
      'name',
      'title',
      'flagKey',
      'corpusKey',
      'dashboardSlug',
      'workspaceSlug',
    ]) || id;
  const detail =
    readStringField(raw, [
      'targetPool',
      'targetRoute',
      'dkimSelector',
      'dmarcPolicy',
      'ciphertext',
      'rawMime',
      'rawText',
      'sender',
      'summary',
    ]) || '—';
  const status = readStringField(raw, ['status', 'state', 'verificationStatus']) || 'active';
  const version = readNumberField(raw, ['version', 'rev', 'revision'], 1);
  const updatedAt = readStringField(raw, ['updatedAt', 'createdAt', 'timestamp']) || '—';

  return {
    id,
    title,
    detail,
    status,
    version,
    updatedAt,
  };
}

function applyListResponse(response: unknown): void {
  let rawItems: unknown[] = [];
  let degradedFlag = false;
  let mode = 'primary';

  if (Array.isArray(response)) {
    rawItems = response;
  } else if (isRecordObject(response)) {
    if (Array.isArray(response.items)) {
      rawItems = response.items;
    } else if (Array.isArray(response.data)) {
      rawItems = response.data;
    } else if (Array.isArray(response.records)) {
      rawItems = response.records;
    }

    if (response.degraded === true) {
      degradedFlag = true;
    }
    if (typeof response.storageMode === 'string') {
      mode = response.storageMode;
    }

    if (isRecordObject(response.meta)) {
      if (response.meta.degraded === true) {
        degradedFlag = true;
      }
      if (typeof response.meta.storageMode === 'string') {
        mode = response.meta.storageMode;
      }
    }
  }

  storageMode.value = mode;
  isDegraded.value = degradedFlag || mode === 'local_fallback';
  items.value = rawItems.map((entry, index) => toProdRecord(entry, index));
  errorState.value = null;
  viewState.value = items.value.length > 0 ? 'healthy' : 'empty';
}

function captureError(err: unknown): void {
  if (err instanceof ProdApiError) {
    errorState.value = {
      status: err.status,
      code: err.code,
      message: err.message,
    };
  } else if (err instanceof Error) {
    errorState.value = {
      status: 0,
      code: 'CLIENT_ERROR',
      message: err.message,
    };
  } else {
    errorState.value = {
      status: 0,
      code: 'UNKNOWN_ERROR',
      message: 'An unexpected error occurred.',
    };
  }
  viewState.value = 'error';
}

function selectTab(key: FeatureKey): void {
  if (activeTab.value === key) {
    return;
  }
  activeTab.value = key;
  items.value = [];
  isDegraded.value = false;
  storageMode.value = 'primary';
  errorState.value = null;
  viewState.value = 'empty';
  sseFrames.value = [];
  editingRecord.value = null;
  editPatchError.value = '';
  subActionResult.value = '';
}

async function handleListApiKeys(): Promise<void> {
  apiKeyLoading.value = true;
  apiKeyResultText.value = '';
  try {
    const res = await client.value.listApiKeys(getCredentials());
    const rawKeys = Array.isArray(res.keys)
      ? res.keys
      : Array.isArray(res.items)
        ? res.items
        : [];
    apiKeys.value = rawKeys.map((entry, idx) => {
      const obj = isRecordObject(entry) ? entry : {};
      return {
        id: readStringField(obj, ['id', 'keyId']) || `key-${idx + 1}`,
        name: readStringField(obj, ['name', 'label']) || 'unnamed',
        role: readStringField(obj, ['role']) || 'viewer',
        prefix: readStringField(obj, ['prefix', 'keyPrefix']) || '—',
        createdAt: readStringField(obj, ['createdAt']) || '—',
      };
    });
    apiKeyResultText.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    apiKeyLoading.value = false;
  }
}

async function handleIssueApiKey(): Promise<void> {
  apiKeyLoading.value = true;
  apiKeyResultText.value = '';
  try {
    const res = await client.value.issueApiKey(getCredentials(), {
      name: apiKeyForm.name.trim() || 'prod-cli-key',
      role: apiKeyForm.role,
    });
    apiKeyResultText.value = JSON.stringify(res, null, 2);
    await handleListApiKeys();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    apiKeyLoading.value = false;
  }
}

async function handleRevokeApiKey(id: string): Promise<void> {
  apiKeyLoading.value = true;
  try {
    const res = await client.value.revokeApiKey(getCredentials(), id);
    apiKeyResultText.value = JSON.stringify(res, null, 2);
    await handleListApiKeys();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    apiKeyLoading.value = false;
  }
}

async function loadActiveFeature(): Promise<void> {
  viewState.value = 'loading';
  errorState.value = null;
  const creds = getCredentials();

  try {
    let response: unknown;
    switch (activeTab.value) {
      case 'domains': response = await client.value.listDomains(creds); break;
      case 'mimeParser': {
        const generation = ++mimeListGeneration;
        try {
          const data = await client.value.listMimeJobs(creds);
          if (generation === mimeListGeneration) applyMimeJobs(data);
        } catch (err: unknown) {
          if (generation === mimeListGeneration) captureError(err);
        }
        return;
      }
      case 'otpExtract': response = await client.value.listOtpExtractions(creds); break;
      case 'e2eeVault': response = await client.value.listVaultItems(creds); break;
      case 'dnsAuth': response = await client.value.listDnsPolicies(creds); break;
      case 'phishingSandbox': response = await client.value.listPhishingScans(creds); break;
      case 'transactionalBatch': response = await client.value.listTransactionalBatches(creds); break;
      case 'jmapBridge': response = await client.value.listJmapSessions(creds); break;
      case 'rebacIsolation': response = await client.value.listRebacTuples(creds); break;
      case 'aiRouterDlp': response = await client.value.listAiRoutes(creds); break;
      case 'telemetryHook': response = await client.value.listTelemetryWindows(creds); break;
      case 'mcpContract': response = await client.value.listMcpInvocations(creds); break;
      case 'cloudeventsBridge': response = await client.value.listCloudEvents(creds); break;
      case 'hybridSearch': response = await client.value.listSearchCheckpoints(creds); break;
      case 'ciQualitySuite': response = await client.value.listCiSnapshots(creds); break;
      case 'sdkV1Grants': response = await client.value.listSdkGrants(creds); break;
      case 'storagePartitions': response = await client.value.listStoragePartitions(creds); break;
      case 'sensitiveVault': response = await client.value.listSensitiveVaultEntries(creds); break;
      case 'onboardingImporter': response = await client.value.listOnboardingProgress(creds); break;
      case 'billingMetering': response = await client.value.listBillingEntitlements(creds); break;
      case 'edgePerf': response = await client.value.listPerfBenchmarks(creds); break;
      case 'crdtSnapshots': response = await client.value.listCrdtSnapshots(creds); break;
      case 'biReportSchedules': response = await client.value.listReportSchedules(creds); break;
      case 'pdfExports': response = await client.value.listPdfExports(creds); break;
      case 'featureFlags': response = await client.value.listFeatureFlags(creds); break;
      case 'brandedEmails': response = await client.value.listBrandedEmails(creds); break;
      case 'enterpriseScim': response = await client.value.listScimSyncs(creds); break;
      case 'graphRag': response = await client.value.listGraphIndexes(creds); break;
      case 'voiceSessions': response = await client.value.listVoiceSessions(creds); break;
      case 'ocrJobs': response = await client.value.listOcrJobs(creds); break;
      case 'sovereignDeploy': response = await client.value.listSovereignReleases(creds); break;
      case 'pluginRuntime': response = await client.value.listInstalledPlugins(creds); break;
      case 'i18nBundles': response = await client.value.listI18nBundles(creds); break;
      case 'pwaSync': response = await client.value.listPwaSyncCursors(creds); break;
      case 'autonomousAgent': response = await client.value.listAgentRuns(creds); break;
      case 'geoReplication': response = await client.value.listRegionalShards(creds); break;
      case 'federationLinks': response = await client.value.listFederationLinks(creds); break;
      case 'standaloneWeb': response = await client.value.listWebWorkspaces(creds); break;
      case 'desktopClients': response = await client.value.listDesktopClients(creds); break;
      case 'platformIntegration': response = await client.value.listPlatformIntegrations(creds); break;
      case 'dualEdge': response = await client.value.listDualEdgeRoutes(creds); break;
      case 'reverseAlias': response = await client.value.listReverseAliases(creds); break;
      case 'breachRadar': response = await client.value.listBreachAlerts(creds); break;
      case 'otpMagicLink': response = await client.value.listOtpMagicLinks(creds); break;
      case 'ciEphemeralInbox': response = await client.value.listCiEphemeralInboxes(creds); break;
      case 'emailQaLinter': response = await client.value.listEmailLintReports(creds); break;
      case 'dmarcForensicHub': response = await client.value.listDmarcReports(creds); break;
      case 'dkimRotation': response = await client.value.listDkimRotations(creds); break;
      case 'trackerProxy': response = await client.value.listTrackerPolicies(creds); break;
      case 'pgpMlsRelay': response = await client.value.listPgpMlsRelays(creds); break;
      case 'agentInboxes': response = await client.value.listAgentInboxes(creds); break;
      case 'transactionalStreams': response = await client.value.listTransactionalStreams(creds); break;
      case 'bimiMtasts': response = await client.value.listBimiMtastsChecks(creds); break;
      case 'mimeWebhooks': response = await client.value.listMimeWebhooks(creds); break;
      case 'becQuarantine': response = await client.value.listBecQuarantines(creds); break;
      case 'attachmentCdr': response = await client.value.listAttachmentCdrJobs(creds); break;
      case 'smartAliases': response = await client.value.listSmartAliases(creds); break;
      case 'burnAliases': response = await client.value.listBurnAliases(creds); break;
      case 'ipWarmup': response = await client.value.listIpWarmups(creds); break;
      case 'emailApiShim': response = await client.value.listEmailApiDispatches(creds); break;
      case 'statelessRelays': response = await client.value.listStatelessRelays(creds); break;
      case 'presendGates': response = await client.value.listPresendGates(creds); break;
      case 'bounceSuppressions': response = await client.value.listBounceSuppressions(creds); break;
      case 'domainOnboarding': response = await client.value.listDomainOnboardings(creds); break;
      case 'virtualSmtp': response = await client.value.listVirtualSmtpBoxes(creds); break;
      case 'autoAliases': response = await client.value.listAutoAliases(creds); break;
      case 's3Streamer': response = await client.value.listS3Streams(creds); break;
      case 'seedMonitors': response = await client.value.listSeedMonitors(creds); break;
      case 'sovereignPins': response = await client.value.listSovereignPins(creds); break;
      case 'newsletterDigests': response = await client.value.listNewsletterDigests(creds); break;
      case 'arcSeals': response = await client.value.listArcSeals(creds); break;
      case 'oneClickUnsub': response = await client.value.listOneClickUnsubs(creds); break;
      case 'webhookFanout': response = await client.value.listWebhookFanouts(creds); break;
      case 'promptFirewall': response = await client.value.listPromptInspections(creds); break;
      case 'wormArchives': response = await client.value.listWormArchives(creds); break;
      case 'abuseBreakers': response = await client.value.listAbuseBreakers(creds); break;
      case 'mcpInboxes': response = await client.value.listMcpInboxes(creds); break;
      case 'edgeMxRouter': response = await client.value.listEdgeMxRoutes(creds); break;
      case 'openWeightModels': response = await client.value.listOpenWeightModels(creds); break;
      case 'nlExecutions': response = await client.value.listNlExecutions(creds); break;
    }
    applyListResponse(response);
  } catch (err: unknown) {
    captureError(err);
  }
}

function applyMimeJobs(response: unknown): void {
  if (!isRecordObject(response) || !Array.isArray(response.jobs)) {
    if (isRecordObject(response) && Array.isArray(response.items)) {
      mimeJobs.value = [];
      mimeUsage.value = 0;
      applyListResponse(response);
      return;
    }
    throw new Error('Invalid MIME jobs response');
  }
  const rows: MimeJobRow[] = [];
  for (const job of response.jobs) {
    if (!isRecordObject(job) || typeof job.id !== 'string' || typeof job.subject !== 'string' ||
        typeof job.sender !== 'string' || typeof job.partCount !== 'number' ||
        typeof job.attachmentCount !== 'number' || typeof job.version !== 'number' ||
        (job.status !== 'completed' && job.status !== 'archived' && job.status !== 'quarantined')) {
      throw new Error('Invalid MIME job record');
    }
    rows.push({
      id: job.id, subject: job.subject, sender: job.sender, partCount: job.partCount,
      attachmentCount: job.attachmentCount, version: job.version, status: job.status,
      smimeVerified: isRecordObject(job.smime) && job.smime.verified === true,
    });
  }
  mimeJobs.value = rows;
  const usage = response.usage;
  mimeUsage.value = isRecordObject(usage) && typeof usage.totalParsedMessages === 'number'
    ? usage.totalParsedMessages : 0;
  applyListResponse({ ...response, items: rows });
}

async function archiveMimeJob(job: { id: string; expectedVersion: number }): Promise<void> {
  if (actionInFlight.value) return;
  actionInFlight.value = true;
  try {
    await client.value.updateMimeJob(getCredentials(), job.id, {
      status: 'archived', expectedVersion: job.expectedVersion,
    });
    await loadActiveFeature();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

function deleteMimePanelJob(id: string): void {
  const record = items.value.find((item) => item.id === id);
  if (record && !actionInFlight.value) void handleDelete(record);
}

async function handleCreate(): Promise<void> {
  actionInFlight.value = true;
  errorState.value = null;
  const creds = getCredentials();
  const idempotencyKey = generateIdempotencyKey(activeTab.value);
  lastIdempotencyKey.value = idempotencyKey;

  try {
    switch (activeTab.value) {
      case 'domains':
        await client.value.createDomain(
          creds,
          {
            domain: domainForm.domain.trim(),
            direction: domainForm.direction,
            targetPool: normalizeTargetPool(domainForm.targetRoute),
            dagRules: {
              nodes: [
                { id: 'ingress-1', type: 'ingress', label: 'Ingress' },
                { id: 'dispatch-1', type: 'pool_dispatch', label: 'Target Pool' },
              ],
              edges: [
                { from: 'ingress-1', to: 'dispatch-1', priority: 1 },
              ],
            },
          },
          idempotencyKey
        );
        domainForm.domain = '';
        domainForm.targetRoute = '';
        break;
      case 'mimeParser':
        await client.value.parseMime(
          creds,
          { rawMime: mimeForm.rawMime },
          idempotencyKey
        );
        mimeForm.rawMime = '';
        break;
      case 'otpExtract':
        await client.value.extractOtp(
          creds,
          { sender: otpForm.sender.trim(), rawText: otpForm.rawText },
          idempotencyKey
        );
        otpForm.sender = '';
        otpForm.rawText = '';
        break;
      case 'e2eeVault':
        await client.value.sealVaultItem(
          creds,
          { label: vaultForm.label.trim(), ciphertext: vaultForm.ciphertext },
          idempotencyKey
        );
        vaultForm.label = '';
        vaultForm.ciphertext = '';
        break;
      case 'dnsAuth':
        await client.value.createDnsPolicy(
          creds,
          { domain: dnsForm.domain.trim(), dkimSelector: dnsForm.dkimSelector.trim(), dmarcPolicy: dnsForm.dmarcPolicy },
          idempotencyKey
        );
        dnsForm.domain = '';
        dnsForm.dkimSelector = 'default';
        dnsForm.dmarcPolicy = 'quarantine';
        break;
      case 'phishingSandbox':
        await client.value.createPhishingScan(
          creds,
          { senderEmail: phishingForm.senderEmail.trim(), subject: phishingForm.subject.trim(), bodyText: phishingForm.bodyText },
          idempotencyKey
        );
        phishingForm.senderEmail = '';
        phishingForm.subject = '';
        phishingForm.bodyText = '';
        break;
      case 'transactionalBatch':
        await client.value.createTransactionalBatch(
          creds,
          {
            templateName: batchForm.templateName.trim(),
            subjectTemplate: batchForm.subjectTemplate,
            htmlTemplate: batchForm.htmlTemplate,
            recipients: [{ email: batchForm.recipientEmail.trim(), variables: { name: 'User' } }],
          },
          idempotencyKey
        );
        batchForm.templateName = '';
        batchForm.recipientEmail = '';
        break;
      case 'jmapBridge':
        await client.value.createJmapSession(
          creds,
          {
            protocol: jmapForm.protocol,
            accountId: jmapForm.accountId.trim(),
            capabilities: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'],
            cpuQuotaMs: Number(jmapForm.cpuQuotaMs) || 50,
          },
          idempotencyKey
        );
        jmapForm.accountId = '';
        break;
      case 'rebacIsolation':
        await client.value.createRebacTuple(
          creds,
          {
            objectType: rebacForm.objectType.trim(),
            objectId: rebacForm.objectId.trim(),
            relation: rebacForm.relation,
            subjectType: 'user',
            subjectId: rebacForm.subjectId.trim(),
            effect: 'allow',
          },
          idempotencyKey
        );
        rebacForm.objectId = '';
        rebacForm.subjectId = '';
        break;
      case 'aiRouterDlp':
        await client.value.createAiRoute(
          creds,
          { taskType: aiRouterForm.taskType, routingPolicy: aiRouterForm.routingPolicy, prompt: aiRouterForm.prompt },
          idempotencyKey
        );
        aiRouterForm.prompt = '';
        break;
      case 'telemetryHook':
        await client.value.ingestTelemetryWindow(
          creds,
          {
            serviceName: telemetryForm.serviceName.trim(),
            traceId: telemetryForm.traceId.trim(),
            spanName: telemetryForm.spanName.trim(),
            latencyMs: Number(telemetryForm.latencyMs) || 10,
          },
          idempotencyKey
        );
        telemetryForm.traceId = '';
        break;
      case 'mcpContract':
        await client.value.invokeMcpTool(
          creds,
          { toolName: mcpForm.toolName, grantedScopes: [mcpForm.grantedScope], arguments: { limit: 10 } },
          idempotencyKey
        );
        break;
      case 'cloudeventsBridge':
        await client.value.enqueueCloudEvent(
          creds,
          {
            eventType: cloudEventForm.eventType.trim(),
            eventSource: '/prod-suite',
            subject: cloudEventForm.subject.trim(),
            targetWebhookUrl: cloudEventForm.targetWebhookUrl.trim(),
            payload: { triggeredFrom: 'control-plane' },
          },
          idempotencyKey
        );
        break;
      case 'hybridSearch':
        await client.value.indexSearchDocument(
          creds,
          {
            indexName: searchForm.indexName.trim(),
            documentId: searchForm.documentId.trim(),
            title: searchForm.title.trim(),
            bodyText: searchForm.bodyText,
            vector: [0.5, 0.5, 0.5, 0.5],
          },
          idempotencyKey
        );
        searchForm.documentId = '';
        searchForm.title = '';
        searchForm.bodyText = '';
        break;
      case 'ciQualitySuite':
        await client.value.createCiSnapshot(
          creds,
          {
            suiteName: ciSuiteForm.suiteName.trim(),
            gitSha: ciSuiteForm.gitSha.trim(),
            baselineSchema: [{ name: 'id', type: 'string', required: true }],
            candidateSchema: [{ name: 'id', type: 'string', required: true }],
            idorFuzzCases: [{ caseId: 'ui-1', callerTenantId: 't1', targetTenantId: 't2', observedStatus: 403 }],
            latencySamplesMs: [12, 18, 25],
            latencyBudgetMs: Number(ciSuiteForm.latencyBudgetMs) || 120,
          },
          idempotencyKey
        );
        break;
      case 'sdkV1Grants':
        await client.value.createSdkGrant(
          creds,
          {
            grantName: sdkGrantForm.grantName.trim(),
            sdkTarget: sdkGrantForm.sdkTarget,
            scopes: sdkGrantForm.scopesCsv.split(',').map((s) => s.trim()).filter(Boolean),
          },
          idempotencyKey
        );
        break;
      case 'storagePartitions':
        await client.value.createStoragePartition(
          creds,
          {
            timeWindowStart: storagePartForm.timeWindowStart.trim(),
            timeWindowEnd: storagePartForm.timeWindowEnd.trim(),
            storageTier: storagePartForm.storageTier,
            retentionDays: Number(storagePartForm.retentionDays) || 30,
          },
          idempotencyKey
        );
        break;
      case 'sensitiveVault':
        await client.value.sealSensitiveVaultEntry(
          creds,
          {
            vaultLabel: sensitiveVaultForm.vaultLabel.trim(),
            plaintextSecret: sensitiveVaultForm.plaintextSecret,
            sensitivityTier: sensitiveVaultForm.sensitivityTier,
          },
          idempotencyKey
        );
        sensitiveVaultForm.plaintextSecret = '';
        break;
      case 'onboardingImporter':
        await client.value.createOnboardingProgress(
          creds,
          {
            workspaceName: onboardingForm.workspaceName.trim(),
            templateId: onboardingForm.templateId,
            rawImportText: onboardingForm.rawImportText,
            importFormat: 'csv',
          },
          idempotencyKey
        );
        break;
      case 'billingMetering':
        await client.value.createBillingEntitlement(
          creds,
          { planTier: billingForm.planTier, billingPeriod: billingForm.billingPeriod.trim(), meteredUnits: Number(billingForm.meteredUnits) || 0 },
          idempotencyKey
        );
        break;
      case 'edgePerf':
        await client.value.createPerfBenchmark(
          creds,
          {
            routePattern: edgePerfForm.routePattern.trim(),
            cacheStrategy: edgePerfForm.cacheStrategy,
            baselineP95Ms: Number(edgePerfForm.baselineP95Ms) || 200,
            optimizedP95Ms: Number(edgePerfForm.optimizedP95Ms) || 80,
          },
          idempotencyKey
        );
        break;
      case 'crdtSnapshots':
        await client.value.createCrdtSnapshot(
          creds,
          { documentKey: crdtForm.documentKey.trim(), stateVector: { editor1: 1 }, snapshotPayload: { subject: crdtForm.subject.trim() } },
          idempotencyKey
        );
        break;
      case 'biReportSchedules':
        await client.value.createReportSchedule(
          creds,
          {
            dashboardSlug: biForm.dashboardSlug.trim(),
            scheduleCron: biForm.scheduleCron.trim(),
            embedTtlSeconds: Number(biForm.embedTtlSeconds) || 300,
            allowedFilters: ['region'],
          },
          idempotencyKey
        );
        break;
      case 'pdfExports':
        await client.value.createPdfExport(
          creds,
          {
            templateName: pdfForm.templateName.trim(),
            brandTitle: pdfForm.brandTitle.trim(),
            pdfProfile: pdfForm.pdfProfile,
            sections: [{ heading: 'Overview', body: 'Deterministic branded PDF export' }],
          },
          idempotencyKey
        );
        break;
      case 'featureFlags':
        await client.value.createFeatureFlag(
          creds,
          {
            flagKey: flagForm.flagKey.trim(),
            rolloutPercentage: Number(flagForm.rolloutPercentage) || 0,
            variants: [{ key: 'control', weight: 50 }, { key: 'treatment', weight: 50 }],
            defaultVariant: flagForm.defaultVariant.trim() || 'control',
          },
          idempotencyKey
        );
        break;
      case 'brandedEmails':
        await client.value.createBrandedEmail(
          creds,
          {
            brandedDomain: brandedEmailForm.brandedDomain.trim(),
            fromAddress: brandedEmailForm.fromAddress.trim(),
            toAddress: brandedEmailForm.toAddress.trim(),
            subject: brandedEmailForm.subject.trim(),
            mtaStsMode: 'enforce',
          },
          idempotencyKey
        );
        break;
      case 'enterpriseScim':
        await client.value.createScimSync(
          creds,
          {
            idpProtocol: scimForm.idpProtocol,
            idpIssuer: scimForm.idpIssuer.trim(),
            scimExternalId: scimForm.scimExternalId.trim(),
            scimGroups: scimForm.scimGroupsCsv.split(',').map((g) => g.trim()).filter(Boolean),
          },
          idempotencyKey
        );
        break;
      case 'graphRag':
        await client.value.createGraphIndex(
          creds,
          {
            corpusKey: graphRagForm.corpusKey.trim(),
            entities: [
              { id: 'e1', label: graphRagForm.entityLabel.trim() || 'Project', type: 'project' },
              { id: 'e2', label: 'Owner', type: 'person' },
            ],
            edges: [{ source: 'e1', target: 'e2', relation: 'owned_by', weight: 1.0 }],
          },
          idempotencyKey
        );
        break;
      case 'voiceSessions':
        await client.value.createVoiceSession(
          creds,
          {
            locale: voiceForm.locale.trim(),
            voiceProfile: voiceForm.voiceProfile.trim(),
            codec: voiceForm.codec,
            sampleRateHz: 24000,
            frameEnergies: [0.05, 0.78, 0.82, 0.08],
            vadThreshold: 0.5,
          },
          idempotencyKey
        );
        break;
      case 'ocrJobs':
        await client.value.createOcrJob(
          creds,
          {
            filename: ocrForm.filename.trim(),
            mimeType: ocrForm.mimeType.trim(),
            pageCount: Number(ocrForm.pageCount) || 1,
            rawTextLines: ['Item | Qty', 'Widget | 1'],
            estimatedConfidence: Number(ocrForm.estimatedConfidence) || 0.9,
          },
          idempotencyKey
        );
        break;
      case 'sovereignDeploy':
        await client.value.createSovereignRelease(
          creds,
          {
            releaseName: sovereignForm.releaseName.trim(),
            chartVersion: sovereignForm.chartVersion.trim(),
            airgapRegistry: sovereignForm.airgapRegistry.trim(),
            replicas: Number(sovereignForm.replicas) || 3,
          },
          idempotencyKey
        );
        break;
      case 'pluginRuntime':
        await client.value.createInstalledPlugin(
          creds,
          {
            pluginSlug: pluginForm.pluginSlug.trim(),
            pluginVersion: pluginForm.pluginVersion.trim(),
            hookEvent: pluginForm.hookEvent.trim(),
            capabilities: ['mail:read', 'mail:tag'],
          },
          idempotencyKey
        );
        break;
      case 'i18nBundles':
        await client.value.createI18nBundle(
          creds,
          {
            locale: i18nForm.locale.trim(),
            complianceRegion: i18nForm.complianceRegion,
            messages: { greeting: i18nForm.sampleMessage.trim() || 'Hello {name}' },
          },
          idempotencyKey
        );
        break;
      case 'pwaSync':
        await client.value.createPwaSyncCursor(
          creds,
          {
            deviceId: pwaForm.deviceId.trim(),
            pendingMutations: [{ mutationId: 'm1', op: 'mark_read', targetId: 'msg-1', clientTs: Date.now() }],
            pushEndpointUrl: pwaForm.pushEndpointUrl.trim(),
          },
          idempotencyKey
        );
        break;
      case 'autonomousAgent':
        await client.value.createAgentRun(
          creds,
          {
            objective: agentForm.objective.trim(),
            maxSteps: Number(agentForm.maxSteps) || 4,
            allowedTools: agentForm.toolsCsv.split(',').map((t) => t.trim()).filter(Boolean),
          },
          idempotencyKey
        );
        break;
      case 'geoReplication':
        await client.value.createRegionalShard(
          creds,
          { homeRegion: geoForm.homeRegion, replicaRegions: [geoForm.homeRegion], residencyPolicy: geoForm.residencyPolicy },
          idempotencyKey
        );
        break;
      case 'federationLinks':
        await client.value.createFederationLink(
          creds,
          {
            partnerOrgId: federationForm.partnerOrgId.trim(),
            partnerDomain: federationForm.partnerDomain.trim(),
            requestedCapabilities: ['mailbox:share', 'audit:attest'],
          },
          idempotencyKey
        );
        break;
      case 'standaloneWeb':
        await client.value.createWebWorkspace(
          creds,
          { workspaceSlug: webWorkspaceForm.workspaceSlug.trim(), enabledRoutes: ['/inbox', '/aliases', '/domains', '/rules'] },
          idempotencyKey
        );
        break;
      case 'desktopClients':
        await client.value.createDesktopClient(
          creds,
          { osPlatform: desktopForm.osPlatform, appVersion: desktopForm.appVersion.trim(), globalHotkey: desktopForm.globalHotkey.trim() },
          idempotencyKey
        );
        break;
      case 'platformIntegration':
        await client.value.createPlatformIntegration(
          creds,
          {
            platformCode: platformForm.platformCode,
            sdkVersion: platformForm.sdkVersion.trim(),
            participatingRepos: ['R25', 'R28', 'R32'],
            wiredCapabilities: ['R25-F01', 'R25-F39'],
          },
          idempotencyKey
        );
        break;
      case 'dualEdge':
        await client.value.createDualEdgeRoute(creds, {
          idempotencyKey,
          routeName: 'global-primary-mx',
          primaryEdge: 'cf_worker',
          fallbackSmtpHost: 'mx-rust.10minuteremail.local',
          maxLatencyMs: 40,
        }, idempotencyKey);
        break;
      case 'reverseAlias':
        await client.value.createReverseAlias(creds, {
          idempotencyKey,
          aliasAddress: 'shop@alias.10minuteremail.local',
          targetRecipient: 'support@merchant.example.com',
        }, idempotencyKey);
        break;
      case 'breachRadar':
        await client.value.createBreachAlert(creds, {
          idempotencyKey,
          aliasAddress: 'acme@alias.10minuteremail.local',
          boundDomain: 'acme.com',
          observedSenderDomain: 'acme.com',
        }, idempotencyKey);
        break;
      case 'otpMagicLink':
        await client.value.createOtpMagicLink(creds, {
          idempotencyKey,
          mailboxAddress: 'qa@inbox.10minuteremail.local',
          rawText: 'Your verification code is 482913. https://app.example.com/auth/verify?token=demo',
        }, idempotencyKey);
        break;
      case 'ciEphemeralInbox':
        await client.value.createCiEphemeralInbox(creds, {
          idempotencyKey,
          runId: 'ci-run-001',
          framework: 'playwright',
          filterSubject: 'Verify',
        }, idempotencyKey);
        break;
      case 'emailQaLinter':
        await client.value.createEmailLintReport(creds, {
          idempotencyKey,
          templateName: 'welcome-template',
          htmlSource: '<html lang="en"><head><meta name="color-scheme" content="light dark"></head><body><img src="logo.png" alt="Logo"/></body></html>',
        }, idempotencyKey);
        break;
      case 'dmarcForensicHub':
        await client.value.createDmarcReport(creds, {
          idempotencyKey,
          domain: 'acme.example.com',
          reportType: 'rua',
          reporterOrg: 'google.com',
          rawXml: '<feedback><record><row><count>5</count><policy_evaluated><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record></feedback>',
        }, idempotencyKey);
        break;
      case 'dkimRotation':
        await client.value.createDkimRotation(creds, {
          idempotencyKey,
          domain: 'mail.example.com',
          activeSelector: 's2026q4',
          algorithm: 'ed25519',
        }, idempotencyKey);
        break;
      case 'trackerProxy':
        await client.value.createTrackerPolicy(creds, {
          idempotencyKey,
          policyName: 'strict-privacy',
        }, idempotencyKey);
        break;
      case 'pgpMlsRelay':
        await client.value.createPgpMlsRelay(creds, {
          idempotencyKey,
          mailboxAddress: 'zk@vault.10minuteremail.local',
          protocol: 'openmls',
          publicKeyArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A',
        }, idempotencyKey);
        break;
      case 'agentInboxes':
        await client.value.createAgentInbox(creds, {
          idempotencyKey,
          agentName: 'triage-agent',
          allowedRecipients: ['@10minuteremail.local'],
          hourlyOutboundCap: 20,
        }, idempotencyKey);
        break;
      case 'transactionalStreams':
        await client.value.createTransactionalStream(creds, {
          idempotencyKey,
          streamName: 'otp-priority-pool',
          poolClass: 'otp_priority',
        }, idempotencyKey);
        break;
      case 'bimiMtasts':
        await client.value.createBimiMtastsCheck(creds, {
          idempotencyKey,
          domain: 'brand.example.com',
          mtaStsPolicyText: 'version: STSv1\nmode: enforce\nmx: mx.brand.example.com\nmax_age: 604800',
          vmcDaysUntilExpiry: 90,
        }, idempotencyKey);
        break;
      case 'mimeWebhooks':
        await client.value.createMimeWebhook(creds, {
          idempotencyKey,
          routeName: 'inbound-crm-hook',
          targetUrl: 'https://hooks.example.com/mime',
        }, idempotencyKey);
        break;
      case 'becQuarantine':
        await client.value.createBecQuarantine(creds, {
          idempotencyKey,
          senderDomain: 'mail.acme.com',
          protectedBrandDomain: 'acme.com',
          subjectHint: 'Quarterly report',
        }, idempotencyKey);
        break;
      case 'attachmentCdr':
        await client.value.createAttachmentCdrJob(creds, {
          idempotencyKey,
          fileName: 'statement.pdf',
          mimeType: 'application/pdf',
          payloadSample: '%PDF-1.7 clean document',
        }, idempotencyKey);
        break;
      case 'smartAliases':
        await client.value.createSmartAlias(creds, {
          idempotencyKey,
          ruleName: 'billing-route',
          matchPattern: '^billing-[0-9]+@acme\.com$',
          destination: 'finance@acme.com',
        }, idempotencyKey);
        break;
      case 'burnAliases':
        await client.value.createBurnAlias(creds, {
          idempotencyKey,
          aliasPrefix: 'otp',
          ttlSeconds: 600,
          maxMessages: 1,
        }, idempotencyKey);
        break;
      case 'ipWarmup':
        await client.value.createIpWarmup(creds, {
          idempotencyKey,
          dedicatedIp: '198.51.100.10',
          targetDailyVolume: 50000,
        }, idempotencyKey);
        break;
      case 'emailApiShim':
        await client.value.createEmailApiDispatch(creds, {
          idempotencyKey,
          from: 'hello@acme.example.com',
          to: ['user@example.com'],
          subject: 'Drop-in API test',
        }, idempotencyKey);
        break;
      case 'statelessRelays':
        await client.value.createStatelessRelay(creds, {
          idempotencyKey,
          relayName: 'zero-storage-relay',
          upstreamMxHost: 'mx.upstream.example.com',
        }, idempotencyKey);
        break;
      case 'presendGates':
        await client.value.createPresendGate(creds, {
          idempotencyKey,
          templateName: 'onboarding-welcome',
          subject: 'Welcome to 10 Minute REmail',
          bodyText: 'Hello! Unsubscribe anytime.',
          senderDomain: 'acme.example.com',
        }, idempotencyKey);
        break;
      case 'bounceSuppressions':
        await client.value.createBounceSuppression(creds, {
          idempotencyKey,
          recipientEmail: 'bounced@example.com',
          bounceClass: 'hard',
        }, idempotencyKey);
        break;
      case 'domainOnboarding':
        await client.value.createDomainOnboarding(creds, {
          idempotencyKey,
          customerDomain: 'mail.customer.example.com',
        }, idempotencyKey);
        break;
      case 'virtualSmtp':
        await client.value.createVirtualSmtpBox(creds, {
          idempotencyKey,
          boxName: 'local-dev-smtp',
          smtpPort: 1025,
        }, idempotencyKey);
        break;
      case 'autoAliases':
        await client.value.createAutoAlias(creds, {
          idempotencyKey,
          siteDomain: 'shop.example.com',
          client: '1password',
        }, idempotencyKey);
        break;
      case 's3Streamer':
        await client.value.createS3Stream(creds, {
          idempotencyKey,
          fileName: 'invoice.pdf',
          mimeType: 'application/pdf',
          sizeBytes: 26214400,
          s3Bucket: 'tenant-attachments-sse',
        }, idempotencyKey);
        break;
      case 'seedMonitors':
        await client.value.createSeedMonitor(creds, {
          idempotencyKey,
          campaignName: 'spring-launch',
          senderDomain: 'mail.acme.example.com',
        }, idempotencyKey);
        break;
      case 'sovereignPins':
        await client.value.createSovereignPin(creds, {
          idempotencyKey,
          domainName: 'in.acme.example.com',
          region: 'IN',
          webhookUrl: 'https://in.acme.example.com/webhooks/mail',
        }, idempotencyKey);
        break;
      case 'newsletterDigests':
        await client.value.createNewsletterDigest(creds, {
          idempotencyKey,
          digestTitle: 'Daily Newsletter Roll-Up',
          sourceAlias: 'news@acme.example.com',
          items: ['Issue #1', 'Issue #2', 'Issue #3', 'Issue #4', 'Issue #5'],
        }, idempotencyKey);
        break;
      case 'arcSeals':
        await client.value.createArcSeal(creds, { idempotencyKey, messageId: `<${idempotencyKey}@relay.local>`, arcDomain: 'mx.acme.example.com' }, idempotencyKey);
        break;
      case 'oneClickUnsub':
        await client.value.createOneClickUnsub(creds, { idempotencyKey, aliasAddress: `alias-${idempotencyKey.slice(-6)}@10min.local`, listUnsubscribeUrl: 'https://list.example.com/one-click' }, idempotencyKey);
        break;
      case 'webhookFanout':
        await client.value.createWebhookFanout(creds, { idempotencyKey, targetUrl: 'https://hooks.example.com/inbound', payloadJson: JSON.stringify({ event: 'inbound' }) }, idempotencyKey);
        break;
      case 'promptFirewall':
        await client.value.createPromptInspection(creds, { idempotencyKey, messageId: `<${idempotencyKey}@agent.local>`, rawHtmlOrText: 'Hello agent' }, idempotencyKey);
        break;
      case 'wormArchives':
        await client.value.createWormArchive(creds, { idempotencyKey, messageId: `<${idempotencyKey}@finra.local>`, s3Bucket: 'finra-worm-archive', objectLockMode: 'GOVERNANCE', rawPayloadDigest: `sha256-${idempotencyKey}` }, idempotencyKey);
        break;
      case 'abuseBreakers':
        await client.value.createAbuseBreaker(creds, { idempotencyKey, apiKeyFingerprint: `fp_${idempotencyKey.slice(-8)}`, messagesPerMin: 45 }, idempotencyKey);
        break;
      case 'mcpInboxes':
        await client.value.createMcpInbox(creds, { idempotencyKey, agentId: 'kestrel-ui', toolName: 'read_otp', inboundBody: 'Code 123456' }, idempotencyKey);
        break;
      case 'edgeMxRouter':
        await client.value.createEdgeMxRoute(creds, { idempotencyKey, region: 'US-EAST', dkimKeyId: 'dkim-tenant-1', primaryHealthScore: 99 }, idempotencyKey);
        break;
      case 'openWeightModels':
        await client.value.createOpenWeightModel(creds, { idempotencyKey, modelId: 'Qwen3.5-0.8B', weightLicense: 'Apache-2.0', comboTier: 'budget_edge' }, idempotencyKey);
        break;
      case 'nlExecutions':
        await client.value.createNlExecution(creds, { idempotencyKey, promptSummary: 'Mint 10 test inboxes and extract OTPs' }, idempotencyKey);
        break;
    }

    await loadActiveFeature();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

function getDefaultPatchPayload(record: ProdRecord): Record<string, unknown> {
  const expectedVersion = record.version;
  switch (activeTab.value) {
    case 'domains': return { expectedVersion, status: record.status === 'active' ? 'verified' : 'active' };
    case 'mimeParser': return { expectedVersion, status: 'verified' };
    case 'otpExtract': return { expectedVersion, status: 'confirmed' };
    case 'e2eeVault': return { expectedVersion, label: `${record.title} (v${expectedVersion + 1})` };
    case 'dnsAuth': return { expectedVersion, dmarcPolicy: 'reject' };
    case 'phishingSandbox': return { expectedVersion, verdict: 'quarantine' };
    case 'transactionalBatch': return { expectedVersion, status: 'dispatched' };
    case 'jmapBridge': return { expectedVersion, status: 'draining' };
    case 'rebacIsolation': return { expectedVersion, status: 'revoked' };
    case 'aiRouterDlp': return { expectedVersion, status: 'archived' };
    case 'telemetryHook': return { expectedVersion, status: 'acknowledged' };
    case 'mcpContract': return { expectedVersion, approvalState: 'approved' };
    case 'cloudeventsBridge': return { expectedVersion, deliveryState: 'delivered' };
    case 'hybridSearch': return { expectedVersion, syncState: 'indexed' };
    case 'ciQualitySuite': return { expectedVersion, status: 'archived' };
    case 'sdkV1Grants': return { expectedVersion, status: 'rotated' };
    case 'storagePartitions': return { expectedVersion, status: 'backed_up' };
    case 'sensitiveVault': return { expectedVersion, vaultState: 'quarantined' };
    case 'onboardingImporter': return { expectedVersion, stage: 'completed' };
    case 'billingMetering': return { expectedVersion, addMeteredUnits: 1000 };
    case 'edgePerf': return { expectedVersion, ttlSeconds: 180 };
    case 'crdtSnapshots': return { expectedVersion, deltaStateVector: { editor1: expectedVersion + 1 } };
    case 'biReportSchedules': return { expectedVersion, status: 'paused' };
    case 'pdfExports': return { expectedVersion, status: 'archived' };
    case 'featureFlags': return { expectedVersion, rolloutPercentage: 100 };
    case 'brandedEmails': return { expectedVersion, status: 'dispatched' };
    case 'enterpriseScim': return { expectedVersion, status: 'suspended' };
    case 'graphRag': return { expectedVersion, status: 'stale' };
    case 'voiceSessions': return { expectedVersion, status: 'completed' };
    case 'ocrJobs': return { expectedVersion, status: 'needs_review' };
    case 'sovereignDeploy': return { expectedVersion, status: 'drifted' };
    case 'pluginRuntime': return { expectedVersion, status: 'disabled' };
    case 'i18nBundles': return { expectedVersion, status: 'draft' };
    case 'pwaSync': return { expectedVersion, status: 'offline_queued' };
    case 'autonomousAgent': return { expectedVersion, status: 'executing' };
    case 'geoReplication': return { expectedVersion, status: 'failover' };
    case 'federationLinks': return { expectedVersion, status: 'suspended' };
    case 'standaloneWeb': return { expectedVersion, status: 'maintenance' };
    case 'desktopClients': return { expectedVersion, status: 'offline_airgapped' };
    case 'platformIntegration': return { expectedVersion, status: 'standalone_only' };
    case 'dualEdge': return { expectedVersion, status: 'active', maxLatencyMs: 40 };
    case 'reverseAlias': return { expectedVersion, status: 'active', dmarcArcPolicy: 'strict' };
    case 'breachRadar': return { expectedVersion, status: 'monitoring', severity: 'low' };
    case 'otpMagicLink': return { expectedVersion, status: 'extracted' };
    case 'ciEphemeralInbox': return { expectedVersion, status: 'ready' };
    case 'emailQaLinter': return { expectedVersion, status: 'passed' };
    case 'dmarcForensicHub': return { expectedVersion, status: 'resolved' };
    case 'dkimRotation': return { expectedVersion, status: 'active', rotationIntervalDays: 90 };
    case 'trackerProxy': return { expectedVersion, status: 'active' };
    case 'pgpMlsRelay': return { expectedVersion, status: 'active' };
    case 'agentInboxes': return { expectedVersion, status: 'active', hourlyOutboundCap: 20 };
    case 'transactionalStreams': return { expectedVersion, status: 'active' };
    case 'bimiMtasts': return { expectedVersion, status: 'verified' };
    case 'mimeWebhooks': return { expectedVersion, status: 'active' };
    case 'becQuarantine': return { expectedVersion, status: 'released', quarantineAction: 'allow' };
    case 'attachmentCdr': return { expectedVersion, manualApproved: true };
    case 'smartAliases': return { expectedVersion, status: 'active' };
    case 'burnAliases': return { expectedVersion, extendGraceMinutes: 5 };
    case 'ipWarmup': return { expectedVersion, status: 'warming' };
    case 'emailApiShim': return { expectedVersion, status: 'delivered' };
    case 'statelessRelays': return { expectedVersion, status: 'active' };
    case 'presendGates': return { expectedVersion, allowlistOverride: true };
    case 'bounceSuppressions': return { expectedVersion, status: 'released' };
    case 'domainOnboarding': return { expectedVersion, spfVerified: true, dkimVerified: true, dmarcVerified: true };
    case 'virtualSmtp': return { expectedVersion, status: 'running' };
    case 'autoAliases': return { expectedVersion, status: 'active' };
    case 's3Streamer': return { expectedVersion, retryS3Healthy: true };
    case 'seedMonitors': return { expectedVersion, status: 'completed' };
    case 'sovereignPins': return { expectedVersion, status: 'pinned' };
    case 'newsletterDigests': return { expectedVersion, status: 'delivered' };
    case 'arcSeals': return { expectedVersion, status: 'revoked' };
    case 'oneClickUnsub': return { expectedVersion, status: 'restored' };
    case 'webhookFanout': return { expectedVersion, action: 'replay' };
    case 'promptFirewall': return { expectedVersion, status: 'sanitized' };
    case 'wormArchives': return { expectedVersion, status: 'siem_exported' };
    case 'abuseBreakers': return { expectedVersion, status: 'healthy' };
    case 'mcpInboxes': return { expectedVersion, status: 'revoked' };
    case 'edgeMxRouter': return { expectedVersion, status: 'drained' };
    case 'openWeightModels': return { expectedVersion, status: 'retired' };
    case 'nlExecutions': return { expectedVersion, action: 'approve_hitl' };
  }
}

async function patchRecordByTab(
  tab: FeatureKey,
  id: string,
  payload: Record<string, unknown>
): Promise<void> {
  const creds = getCredentials();
  switch (tab) {
    case 'domains': await client.value.updateDomain(creds, id, payload); break;
    case 'mimeParser': await client.value.updateMimeJob(creds, id, payload); break;
    case 'otpExtract': await client.value.updateOtpExtraction(creds, id, payload); break;
    case 'e2eeVault': await client.value.updateVaultItem(creds, id, payload); break;
    case 'dnsAuth': await client.value.updateDnsPolicy(creds, id, payload); break;
    case 'phishingSandbox': await client.value.updatePhishingScan(creds, id, payload); break;
    case 'transactionalBatch': await client.value.updateTransactionalBatch(creds, id, payload); break;
    case 'jmapBridge': await client.value.updateJmapSession(creds, id, payload); break;
    case 'rebacIsolation': await client.value.updateRebacTuple(creds, id, payload); break;
    case 'aiRouterDlp': await client.value.updateAiRoute(creds, id, payload); break;
    case 'telemetryHook': await client.value.updateTelemetryWindow(creds, id, payload); break;
    case 'mcpContract': await client.value.updateMcpInvocation(creds, id, payload); break;
    case 'cloudeventsBridge': await client.value.updateCloudEvent(creds, id, payload); break;
    case 'hybridSearch': await client.value.updateSearchCheckpoint(creds, id, payload); break;
    case 'ciQualitySuite': await client.value.updateCiSnapshot(creds, id, payload); break;
    case 'sdkV1Grants': await client.value.updateSdkGrant(creds, id, payload); break;
    case 'storagePartitions': await client.value.updateStoragePartition(creds, id, payload); break;
    case 'sensitiveVault': await client.value.updateSensitiveVaultEntry(creds, id, payload); break;
    case 'onboardingImporter': await client.value.updateOnboardingProgress(creds, id, payload); break;
    case 'billingMetering': await client.value.updateBillingEntitlement(creds, id, payload); break;
    case 'edgePerf': await client.value.updatePerfBenchmark(creds, id, payload); break;
    case 'crdtSnapshots': await client.value.updateCrdtSnapshot(creds, id, payload); break;
    case 'biReportSchedules': await client.value.updateReportSchedule(creds, id, payload); break;
    case 'pdfExports': await client.value.updatePdfExport(creds, id, payload); break;
    case 'featureFlags': await client.value.updateFeatureFlag(creds, id, payload); break;
    case 'brandedEmails': await client.value.updateBrandedEmail(creds, id, payload); break;
    case 'enterpriseScim': await client.value.updateScimSync(creds, id, payload); break;
    case 'graphRag': await client.value.updateGraphIndex(creds, id, payload); break;
    case 'voiceSessions': await client.value.updateVoiceSession(creds, id, payload); break;
    case 'ocrJobs': await client.value.updateOcrJob(creds, id, payload); break;
    case 'sovereignDeploy': await client.value.updateSovereignRelease(creds, id, payload); break;
    case 'pluginRuntime': await client.value.updateInstalledPlugin(creds, id, payload); break;
    case 'i18nBundles': await client.value.updateI18nBundle(creds, id, payload); break;
    case 'pwaSync': await client.value.updatePwaSyncCursor(creds, id, payload); break;
    case 'autonomousAgent': await client.value.updateAgentRun(creds, id, payload); break;
    case 'geoReplication': await client.value.updateRegionalShard(creds, id, payload); break;
    case 'federationLinks': await client.value.updateFederationLink(creds, id, payload); break;
    case 'standaloneWeb': await client.value.updateWebWorkspace(creds, id, payload); break;
    case 'desktopClients': await client.value.updateDesktopClient(creds, id, payload); break;
    case 'platformIntegration': await client.value.updatePlatformIntegration(creds, id, payload); break;
    case 'dualEdge': await client.value.updateDualEdgeRoute(creds, id, payload); break;
    case 'reverseAlias': await client.value.updateReverseAlias(creds, id, payload); break;
    case 'breachRadar': await client.value.updateBreachAlert(creds, id, payload); break;
    case 'otpMagicLink': await client.value.updateOtpMagicLink(creds, id, payload); break;
    case 'ciEphemeralInbox': await client.value.updateCiEphemeralInbox(creds, id, payload); break;
    case 'emailQaLinter': await client.value.updateEmailLintReport(creds, id, payload); break;
    case 'dmarcForensicHub': await client.value.updateDmarcReport(creds, id, payload); break;
    case 'dkimRotation': await client.value.updateDkimRotation(creds, id, payload); break;
    case 'trackerProxy': await client.value.updateTrackerPolicy(creds, id, payload); break;
    case 'pgpMlsRelay': await client.value.updatePgpMlsRelay(creds, id, payload); break;
    case 'agentInboxes': await client.value.updateAgentInbox(creds, id, payload); break;
    case 'transactionalStreams': await client.value.updateTransactionalStream(creds, id, payload); break;
    case 'bimiMtasts': await client.value.updateBimiMtastsCheck(creds, id, payload); break;
    case 'mimeWebhooks': await client.value.updateMimeWebhook(creds, id, payload); break;
    case 'becQuarantine': await client.value.updateBecQuarantine(creds, id, payload); break;
    case 'attachmentCdr': await client.value.updateAttachmentCdrJob(creds, id, payload); break;
    case 'smartAliases': await client.value.updateSmartAlias(creds, id, payload); break;
    case 'burnAliases': await client.value.updateBurnAlias(creds, id, payload); break;
    case 'ipWarmup': await client.value.updateIpWarmup(creds, id, payload); break;
    case 'emailApiShim': await client.value.updateEmailApiDispatch(creds, id, payload); break;
    case 'statelessRelays': await client.value.updateStatelessRelay(creds, id, payload); break;
    case 'presendGates': await client.value.updatePresendGate(creds, id, payload); break;
    case 'bounceSuppressions': await client.value.updateBounceSuppression(creds, id, payload); break;
    case 'domainOnboarding': await client.value.updateDomainOnboarding(creds, id, payload); break;
    case 'virtualSmtp': await client.value.updateVirtualSmtpBox(creds, id, payload); break;
    case 'autoAliases': await client.value.updateAutoAlias(creds, id, payload); break;
    case 's3Streamer': await client.value.updateS3Stream(creds, id, payload); break;
    case 'seedMonitors': await client.value.updateSeedMonitor(creds, id, payload); break;
    case 'sovereignPins': await client.value.updateSovereignPin(creds, id, payload); break;
    case 'newsletterDigests': await client.value.updateNewsletterDigest(creds, id, payload); break;
    case 'arcSeals': await client.value.updateArcSeal(creds, id, payload); break;
    case 'oneClickUnsub': await client.value.updateOneClickUnsub(creds, id, payload); break;
    case 'webhookFanout': await client.value.updateWebhookFanout(creds, id, payload); break;
    case 'promptFirewall': await client.value.updatePromptInspection(creds, id, payload); break;
    case 'wormArchives': await client.value.updateWormArchive(creds, id, payload); break;
    case 'abuseBreakers': await client.value.updateAbuseBreaker(creds, id, payload); break;
    case 'mcpInboxes': await client.value.updateMcpInbox(creds, id, payload); break;
    case 'edgeMxRouter': await client.value.updateEdgeMxRoute(creds, id, payload); break;
    case 'openWeightModels': await client.value.updateOpenWeightModel(creds, id, payload); break;
    case 'nlExecutions': await client.value.updateNlExecution(creds, id, payload); break;
  }
}

async function handleUpdate(record: ProdRecord): Promise<void> {
  actionInFlight.value = true;
  errorState.value = null;
  try {
    await patchRecordByTab(activeTab.value, record.id, getDefaultPatchPayload(record));
    await loadActiveFeature();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

function openEditModal(record: ProdRecord): void {
  editingRecord.value = record;
  editExpectedVersion.value = record.version;
  const starter = getDefaultPatchPayload(record);
  const { expectedVersion: _omit, ...fieldsOnly } = starter;
  void _omit;
  editPatchJson.value = JSON.stringify(fieldsOnly, null, 2);
  editPatchError.value = '';
}

function closeEditModal(): void {
  editingRecord.value = null;
  editPatchError.value = '';
}

async function submitPatchEdit(): Promise<void> {
  if (!editingRecord.value) {
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(editPatchJson.value);
  } catch {
    editPatchError.value = 'Patch payload must be valid JSON.';
    return;
  }
  if (!isRecordObject(parsed)) {
    editPatchError.value = 'Patch payload must be a JSON object.';
    return;
  }

  editPatchError.value = '';
  actionInFlight.value = true;
  errorState.value = null;
  try {
    await patchRecordByTab(activeTab.value, editingRecord.value.id, {
      ...parsed,
      expectedVersion: Number(editExpectedVersion.value) || editingRecord.value.version,
    });
    editingRecord.value = null;
    await loadActiveFeature();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleDelete(record: ProdRecord): Promise<void> {
  actionInFlight.value = true;
  errorState.value = null;
  const creds = getCredentials();

  try {
    switch (activeTab.value) {
      case 'domains': await client.value.deleteDomain(creds, record.id); break;
      case 'mimeParser': await client.value.deleteMimeJob(creds, record.id); break;
      case 'otpExtract': await client.value.deleteOtpExtraction(creds, record.id); break;
      case 'e2eeVault': await client.value.deleteVaultItem(creds, record.id); break;
      case 'dnsAuth': await client.value.deleteDnsPolicy(creds, record.id); break;
      case 'phishingSandbox': await client.value.deletePhishingScan(creds, record.id); break;
      case 'transactionalBatch': await client.value.deleteTransactionalBatch(creds, record.id); break;
      case 'jmapBridge': await client.value.deleteJmapSession(creds, record.id); break;
      case 'rebacIsolation': await client.value.deleteRebacTuple(creds, record.id); break;
      case 'aiRouterDlp': await client.value.deleteAiRoute(creds, record.id); break;
      case 'telemetryHook': await client.value.deleteTelemetryWindow(creds, record.id); break;
      case 'mcpContract': await client.value.deleteMcpInvocation(creds, record.id); break;
      case 'cloudeventsBridge': await client.value.deleteCloudEvent(creds, record.id); break;
      case 'hybridSearch': await client.value.deleteSearchCheckpoint(creds, record.id); break;
      case 'ciQualitySuite': await client.value.deleteCiSnapshot(creds, record.id); break;
      case 'sdkV1Grants': await client.value.deleteSdkGrant(creds, record.id); break;
      case 'storagePartitions': await client.value.deleteStoragePartition(creds, record.id); break;
      case 'sensitiveVault': await client.value.deleteSensitiveVaultEntry(creds, record.id); break;
      case 'onboardingImporter': await client.value.deleteOnboardingProgress(creds, record.id); break;
      case 'billingMetering': await client.value.deleteBillingEntitlement(creds, record.id); break;
      case 'edgePerf': await client.value.deletePerfBenchmark(creds, record.id); break;
      case 'crdtSnapshots': await client.value.deleteCrdtSnapshot(creds, record.id); break;
      case 'biReportSchedules': await client.value.deleteReportSchedule(creds, record.id); break;
      case 'pdfExports': await client.value.deletePdfExport(creds, record.id); break;
      case 'featureFlags': await client.value.deleteFeatureFlag(creds, record.id); break;
      case 'brandedEmails': await client.value.deleteBrandedEmail(creds, record.id); break;
      case 'enterpriseScim': await client.value.deleteScimSync(creds, record.id); break;
      case 'graphRag': await client.value.deleteGraphIndex(creds, record.id); break;
      case 'voiceSessions': await client.value.deleteVoiceSession(creds, record.id); break;
      case 'ocrJobs': await client.value.deleteOcrJob(creds, record.id); break;
      case 'sovereignDeploy': await client.value.deleteSovereignRelease(creds, record.id); break;
      case 'pluginRuntime': await client.value.deleteInstalledPlugin(creds, record.id); break;
      case 'i18nBundles': await client.value.deleteI18nBundle(creds, record.id); break;
      case 'pwaSync': await client.value.deletePwaSyncCursor(creds, record.id); break;
      case 'autonomousAgent': await client.value.deleteAgentRun(creds, record.id); break;
      case 'geoReplication': await client.value.deleteRegionalShard(creds, record.id); break;
      case 'federationLinks': await client.value.deleteFederationLink(creds, record.id); break;
      case 'standaloneWeb': await client.value.deleteWebWorkspace(creds, record.id); break;
      case 'desktopClients': await client.value.deleteDesktopClient(creds, record.id); break;
      case 'platformIntegration': await client.value.deletePlatformIntegration(creds, record.id); break;
      case 'dualEdge': await client.value.deleteDualEdgeRoute(creds, record.id); break;
      case 'reverseAlias': await client.value.deleteReverseAlias(creds, record.id); break;
      case 'breachRadar': await client.value.deleteBreachAlert(creds, record.id); break;
      case 'otpMagicLink': await client.value.deleteOtpMagicLink(creds, record.id); break;
      case 'ciEphemeralInbox': await client.value.deleteCiEphemeralInbox(creds, record.id); break;
      case 'emailQaLinter': await client.value.deleteEmailLintReport(creds, record.id); break;
      case 'dmarcForensicHub': await client.value.deleteDmarcReport(creds, record.id); break;
      case 'dkimRotation': await client.value.deleteDkimRotation(creds, record.id); break;
      case 'trackerProxy': await client.value.deleteTrackerPolicy(creds, record.id); break;
      case 'pgpMlsRelay': await client.value.deletePgpMlsRelay(creds, record.id); break;
      case 'agentInboxes': await client.value.deleteAgentInbox(creds, record.id); break;
      case 'transactionalStreams': await client.value.deleteTransactionalStream(creds, record.id); break;
      case 'bimiMtasts': await client.value.deleteBimiMtastsCheck(creds, record.id); break;
      case 'mimeWebhooks': await client.value.deleteMimeWebhook(creds, record.id); break;
      case 'becQuarantine': await client.value.deleteBecQuarantine(creds, record.id); break;
      case 'attachmentCdr': await client.value.deleteAttachmentCdrJob(creds, record.id); break;
      case 'smartAliases': await client.value.deleteSmartAlias(creds, record.id); break;
      case 'burnAliases': await client.value.deleteBurnAlias(creds, record.id); break;
      case 'ipWarmup': await client.value.deleteIpWarmup(creds, record.id); break;
      case 'emailApiShim': await client.value.deleteEmailApiDispatch(creds, record.id); break;
      case 'statelessRelays': await client.value.deleteStatelessRelay(creds, record.id); break;
      case 'presendGates': await client.value.deletePresendGate(creds, record.id); break;
      case 'bounceSuppressions': await client.value.deleteBounceSuppression(creds, record.id); break;
      case 'domainOnboarding': await client.value.deleteDomainOnboarding(creds, record.id); break;
      case 'virtualSmtp': await client.value.deleteVirtualSmtpBox(creds, record.id); break;
      case 'autoAliases': await client.value.deleteAutoAlias(creds, record.id); break;
      case 's3Streamer': await client.value.deleteS3Stream(creds, record.id); break;
      case 'seedMonitors': await client.value.deleteSeedMonitor(creds, record.id); break;
      case 'sovereignPins': await client.value.deleteSovereignPin(creds, record.id); break;
      case 'newsletterDigests': await client.value.deleteNewsletterDigest(creds, record.id); break;
      case 'arcSeals': await client.value.deleteArcSeal(creds, record.id); break;
      case 'oneClickUnsub': await client.value.deleteOneClickUnsub(creds, record.id); break;
      case 'webhookFanout': await client.value.deleteWebhookFanout(creds, record.id); break;
      case 'promptFirewall': await client.value.deletePromptInspection(creds, record.id); break;
      case 'wormArchives': await client.value.deleteWormArchive(creds, record.id); break;
      case 'abuseBreakers': await client.value.deleteAbuseBreaker(creds, record.id); break;
      case 'mcpInboxes': await client.value.deleteMcpInbox(creds, record.id); break;
      case 'edgeMxRouter': await client.value.deleteEdgeMxRoute(creds, record.id); break;
      case 'openWeightModels': await client.value.deleteOpenWeightModel(creds, record.id); break;
      case 'nlExecutions': await client.value.deleteNlExecution(creds, record.id); break;
    }

    await loadActiveFeature();
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

// Specialized Sub-Endpoint Handlers
async function handleRebacCheck(): Promise<void> {
  actionInFlight.value = true;
  try {
    const res = await client.value.checkRebacPermission(getCredentials(), {
      objectType: rebacCheckForm.objectType.trim(),
      objectId: rebacCheckForm.objectId.trim(),
      relation: rebacCheckForm.relation,
      subjectType: 'user',
      subjectId: rebacCheckForm.subjectId.trim(),
    });
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleLoadPendingOutbox(): Promise<void> {
  actionInFlight.value = true;
  try {
    const res = await client.value.listPendingOutbox(getCredentials());
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleRunHybridSearch(): Promise<void> {
  actionInFlight.value = true;
  try {
    const res = await client.value.runHybridSearch(getCredentials(), {
      indexName: hybridSearchForm.indexName.trim(),
      query: hybridSearchForm.query.trim(),
      topK: Number(hybridSearchForm.topK) || 5,
    });
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleUnsealVault(record: ProdRecord): Promise<void> {
  actionInFlight.value = true;
  try {
    const res =
      activeTab.value === 'e2eeVault'
        ? await client.value.unsealVaultEntry(getCredentials(), record.id)
        : await client.value.unsealSensitiveVaultEntry(getCredentials(), record.id);
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleMintEmbedToken(record: ProdRecord): Promise<void> {
  actionInFlight.value = true;
  try {
    const res = await client.value.mintReportEmbedToken(getCredentials(), record.id, {
      ttlSeconds: Number(biForm.embedTtlSeconds) || 300,
    });
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleEvaluateFlag(recordId?: string): Promise<void> {
  const id = (recordId ?? flagEvalForm.flagId).trim();
  if (!id) {
    return;
  }
  flagEvalForm.flagId = id;
  actionInFlight.value = true;
  try {
    const res = await client.value.evaluateFeatureFlag(getCredentials(), id, {
      subjectKey: flagEvalForm.subjectKey.trim() || 'tenant-main',
    });
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleVerifyReply(record: ProdRecord): Promise<void> {
  actionInFlight.value = true;
  try {
    const res = await client.value.verifyBrandedEmailReply(getCredentials(), record.id, {
      fromAddress: brandedEmailForm.toAddress.trim(),
      inReplyTo: record.id,
    });
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

async function handleQueryGraphHops(recordId?: string): Promise<void> {
  const id = (recordId ?? graphQueryForm.graphId).trim();
  if (!id) {
    return;
  }
  graphQueryForm.graphId = id;
  actionInFlight.value = true;
  try {
    const res = await client.value.queryGraphHops(getCredentials(), id, {
      startEntityId: graphQueryForm.startEntityId.trim() || 'e1',
      maxHops: Number(graphQueryForm.maxHops) || 2,
    });
    subActionResult.value = JSON.stringify(res, null, 2);
  } catch (err: unknown) {
    captureError(err);
  } finally {
    actionInFlight.value = false;
  }
}

function formatSseFrame(frame: unknown): string {
  if (typeof frame === 'string') {
    return frame;
  }
  return JSON.stringify(frame, null, 2);
}

async function handleStreamProgress(): Promise<void> {
  sseLoading.value = true;
  sseFrames.value = [];
  errorState.value = null;
  const creds = getCredentials();

  try {
    const streamOrFrames: unknown = await client.value.readProgressStream(activeTab.value, creds);

    if (isAsyncIterable(streamOrFrames)) {
      for await (const frame of streamOrFrames) {
        sseFrames.value.push(formatSseFrame(frame));
      }
    } else if (Array.isArray(streamOrFrames)) {
      sseFrames.value = streamOrFrames.map((frame) => formatSseFrame(frame));
    } else if (streamOrFrames !== null && streamOrFrames !== undefined) {
      sseFrames.value = [formatSseFrame(streamOrFrames)];
    }
  } catch (err: unknown) {
    captureError(err);
  } finally {
    sseLoading.value = false;
  }
}
</script>

<template>
  <main aria-label="10MinuteREmail Production Control Plane" class="prod-control-plane">
    <header class="cp-header">
      <div>
        <h1 class="cp-title">10MinuteREmail Production Control Plane</h1>
        <p class="cp-subtitle">
          Active Endpoint: <code>{{ activeEndpoint }}</code>
        </p>
      </div>
    </header>

    <section aria-label="API Authentication" class="auth-bar">
      <div class="auth-field">
        <label for="auth-mode-select">Auth Mode</label>
        <select id="auth-mode-select" v-model="auth.mode" aria-label="Authentication Mode">
          <option value="bearer">Bearer JWT</option>
          <option value="apikey">API Key</option>
        </select>
      </div>

      <div class="auth-field auth-token-field">
        <label for="auth-token-input">Credential Token</label>
        <input
          id="auth-token-input"
          v-model="auth.token"
          type="password"
          autocomplete="off"
          aria-label="API Credential Token"
          placeholder="Enter Bearer JWT or API Key"
        />
      </div>

      <div class="auth-actions">
        <button
          type="button"
          class="btn btn-primary"
          :disabled="viewState === 'loading' || actionInFlight"
          @click="loadActiveFeature"
        >
          Load Active Feature
        </button>
      </div>
    </section>

    <details class="apikey-bar" data-testid="api-key-bar">
      <summary class="apikey-summary">API Key Management (Issue / List / Revoke)</summary>
      <div class="apikey-controls">
        <input v-model="apiKeyForm.name" type="text" placeholder="Key name" aria-label="API Key Name" />
        <select v-model="apiKeyForm.role" aria-label="API Key Role">
          <option value="viewer">viewer</option>
          <option value="editor">editor</option>
          <option value="admin">admin</option>
        </select>
        <button type="button" class="btn btn-small btn-primary" :disabled="apiKeyLoading" @click="handleIssueApiKey">
          Issue API Key
        </button>
        <button type="button" class="btn btn-small btn-secondary" :disabled="apiKeyLoading" @click="handleListApiKeys">
          List API Keys
        </button>
      </div>
      <div v-if="apiKeys.length > 0" class="apikey-list">
        <div v-for="k in apiKeys" :key="k.id" class="apikey-item">
          <span><code>{{ k.id }}</code> — {{ k.name }} ({{ k.role }}) {{ k.prefix }}</span>
          <button type="button" class="btn btn-small btn-danger" :disabled="apiKeyLoading" @click="handleRevokeApiKey(k.id)">
            Revoke
          </button>
        </div>
      </div>
      <pre v-if="apiKeyResultText" class="sub-output">{{ apiKeyResultText }}</pre>
    </details>

    <nav aria-label="Production Features" class="tabs-nav">
      <div role="tablist" aria-label="Production Feature Tabs" class="tab-list">
        <button
          v-for="tab in FEATURE_TABS"
          :id="`tab-${tab.key}`"
          :key="tab.key"
          type="button"
          role="tab"
          :aria-selected="activeTab === tab.key"
          :aria-controls="`panel-${tab.key}`"
          :data-testid="`tab-${tab.key}`"
          class="tab-button"
          :class="{ 'is-active': activeTab === tab.key }"
          @click="selectTab(tab.key)"
        >
          {{ tab.label }}
        </button>
      </div>
    </nav>

    <section
      :id="`panel-${activeTab}`"
      role="tabpanel"
      :aria-labelledby="`tab-${activeTab}`"
      class="feature-panel"
    >
      <div class="panel-header">
        <h2>{{ activeTabMeta.label }}</h2>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="sseLoading"
          @click="handleStreamProgress"
        >
          {{ sseLoading ? 'Streaming...' : 'Stream Progress (SSE)' }}
        </button>
      </div>

      <div
        v-if="isDegraded"
        role="status"
        data-testid="degraded-banner"
        class="degraded-banner"
      >
        <strong>Degraded Mode Active:</strong>
        Storage mode is <code>{{ storageMode }}</code>. Responses are served from local fallback storage.
      </div>

      <div
        v-if="viewState === 'loading'"
        role="status"
        aria-busy="true"
        class="state-box state-loading"
      >
        Loading...
      </div>

      <div
        v-else-if="viewState === 'error' && errorState"
        role="alert"
        data-testid="error-state"
        class="state-box state-error"
      >
        <p class="error-summary">
          <strong>HTTP {{ errorState.status }}</strong>
          <span class="error-code"> [{{ errorState.code }}]</span>:
          {{ errorState.message }}
        </p>
        <button type="button" class="btn btn-danger" @click="loadActiveFeature">
          Retry
        </button>
      </div>

      <MimeSmimeParserPanel
        v-else-if="viewState === 'healthy' && activeTab === 'mimeParser' && mimeJobs.length > 0"
        :state="isDegraded ? 'degraded' : 'healthy'"
        :jobs="mimeJobs"
        :total-parsed-messages="mimeUsage"
        :busy="actionInFlight"
        @refresh="loadActiveFeature"
        @archive="archiveMimeJob"
        @delete="deleteMimePanelJob"
      />

      <div
        v-else-if="viewState === 'empty'"
        data-testid="empty-state"
        class="state-box state-empty"
      >
        <p>No records found for {{ activeTabMeta.label }}. Use the form below to create one or click Load Active Feature.</p>
      </div>

      <div
        v-else-if="viewState === 'healthy'"
        data-testid="healthy-state"
        class="records-section"
      >
        <table class="records-table">
          <thead>
            <tr>
              <th scope="col">ID</th>
              <th scope="col">Record</th>
              <th scope="col">Details</th>
              <th scope="col">Status</th>
              <th scope="col">Version</th>
              <th scope="col">Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="record in items" :key="record.id">
              <td><code>{{ record.id }}</code></td>
              <td>{{ record.title }}</td>
              <td class="detail-cell">{{ record.detail }}</td>
              <td><span class="status-pill">{{ record.status }}</span></td>
              <td>v{{ record.version }}</td>
              <td class="row-actions">
                <button
                  type="button"
                  class="btn btn-small"
                  :disabled="actionInFlight"
                  @click="handleUpdate(record)"
                >
                  Update (v+1)
                </button>
                <button
                  type="button"
                  class="btn btn-small btn-secondary"
                  :disabled="actionInFlight"
                  data-testid="edit-patch-btn"
                  @click="openEditModal(record)"
                >
                  Edit / Patch
                </button>
                <button
                  v-if="activeTab === 'sensitiveVault' || activeTab === 'e2eeVault'"
                  type="button"
                  class="btn btn-small btn-secondary"
                  :disabled="actionInFlight"
                  @click="handleUnsealVault(record)"
                >
                  Unseal
                </button>
                <button
                  v-if="activeTab === 'biReportSchedules'"
                  type="button"
                  class="btn btn-small btn-secondary"
                  :disabled="actionInFlight"
                  @click="handleMintEmbedToken(record)"
                >
                  Mint Embed Token
                </button>
                <button
                  v-if="activeTab === 'featureFlags'"
                  type="button"
                  class="btn btn-small btn-secondary"
                  :disabled="actionInFlight"
                  @click="handleEvaluateFlag(record.id)"
                >
                  Evaluate
                </button>
                <button
                  v-if="activeTab === 'brandedEmails'"
                  type="button"
                  class="btn btn-small btn-secondary"
                  :disabled="actionInFlight"
                  @click="handleVerifyReply(record)"
                >
                  Verify Reply
                </button>
                <button
                  v-if="activeTab === 'graphRag'"
                  type="button"
                  class="btn btn-small btn-secondary"
                  :disabled="actionInFlight"
                  @click="handleQueryGraphHops(record.id)"
                >
                  Query 2-Hop
                </button>
                <button
                  type="button"
                  class="btn btn-small btn-danger"
                  :disabled="actionInFlight"
                  @click="handleDelete(record)"
                >
                  Delete
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <section
        v-if="editingRecord"
        aria-label="Edit Record JSON Patch"
        data-testid="edit-patch-modal"
        class="edit-patch-panel"
      >
        <h3>Edit / Patch <code>{{ editingRecord.id }}</code></h3>
        <div class="form-field">
          <label for="edit-expected-version">Expected Version (optimistic lock)</label>
          <input id="edit-expected-version" v-model.number="editExpectedVersion" type="number" min="1" />
        </div>
        <div class="form-field">
          <label for="edit-patch-json">Patch JSON Fields</label>
          <textarea id="edit-patch-json" v-model="editPatchJson" rows="6" />
        </div>
        <p v-if="editPatchError" role="alert" class="patch-error">{{ editPatchError }}</p>
        <div class="form-footer">
          <button type="button" class="btn btn-primary" :disabled="actionInFlight" @click="submitPatchEdit">
            Submit Patch
          </button>
          <button type="button" class="btn btn-secondary" @click="closeEditModal">
            Cancel
          </button>
        </div>
      </section>

      <section
        v-if="activeTab === 'rebacIsolation'"
        aria-label="ReBAC Permission Check"
        class="sub-endpoint-section"
      >
        <h3>F09 ReBAC Permission Check</h3>
        <div class="sub-endpoint-grid">
          <input v-model="rebacCheckForm.objectType" type="text" placeholder="objectType" />
          <input v-model="rebacCheckForm.objectId" type="text" placeholder="objectId" />
          <select v-model="rebacCheckForm.relation">
            <option value="owner">owner</option>
            <option value="editor">editor</option>
            <option value="viewer">viewer</option>
            <option value="member">member</option>
          </select>
          <input v-model="rebacCheckForm.subjectId" type="text" placeholder="subjectId" />
          <button type="button" class="btn btn-secondary" :disabled="actionInFlight" @click="handleRebacCheck">
            Check Permission
          </button>
        </div>
      </section>

      <section
        v-if="activeTab === 'cloudeventsBridge'"
        aria-label="Pending Outbox Viewer"
        class="sub-endpoint-section"
      >
        <h3>F13 Pending Outbox</h3>
        <button type="button" class="btn btn-secondary" :disabled="actionInFlight" @click="handleLoadPendingOutbox">
          Load Pending Outbox
        </button>
      </section>

      <section
        v-if="activeTab === 'hybridSearch'"
        aria-label="Hybrid Search Query"
        class="sub-endpoint-section"
      >
        <h3>F14 Hybrid Search Query</h3>
        <div class="sub-endpoint-grid">
          <input v-model="hybridSearchForm.indexName" type="text" placeholder="indexName" />
          <input v-model="hybridSearchForm.query" type="text" placeholder="Search query..." />
          <input v-model.number="hybridSearchForm.topK" type="number" min="1" max="50" />
          <button type="button" class="btn btn-secondary" :disabled="actionInFlight" @click="handleRunHybridSearch">
            Run Hybrid Search
          </button>
        </div>
      </section>

      <section
        v-if="activeTab === 'featureFlags'"
        aria-label="Feature Flag Evaluator"
        class="sub-endpoint-section"
      >
        <h3>F25 Feature Flag Evaluate Tester</h3>
        <div class="sub-endpoint-grid">
          <input v-model="flagEvalForm.flagId" type="text" placeholder="Flag ID" />
          <input v-model="flagEvalForm.subjectKey" type="text" placeholder="Subject Key" />
          <button type="button" class="btn btn-secondary" :disabled="actionInFlight" @click="handleEvaluateFlag()">
            Evaluate Flag
          </button>
        </div>
      </section>

      <section
        v-if="activeTab === 'graphRag'"
        aria-label="Graph 2-Hop Query"
        class="sub-endpoint-section"
      >
        <h3>F28 Graph 2-Hop Query</h3>
        <div class="sub-endpoint-grid">
          <input v-model="graphQueryForm.graphId" type="text" placeholder="Graph Index ID" />
          <input v-model="graphQueryForm.startEntityId" type="text" placeholder="Start Entity ID" />
          <input v-model.number="graphQueryForm.maxHops" type="number" min="1" max="5" />
          <button type="button" class="btn btn-secondary" :disabled="actionInFlight" @click="handleQueryGraphHops()">
            Query 2-Hop
          </button>
        </div>
      </section>

      <pre v-if="subActionResult" data-testid="sub-action-output" class="sub-output">{{ subActionResult }}</pre>

      <section aria-label="Create Feature Record" class="create-section">
        <h3>Create / Run {{ activeTabMeta.code }}</h3>
        <form class="create-form" @submit.prevent="handleCreate">
          <template v-if="activeTab === 'domains'">
            <div class="form-field">
              <label for="f01-domain">Domain Name</label>
              <input id="f01-domain" v-model="domainForm.domain" type="text" required placeholder="mail.example.com" />
            </div>
            <div class="form-field">
              <label for="f01-direction">Direction</label>
              <select id="f01-direction" v-model="domainForm.direction">
                <option value="inbound">inbound</option>
                <option value="outbound">outbound</option>
                <option value="bidirectional">bidirectional</option>
              </select>
            </div>
            <div class="form-field">
              <label for="f01-target-route">Target Pool / Route</label>
              <input id="f01-target-route" v-model="domainForm.targetRoute" type="text" required placeholder="primary-pool" />
            </div>
          </template>

          <template v-else-if="activeTab === 'mimeParser'">
            <div class="form-field">
              <label for="f02-raw-mime">Raw MIME / S/MIME Body</label>
              <textarea id="f02-raw-mime" v-model="mimeForm.rawMime" rows="4" required placeholder="Content-Type: multipart/signed; ..." />
            </div>
          </template>

          <template v-else-if="activeTab === 'otpExtract'">
            <div class="form-field">
              <label for="f03-sender">Sender Address</label>
              <input id="f03-sender" v-model="otpForm.sender" type="email" required placeholder="billing@vendor.example" />
            </div>
            <div class="form-field">
              <label for="f03-raw-text">Raw OTP / Invoice Text</label>
              <textarea id="f03-raw-text" v-model="otpForm.rawText" rows="4" required placeholder="Your verification code is 482910. Invoice total: $49.00." />
            </div>
          </template>

          <template v-else-if="activeTab === 'e2eeVault'">
            <div class="form-field">
              <label for="f04-label">Vault Label</label>
              <input id="f04-label" v-model="vaultForm.label" type="text" required placeholder="Primary Recovery Mailbox" />
            </div>
            <div class="form-field">
              <label for="f04-ciphertext">Ciphertext Payload</label>
              <textarea id="f04-ciphertext" v-model="vaultForm.ciphertext" rows="4" required placeholder="base64-encoded AES-GCM ciphertext" />
            </div>
          </template>

          <template v-else-if="activeTab === 'dnsAuth'">
            <div class="form-field">
              <label for="f05-domain">Domain Name</label>
              <input id="f05-domain" v-model="dnsForm.domain" type="text" required placeholder="secure.example.com" />
            </div>
            <div class="form-field">
              <label for="f05-selector">DKIM Selector</label>
              <input id="f05-selector" v-model="dnsForm.dkimSelector" type="text" required placeholder="s2026" />
            </div>
            <div class="form-field">
              <label for="f05-dmarc">DMARC Policy</label>
              <select id="f05-dmarc" v-model="dnsForm.dmarcPolicy">
                <option value="none">none</option>
                <option value="quarantine">quarantine</option>
                <option value="reject">reject</option>
              </select>
            </div>
          </template>

          <template v-else-if="activeTab === 'phishingSandbox'">
            <div class="form-field">
              <label for="f06-sender">Sender Email</label>
              <input id="f06-sender" v-model="phishingForm.senderEmail" type="email" required placeholder="alert@xn--paypa1-test.example" />
            </div>
            <div class="form-field">
              <label for="f06-subject">Email Subject</label>
              <input id="f06-subject" v-model="phishingForm.subject" type="text" required placeholder="Urgent account verification" />
            </div>
            <div class="form-field">
              <label for="f06-body">Email Body</label>
              <textarea id="f06-body" v-model="phishingForm.bodyText" rows="3" required placeholder="Verify at http://192.0.2.10/login" />
            </div>
          </template>

          <template v-else-if="activeTab === 'transactionalBatch'">
            <div class="form-field">
              <label for="f07-template">Template Name</label>
              <input id="f07-template" v-model="batchForm.templateName" type="text" required placeholder="welcome-v1" />
            </div>
            <div class="form-field">
              <label for="f07-recipient">Recipient Email</label>
              <input id="f07-recipient" v-model="batchForm.recipientEmail" type="email" required placeholder="user@example.com" />
            </div>
          </template>

          <template v-else-if="activeTab === 'jmapBridge'">
            <div class="form-field">
              <label for="f08-protocol">Protocol</label>
              <select id="f08-protocol" v-model="jmapForm.protocol">
                <option value="jmap">JMAP (RFC 8620)</option>
                <option value="imap">IMAP4rev2</option>
                <option value="dual">Dual JMAP+IMAP</option>
              </select>
            </div>
            <div class="form-field">
              <label for="f08-account">Account ID</label>
              <input id="f08-account" v-model="jmapForm.accountId" type="text" required placeholder="acct_primary_01" />
            </div>
          </template>

          <template v-else-if="activeTab === 'rebacIsolation'">
            <div class="form-field">
              <label for="f09-object">Object ID</label>
              <input id="f09-object" v-model="rebacForm.objectId" type="text" required placeholder="mbx_001" />
            </div>
            <div class="form-field">
              <label for="f09-subject">Subject User ID</label>
              <input id="f09-subject" v-model="rebacForm.subjectId" type="text" required placeholder="user_alice" />
            </div>
          </template>

          <template v-else-if="activeTab === 'aiRouterDlp'">
            <div class="form-field">
              <label for="f10-policy">Routing Policy</label>
              <select id="f10-policy" v-model="aiRouterForm.routingPolicy">
                <option value="pareto_balanced">Pareto Balanced</option>
                <option value="lowest_cost">Lowest Cost</option>
                <option value="lowest_latency">Lowest Latency</option>
                <option value="highest_quality">Highest Quality</option>
              </select>
            </div>
            <div class="form-field">
              <label for="f10-prompt">Prompt (DLP Redacted Automatically)</label>
              <textarea id="f10-prompt" v-model="aiRouterForm.prompt" rows="3" required placeholder="Summarize ticket for alice@example.com" />
            </div>
          </template>

          <template v-else-if="activeTab === 'telemetryHook'">
            <div class="form-field">
              <label for="f11-service">Service Name</label>
              <input id="f11-service" v-model="telemetryForm.serviceName" type="text" required />
            </div>
            <div class="form-field">
              <label for="f11-trace">Trace ID</label>
              <input id="f11-trace" v-model="telemetryForm.traceId" type="text" required placeholder="tr_9f8a7b6c" />
            </div>
          </template>

          <template v-else-if="activeTab === 'mcpContract'">
            <div class="form-field">
              <label for="f12-tool">MCP Tool</label>
              <select id="f12-tool" v-model="mcpForm.toolName">
                <option value="mailbox.list_messages">mailbox.list_messages</option>
                <option value="mailbox.extract_otp">mailbox.extract_otp</option>
                <option value="mailbox.send_reply">mailbox.send_reply (HITL)</option>
                <option value="vault.rotate_key">vault.rotate_key (HITL)</option>
              </select>
            </div>
          </template>

          <template v-else-if="activeTab === 'cloudeventsBridge'">
            <div class="form-field">
              <label for="f13-webhook">Target HTTPS Webhook URL</label>
              <input id="f13-webhook" v-model="cloudEventForm.targetWebhookUrl" type="url" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'hybridSearch'">
            <div class="form-field">
              <label for="f14-doc">Document ID</label>
              <input id="f14-doc" v-model="searchForm.documentId" type="text" required placeholder="doc_001" />
            </div>
            <div class="form-field">
              <label for="f14-title">Title</label>
              <input id="f14-title" v-model="searchForm.title" type="text" required placeholder="Q4 Invoice" />
            </div>
            <div class="form-field">
              <label for="f14-body">Body Text</label>
              <textarea id="f14-body" v-model="searchForm.bodyText" rows="2" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'ciQualitySuite'">
            <div class="form-field">
              <label for="f15-suite">CI Suite Name</label>
              <input id="f15-suite" v-model="ciSuiteForm.suiteName" type="text" required />
            </div>
            <div class="form-field">
              <label for="f15-sha">Git Commit SHA</label>
              <input id="f15-sha" v-model="ciSuiteForm.gitSha" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'sdkV1Grants'">
            <div class="form-field">
              <label for="f16-grant">Grant Name</label>
              <input id="f16-grant" v-model="sdkGrantForm.grantName" type="text" required />
            </div>
            <div class="form-field">
              <label for="f16-target">SDK Target</label>
              <select id="f16-target" v-model="sdkGrantForm.sdkTarget">
                <option value="typescript">TypeScript</option>
                <option value="python">Python</option>
                <option value="go">Go</option>
                <option value="rust">Rust</option>
                <option value="grpc-proto">gRPC Proto</option>
              </select>
            </div>
          </template>

          <template v-else-if="activeTab === 'storagePartitions'">
            <div class="form-field">
              <label for="f17-start">Window Start (ISO)</label>
              <input id="f17-start" v-model="storagePartForm.timeWindowStart" type="text" required />
            </div>
            <div class="form-field">
              <label for="f17-end">Window End (ISO)</label>
              <input id="f17-end" v-model="storagePartForm.timeWindowEnd" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'sensitiveVault'">
            <div class="form-field">
              <label for="f18-label">Vault Label</label>
              <input id="f18-label" v-model="sensitiveVaultForm.vaultLabel" type="text" required />
            </div>
            <div class="form-field">
              <label for="f18-secret">Plaintext Secret (AES-256-GCM Sealed)</label>
              <input id="f18-secret" v-model="sensitiveVaultForm.plaintextSecret" type="password" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'onboardingImporter'">
            <div class="form-field">
              <label for="f19-ws">Workspace Name</label>
              <input id="f19-ws" v-model="onboardingForm.workspaceName" type="text" required />
            </div>
            <div class="form-field">
              <label for="f19-import">CSV Aliases to Import</label>
              <input id="f19-import" v-model="onboardingForm.rawImportText" type="text" />
            </div>
          </template>

          <template v-else-if="activeTab === 'billingMetering'">
            <div class="form-field">
              <label for="f20-tier">Plan Tier</label>
              <select id="f20-tier" v-model="billingForm.planTier">
                <option value="free">Free</option>
                <option value="pro">Pro</option>
                <option value="scale">Scale</option>
                <option value="enterprise">Enterprise</option>
              </select>
            </div>
            <div class="form-field">
              <label for="f20-period">Billing Period (YYYY-MM)</label>
              <input id="f20-period" v-model="billingForm.billingPeriod" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'edgePerf'">
            <div class="form-field">
              <label for="f21-route">Route Pattern</label>
              <input id="f21-route" v-model="edgePerfForm.routePattern" type="text" required />
            </div>
            <div class="form-field">
              <label for="f21-strategy">Cache Strategy</label>
              <select id="f21-strategy" v-model="edgePerfForm.cacheStrategy">
                <option value="adaptive_lru">Adaptive LRU</option>
                <option value="redis_tier">Redis Tier</option>
                <option value="stale_while_revalidate">Stale-While-Revalidate</option>
              </select>
            </div>
          </template>

          <template v-else-if="activeTab === 'crdtSnapshots'">
            <div class="form-field">
              <label for="f22-doc">Document Key</label>
              <input id="f22-doc" v-model="crdtForm.documentKey" type="text" required />
            </div>
            <div class="form-field">
              <label for="f22-subject">Draft Subject</label>
              <input id="f22-subject" v-model="crdtForm.subject" type="text" />
            </div>
          </template>

          <template v-else-if="activeTab === 'biReportSchedules'">
            <div class="form-field">
              <label for="f23-slug">Dashboard Slug</label>
              <input id="f23-slug" v-model="biForm.dashboardSlug" type="text" required />
            </div>
            <div class="form-field">
              <label for="f23-cron">Schedule Cron</label>
              <input id="f23-cron" v-model="biForm.scheduleCron" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'pdfExports'">
            <div class="form-field">
              <label for="f24-template">Template Name</label>
              <input id="f24-template" v-model="pdfForm.templateName" type="text" required />
            </div>
            <div class="form-field">
              <label for="f24-brand">Brand Title</label>
              <input id="f24-brand" v-model="pdfForm.brandTitle" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'featureFlags'">
            <div class="form-field">
              <label for="f25-key">Flag Key</label>
              <input id="f25-key" v-model="flagForm.flagKey" type="text" required />
            </div>
            <div class="form-field">
              <label for="f25-rollout">Rollout Percentage (0-100)</label>
              <input id="f25-rollout" v-model.number="flagForm.rolloutPercentage" type="number" min="0" max="100" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'brandedEmails'">
            <div class="form-field">
              <label for="f26-domain">Branded Domain</label>
              <input id="f26-domain" v-model="brandedEmailForm.brandedDomain" type="text" required />
            </div>
            <div class="form-field">
              <label for="f26-from">From Address</label>
              <input id="f26-from" v-model="brandedEmailForm.fromAddress" type="email" required />
            </div>
            <div class="form-field">
              <label for="f26-to">To Address</label>
              <input id="f26-to" v-model="brandedEmailForm.toAddress" type="email" required />
            </div>
            <div class="form-field">
              <label for="f26-subject">Subject</label>
              <input id="f26-subject" v-model="brandedEmailForm.subject" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'enterpriseScim'">
            <div class="form-field">
              <label for="f27-issuer">IdP Issuer URL</label>
              <input id="f27-issuer" v-model="scimForm.idpIssuer" type="url" required />
            </div>
            <div class="form-field">
              <label for="f27-ext">SCIM External ID</label>
              <input id="f27-ext" v-model="scimForm.scimExternalId" type="text" required />
            </div>
            <div class="form-field">
              <label for="f27-groups">SCIM Groups (comma-separated)</label>
              <input id="f27-groups" v-model="scimForm.scimGroupsCsv" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'graphRag'">
            <div class="form-field">
              <label for="f28-corpus">Corpus Key</label>
              <input id="f28-corpus" v-model="graphRagForm.corpusKey" type="text" required />
            </div>
            <div class="form-field">
              <label for="f28-entity">Primary Entity Label</label>
              <input id="f28-entity" v-model="graphRagForm.entityLabel" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'voiceSessions'">
            <div class="form-field">
              <label for="f29-locale">BCP-47 Locale</label>
              <input id="f29-locale" v-model="voiceForm.locale" type="text" required />
            </div>
            <div class="form-field">
              <label for="f29-profile">Voice Profile</label>
              <input id="f29-profile" v-model="voiceForm.voiceProfile" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'ocrJobs'">
            <div class="form-field">
              <label for="f30-filename">Attachment Filename</label>
              <input id="f30-filename" v-model="ocrForm.filename" type="text" required />
            </div>
            <div class="form-field">
              <label for="f30-confidence">Estimated Confidence (0-1)</label>
              <input id="f30-confidence" v-model.number="ocrForm.estimatedConfidence" type="number" step="0.01" min="0" max="1" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'sovereignDeploy'">
            <div class="form-field">
              <label for="f31-release">Release Name</label>
              <input id="f31-release" v-model="sovereignForm.releaseName" type="text" required />
            </div>
            <div class="form-field">
              <label for="f31-chart">Chart Version</label>
              <input id="f31-chart" v-model="sovereignForm.chartVersion" type="text" required />
            </div>
            <div class="form-field">
              <label for="f31-registry">Air-Gapped Registry</label>
              <input id="f31-registry" v-model="sovereignForm.airgapRegistry" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'pluginRuntime'">
            <div class="form-field">
              <label for="f32-slug">Plugin Slug</label>
              <input id="f32-slug" v-model="pluginForm.pluginSlug" type="text" required />
            </div>
            <div class="form-field">
              <label for="f32-hook">Hook Event</label>
              <input id="f32-hook" v-model="pluginForm.hookEvent" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'i18nBundles'">
            <div class="form-field">
              <label for="f33-locale">Locale</label>
              <input id="f33-locale" v-model="i18nForm.locale" type="text" required />
            </div>
            <div class="form-field">
              <label for="f33-msg">ICU Greeting Message</label>
              <input id="f33-msg" v-model="i18nForm.sampleMessage" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'pwaSync'">
            <div class="form-field">
              <label for="f34-device">Device ID</label>
              <input id="f34-device" v-model="pwaForm.deviceId" type="text" required />
            </div>
            <div class="form-field">
              <label for="f34-push">Push Endpoint URL</label>
              <input id="f34-push" v-model="pwaForm.pushEndpointUrl" type="url" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'autonomousAgent'">
            <div class="form-field">
              <label for="f35-objective">Agent Objective</label>
              <input id="f35-objective" v-model="agentForm.objective" type="text" required />
            </div>
            <div class="form-field">
              <label for="f35-tools">Allowed Tools (comma-separated)</label>
              <input id="f35-tools" v-model="agentForm.toolsCsv" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'geoReplication'">
            <div class="form-field">
              <label for="f36-region">Home Region</label>
              <input id="f36-region" v-model="geoForm.homeRegion" type="text" required />
            </div>
            <div class="form-field">
              <label for="f36-policy">Residency Policy</label>
              <input id="f36-policy" v-model="geoForm.residencyPolicy" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'federationLinks'">
            <div class="form-field">
              <label for="f37-org">Partner Org ID</label>
              <input id="f37-org" v-model="federationForm.partnerOrgId" type="text" required />
            </div>
            <div class="form-field">
              <label for="f37-domain">Partner Domain</label>
              <input id="f37-domain" v-model="federationForm.partnerDomain" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'standaloneWeb'">
            <div class="form-field">
              <label for="f38-slug">Workspace Slug</label>
              <input id="f38-slug" v-model="webWorkspaceForm.workspaceSlug" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'desktopClients'">
            <div class="form-field">
              <label for="f39-os">OS Platform</label>
              <input id="f39-os" v-model="desktopForm.osPlatform" type="text" required />
            </div>
            <div class="form-field">
              <label for="f39-ver">App Version</label>
              <input id="f39-ver" v-model="desktopForm.appVersion" type="text" required />
            </div>
          </template>

          <template v-else-if="activeTab === 'platformIntegration'">
            <div class="form-field">
              <label for="f40-plat">Platform Code</label>
              <input id="f40-plat" v-model="platformForm.platformCode" type="text" required />
            </div>
            <div class="form-field">
              <label for="f40-sdk">SDK Version</label>
              <input id="f40-sdk" v-model="platformForm.sdkVersion" type="text" required />
            </div>
          </template>

          <div class="form-footer">
            <button type="submit" class="btn btn-primary" :disabled="actionInFlight">
              {{ activeTabMeta.submitLabel }}
            </button>
            <span v-if="lastIdempotencyKey" class="idempotency-hint">
              Last Idempotency-Key: <code>{{ lastIdempotencyKey }}</code>
            </span>
          </div>
        </form>
      </section>

      <section aria-label="SSE Progress Output" class="sse-section">
        <h3>Progress Stream (CloudEvents / SSE)</h3>
        <pre aria-live="polite" data-testid="sse-output" class="sse-output">{{ sseOutputText }}</pre>
      </section>
    </section>
  </main>
</template>

<style scoped>
.prod-control-plane {
  max-width: 1080px;
  margin: 0 auto;
  padding: 1.5rem;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  color: #111827;
  background-color: #ffffff;
}

.cp-header {
  margin-bottom: 1.25rem;
  border-bottom: 1px solid #e5e7eb;
  padding-bottom: 0.75rem;
}

.cp-title {
  margin: 0;
  font-size: 1.5rem;
  line-height: 1.25;
}

.cp-subtitle {
  margin: 0.35rem 0 0;
  font-size: 0.875rem;
  color: #4b5563;
}

.auth-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: flex-end;
  padding: 1rem;
  margin-bottom: 0.75rem;
  background-color: #f9fafb;
  border: 1px solid #e5e7eb;
  border-radius: 0.5rem;
}

.apikey-bar {
  margin-bottom: 1.25rem;
  padding: 0.75rem 1rem;
  background-color: #f9fafb;
  border: 1px solid #e5e7eb;
  border-radius: 0.5rem;
}

.apikey-summary {
  cursor: pointer;
  font-size: 0.875rem;
  font-weight: 600;
  color: #374151;
}

.apikey-controls {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  margin-top: 0.75rem;
}

.apikey-controls input,
.apikey-controls select {
  padding: 0.375rem 0.5rem;
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
}

.apikey-list {
  display: flex;
  flex-direction: column;
  gap: 0.375rem;
  margin-top: 0.75rem;
}

.apikey-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.5rem;
  padding: 0.375rem 0.5rem;
  background: #ffffff;
  border: 1px solid #e5e7eb;
  border-radius: 0.375rem;
  font-size: 0.8125rem;
}

.auth-field {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.auth-token-field {
  flex: 1 1 260px;
}

.auth-field label,
.form-field label {
  font-size: 0.8125rem;
  font-weight: 600;
  color: #374151;
}

.auth-field input,
.auth-field select,
.form-field input,
.form-field select,
.form-field textarea,
.sub-endpoint-grid input,
.sub-endpoint-grid select {
  padding: 0.5rem 0.625rem;
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
  color: #111827;
  background-color: #ffffff;
}

.tabs-nav {
  margin-bottom: 1rem;
}

.tab-list {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  border-bottom: 2px solid #e5e7eb;
  padding-bottom: 0.5rem;
}

.tab-button {
  padding: 0.5rem 0.875rem;
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  background-color: #f3f4f6;
  color: #1f2937;
  font-size: 0.875rem;
  font-weight: 500;
  cursor: pointer;
}

.tab-button.is-active {
  background-color: #1d4ed8;
  border-color: #1d4ed8;
  color: #ffffff;
}

.tab-button:focus-visible,
.btn:focus-visible,
input:focus-visible,
select:focus-visible,
textarea:focus-visible {
  outline: 2px solid #2563eb;
  outline-offset: 2px;
}

.feature-panel {
  display: flex;
  flex-direction: column;
  gap: 1rem;
}

.panel-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
}

.panel-header h2 {
  margin: 0;
  font-size: 1.25rem;
}

.degraded-banner {
  padding: 0.75rem 1rem;
  border: 1px solid #f59e0b;
  border-radius: 0.375rem;
  background-color: #fffbeb;
  color: #92400e;
  font-size: 0.875rem;
}

.state-box {
  padding: 1rem;
  border-radius: 0.5rem;
  border: 1px solid #e5e7eb;
}

.state-loading {
  background-color: #eff6ff;
  border-color: #bfdbfe;
  color: #1e40af;
  font-weight: 500;
}

.state-error {
  background-color: #fef2f2;
  border-color: #fecaca;
  color: #991b1b;
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.75rem;
}

.error-summary {
  margin: 0;
}

.state-empty {
  background-color: #f9fafb;
  color: #4b5563;
}

.records-section {
  overflow-x: auto;
}

.records-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.875rem;
}

.records-table th,
.records-table td {
  text-align: left;
  padding: 0.625rem 0.75rem;
  border-bottom: 1px solid #e5e7eb;
}

.records-table th {
  background-color: #f9fafb;
  font-weight: 600;
  color: #374151;
}

.detail-cell {
  max-width: 280px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.status-pill {
  display: inline-block;
  padding: 0.125rem 0.5rem;
  border-radius: 9999px;
  background-color: #ecfdf5;
  color: #065f46;
  font-size: 0.75rem;
  font-weight: 600;
}

.row-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.375rem;
  white-space: nowrap;
}

.edit-patch-panel,
.sub-endpoint-section,
.create-section,
.sse-section {
  padding: 1rem;
  border: 1px solid #e5e7eb;
  border-radius: 0.5rem;
  background-color: #ffffff;
}

.edit-patch-panel {
  border-color: #2563eb;
  background-color: #f8fafc;
  display: grid;
  gap: 0.75rem;
}

.patch-error {
  margin: 0;
  color: #b91c1c;
  font-size: 0.875rem;
}

.sub-endpoint-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
  align-items: center;
}

.sub-output {
  margin: 0;
  padding: 0.75rem;
  border-radius: 0.375rem;
  background-color: #111827;
  color: #d1fae5;
  font-size: 0.8125rem;
  line-height: 1.45;
  overflow-x: auto;
}

.edit-patch-panel h3,
.sub-endpoint-section h3,
.create-section h3,
.sse-section h3 {
  margin: 0 0 0.75rem;
  font-size: 1rem;
}

.create-form {
  display: grid;
  gap: 0.75rem;
}

.form-field {
  display: flex;
  flex-direction: column;
  gap: 0.25rem;
}

.form-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.75rem;
  margin-top: 0.25rem;
}

.idempotency-hint {
  font-size: 0.75rem;
  color: #6b7280;
}

.sse-output {
  margin: 0;
  padding: 0.75rem;
  border-radius: 0.375rem;
  background-color: #111827;
  color: #f9fafb;
  font-size: 0.8125rem;
  line-height: 1.45;
  overflow-x: auto;
  min-height: 4rem;
}

.btn {
  padding: 0.5rem 0.875rem;
  border: 1px solid #d1d5db;
  border-radius: 0.375rem;
  font-size: 0.875rem;
  font-weight: 500;
  cursor: pointer;
  background-color: #ffffff;
  color: #111827;
}

.btn:disabled {
  opacity: 0.6;
  cursor: not-allowed;
}

.btn-primary {
  background-color: #1d4ed8;
  border-color: #1d4ed8;
  color: #ffffff;
}

.btn-secondary {
  background-color: #f3f4f6;
  border-color: #d1d5db;
  color: #111827;
}

.btn-danger {
  background-color: #dc2626;
  border-color: #dc2626;
  color: #ffffff;
}

.btn-small {
  padding: 0.25rem 0.5rem;
  font-size: 0.75rem;
}
</style>
