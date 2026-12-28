import type {
  BusinessRule,
  CheckoutPayload,
  GraphPayload,
  LoadTestResult,
  MetricsResponse,
  ParityDiffResult,
  PluginConfig,
} from './types';

const API_BASE = 'http://localhost:8000';

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return (await res.json()) as T;
}

export async function dualRunCheckout(payload: CheckoutPayload): Promise<{
  checkout: ParityDiffResult;
  parity_pct: number;
  mismatch_count: number;
  plugins: PluginConfig;
  recent_invoices: Array<Record<string, unknown>>;
}> {
  return requestJson('/api/checkout/dual-run', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function fetchGraph(): Promise<GraphPayload> {
  return requestJson('/api/graph');
}

export async function fetchMetrics(): Promise<MetricsResponse> {
  return requestJson('/api/metrics');
}

export async function runHarness(): Promise<{
  total: number;
  strict_matches: number;
  intentional_deltas: number;
  mismatches: number;
  parity_pct: number;
  results: ParityDiffResult[];
}> {
  return requestJson('/api/harness/run', { method: 'POST' });
}

export async function extractRules(live = false): Promise<{
  source: string;
  rules: BusinessRule[];
}> {
  return requestJson(`/api/pipeline/extract-rules?live=${live}`, { method: 'POST' });
}

export async function approveRules(
  updates: Array<{
    rule_id: string;
    status: BusinessRule['status'];
    plain_english?: string;
    condition?: string;
    action?: string;
  }>
): Promise<{ rules: BusinessRule[] }> {
  return requestJson('/api/pipeline/approve-rules', {
    method: 'POST',
    body: JSON.stringify({ updates }),
  });
}

export async function translateMappings(live = false): Promise<{ source: string }> {
  return requestJson(`/api/pipeline/translate?live=${live}`, { method: 'POST' });
}

export async function repairNodeWithGemini(req: {
  rule_id: string;
  failing_payload?: Record<string, unknown> | null;
  field_diffs?: unknown[];
}): Promise<{
  repair: {
    rule_id: string;
    source: string;
    patched_file: string;
    patched_code: string;
    steps: string[];
  };
  before_parity_pct: number;
  after_parity_pct: number;
  before_mismatches: number;
  after_mismatches: number;
  graph: GraphPayload;
}> {
  return requestJson('/api/pipeline/repair', {
    method: 'POST',
    body: JSON.stringify(req),
  });
}

export async function updatePlugins(config: PluginConfig): Promise<PluginConfig> {
  return requestJson('/api/plugins', {
    method: 'POST',
    body: JSON.stringify(config),
  });
}

export async function runLoadTest(totalRequests = 1000): Promise<LoadTestResult> {
  return requestJson('/api/benchmark/load-test', {
    method: 'POST',
    body: JSON.stringify({ total_requests: totalRequests }),
  });
}

export async function approveDelta(testId: string, approved: boolean): Promise<{ approved_deltas: string[] }> {
  return requestJson('/api/audit/approve-delta', {
    method: 'POST',
    body: JSON.stringify({ test_id: testId, approved }),
  });
}

export async function resetDemoBug(): Promise<{
  reset: {
    rule_id: string;
    coupon_code: string;
    reset_file: string;
    status: string;
  };
  parity_pct: number;
  mismatch_count: number;
  graph: GraphPayload;
}> {
  return requestJson('/api/demo/reset-bug', {
    method: 'POST',
  });
}

export interface CSampleInfo {
  name: string;
  loc: number;
  has_io: boolean;
  has_secret: boolean;
  c_code: string;
}

export interface UnifiedProofManifest {
  module_name: string;
  source_sha256?: string;
  translation_sha256?: string;
  translation_source?: string;
  scrubbed_secrets: Array<{ placeholder?: string; type?: string; line?: number }>;
  mutable_state_detected?: string[];
  total_cases_run: number;
  passed: number;
  failed: number;
  ub_flagged: number;
  quarantined: number;
  gcov_percent: number | null;
  retries_used: number;
  test_seed?: number;
  execution_mode?: string;
  isolation_status?: string;
  sha256_hash: string;
  ed25519_signature: string;
  signing_key_id: string;
  signing_key_mode?: string;
  sealed_at_utc: string;
}

export interface CAnalysisResult {
  module_name: string;
  verdict: 'MATCH' | 'MISMATCH' | 'NO_RELIABLE_ANSWER' | 'QUARANTINED_NOT_TESTED';
  engine?: string;
  execution_mode?: string;
  isolation_status?: string;
  translation_source?: string;
  mutable_state_detected?: string[];
  scrubbed_c: string;
  scrubbed_secrets: Array<{ placeholder?: string; type?: string; line?: number }>;
  flagged_stubs: Array<{ call?: string; line?: number; function?: string }>;
  c_code: string;
  python_code: string;
  passed: number;
  failed: number;
  total: number;
  ub_flagged: number;
  ub_examples?: Array<Record<string, unknown>>;
  gcov_percent: number | null;
  runtime_ms?: number;
  retries_used: number;
  repair_trace: Array<{
    retry: number;
    passed_before: number;
    total: number;
    counterexample: Record<string, unknown> | null;
  }>;
  failures: Array<Record<string, unknown>>;
  compile_error?: string | null;
  manifest: UnifiedProofManifest;
}

export const AUDIT_BUNDLE_URL = `${API_BASE}/api/audit/bundle`;

export async function fetchCSamples(): Promise<{ samples: CSampleInfo[] }> {
  return requestJson('/api/verimodern/samples');
}

export async function analyzeCModule(
  moduleName: string,
  testCount: 50 | 500 | 2000 = 50,
  cCode?: string
): Promise<CAnalysisResult> {
  return requestJson('/api/verimodern/analyze', {
    method: 'POST',
    body: JSON.stringify({
      module_name: moduleName,
      test_count: testCount,
      ...(cCode !== undefined ? { c_code: cCode } : {}),
    }),
  });
}

export async function fetchBenchmarks(): Promise<{
  mutation: {
    total_mutants: number;
    verimodern_killed: number;
    verimodern_kill_rate_pct: number;
    compile_only_killed: number;
    compile_only_kill_rate_pct: number;
    mutants: Array<{
      id: string;
      module: string;
      category: string;
      description: string;
      compile_only_caught: boolean;
      verimodern_killed: boolean;
    }>;
  };
}> {
  return requestJson('/api/verimodern/benchmarks');
}

export async function fetchProofManifest(): Promise<UnifiedProofManifest> {
  return requestJson('/api/verimodern/manifest');
}

export interface CManifestCheckoutResponse {
  module_name: string;
  sample_label: string;
  injected_bug_note: string;
  payable_paise: number;
  payable_rupees: number;
  manifest_sha256: string;
  signing_key_mode: string;
  execution_mode: string;
  isolation_status: string;
  verdict: string;
  passed: number;
  total: number;
  gcov_percent: number | null;
  retries_used: number;
}

export async function runCheckoutFromCManifest(body: {
  subtotal_paise: number;
  bbd20: boolean;
  hdfc10: boolean;
  supercoins_paise: number;
  test_count?: number;
}): Promise<CManifestCheckoutResponse> {
  return requestJson('/api/checkout/run-from-c-manifest', {
    method: 'POST',
    body: JSON.stringify(body),
  });
}
