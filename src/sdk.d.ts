export interface PickHealthyOptions {
  apiUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export interface PickHealthyResult {
  provider: string;
  status: string;
  divergence: boolean;
  latency_ms?: number | null;
  checked_at?: string;
  fallback_used: boolean;
  all_degraded?: boolean;
  reason?: string;
  error?: string;
  results?: unknown[];
}

export interface FetchMcpToolsHashOptions {
  timeoutMs?: number;
  headers?: Record<string, string>;
  fetchFn?: typeof fetch;
}

export interface McpToolsHashResult {
  url: string;
  sha256: string;
  tool_count: number;
  tool_names: string[];
  checked_at: string;
}

export interface AssertMcpHashResult extends McpToolsHashResult {
  ok: true;
  expected_sha256: string;
}

export function canonicalizeJson(value: unknown): string;
export function computeMcpManifestHash(tools: readonly Record<string, unknown>[]): string;
export function fetchMcpToolsHash(
  mcpUrl: string,
  options?: FetchMcpToolsHashOptions,
): Promise<McpToolsHashResult>;
export function assertMcpHash(
  mcpUrl: string,
  expectedSha256: string,
  options?: FetchMcpToolsHashOptions,
): Promise<AssertMcpHashResult>;
export function pickHealthy(
  providers: readonly string[],
  options?: PickHealthyOptions,
): Promise<PickHealthyResult>;
