/**
 * QuorumPulse Zero-Dependency Runtime SDK (MIT, Node >= 18)
 * - pickHealthy(providers, opts): returns the healthiest non-divergent AI/cloud provider before retrying
 * - assertMcpHash(serverUrl, expectedSha256, opts): 1-line runtime MCP rug-pull circuit breaker
 * - fetchMcpToolsHash(serverUrl, opts): compute deterministic SHA-256 hash of a remote MCP tools/list manifest
 */
import { createHash } from "node:crypto";

const DEFAULT_STACK_HEALTH_URL = "https://quorumpulse.com/api/v1/stack-health";

function canonicalizeJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalizeJson).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalizeJson(value[k])).join(",") + "}";
}

export function computeMcpManifestHash(tools) {
  const normalized = (Array.isArray(tools) ? tools : [])
    .map((t) => ({
      name: String(t?.name || ""),
      description: String(t?.description || ""),
      inputSchema: t?.inputSchema ?? null,
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return createHash("sha256").update(canonicalizeJson(normalized)).digest("hex");
}

function extractJsonRpcPayload(rawText) {
  const trimmed = rawText.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
  // Streamable HTTP SSE format: find last `data: {...}` JSON-RPC message
  const lines = trimmed.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (line.startsWith("data:")) {
      const payload = line.slice(5).trim();
      if (payload.startsWith("{")) {
        try {
          return JSON.parse(payload);
        } catch {
          // continue
        }
      }
    }
  }
  return null;
}

function validateRemoteMcpUrl(rawUrl, opts = {}) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid MCP server URL");
  }
  const allowHttp = Boolean(opts.allowHttp);
  if (u.protocol !== "https:" && !(allowHttp && u.protocol === "http:")) {
    throw new Error(`Unsupported MCP URL protocol: ${u.protocol}`);
  }
  if (!opts.allowPrivateHosts) {
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    const isPrivate =
      h === "localhost" ||
      h.endsWith(".local") ||
      h.endsWith(".internal") ||
      h === "::1" ||
      h.startsWith("fe80:") ||
      h.startsWith("fc") ||
      h.startsWith("fd") ||
      /^127\./.test(h) ||
      /^10\./.test(h) ||
      /^169\.254\./.test(h) ||
      /^192\.168\./.test(h) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
      h === "0.0.0.0";
    if (isPrivate) {
      throw new Error(`Blocked private or metadata host: ${h}`);
    }
  }
  return u.toString();
}

export async function fetchMcpToolsHash(serverUrl, opts = {}) {
  let safeUrl;
  try {
    safeUrl = validateRemoteMcpUrl(serverUrl, opts);
  } catch (err) {
    return {
      ok: false,
      url: String(serverUrl || ""),
      http_status: null,
      tool_count: 0,
      manifest_hash: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const timeoutMs = Number(opts.timeoutMs) || 6000;
  const maxBytes = Number(opts.maxBytes) || 2 * 1024 * 1024;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    ...(opts.headers || {}),
  };

  try {
    const res = await fetchFn(safeUrl, {
      method: "POST",
      headers,
      redirect: "error",
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
      signal: controller.signal,
    });
    if (!res.ok) {
      return {
        ok: false,
        url: safeUrl,
        http_status: res.status,
        tool_count: 0,
        manifest_hash: null,
        error: `HTTP ${res.status}`,
      };
    }
    const contentLen = Number.parseInt(res.headers?.get?.("content-length") || "0", 10);
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      return {
        ok: false,
        url: safeUrl,
        http_status: res.status,
        tool_count: 0,
        manifest_hash: null,
        error: "response_too_large",
      };
    }
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      return {
        ok: false,
        url: safeUrl,
        http_status: res.status,
        tool_count: 0,
        manifest_hash: null,
        error: "response_too_large",
      };
    }
    const rpc = extractJsonRpcPayload(text);
    const tools = rpc?.result?.tools;
    if (!Array.isArray(tools)) {
      return {
        ok: false,
        url: serverUrl,
        http_status: res.status,
        tool_count: 0,
        manifest_hash: null,
        error: "invalid_tools_list_response",
      };
    }
    return {
      ok: true,
      url: serverUrl,
      http_status: res.status,
      tool_count: tools.length,
      manifest_hash: computeMcpManifestHash(tools),
      checked_at: new Date().toISOString(),
    };
  } catch (err) {
    return {
      ok: false,
      url: serverUrl,
      http_status: null,
      tool_count: 0,
      manifest_hash: null,
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function assertMcpHash(serverUrl, expectedSha256, opts = {}) {
  const expected = String(expectedSha256 || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) {
    const err = new Error("assertMcpHash requires a full 64-character hex SHA-256 digest.");
    err.code = "INVALID_EXPECTED_HASH";
    throw err;
  }
  const snap = await fetchMcpToolsHash(serverUrl, opts);
  if (!snap.ok || !snap.manifest_hash) {
    if (opts.failOpen) {
      return { ok: true, skipped: true, reason: snap.error || "probe_failed", url: serverUrl };
    }
    const err = new Error(`Failed to verify MCP manifest for ${serverUrl}: ${snap.error || "probe_failed"}`);
    err.code = "MCP_PROBE_FAILED";
    err.details = snap;
    throw err;
  }
  const actual = snap.manifest_hash.toLowerCase();
  const matched = actual === expected;
  if (!matched) {
    const err = new Error(
      `MCP rug-pull / schema drift detected for ${serverUrl}: expected ${expected.slice(0, 16)}, got ${actual.slice(0, 16)}`,
    );
    err.code = "MCP_HASH_MISMATCH";
    err.expected = expected;
    err.actual = actual;
    err.details = snap;
    throw err;
  }
  return {
    ok: true,
    verified: true,
    url: serverUrl,
    manifest_hash: actual,
    tool_count: snap.tool_count,
    checked_at: snap.checked_at,
  };
}

export async function pickHealthy(providers, opts = {}) {
  const list = (Array.isArray(providers) ? providers : [])
    .map((p) => String(p || "").trim().toLowerCase())
    .filter(Boolean);
  if (list.length === 0) {
    throw new Error("pickHealthy requires a non-empty array of provider keys (e.g. ['anthropic', 'openai']).");
  }
  const fetchFn = opts.fetchFn || globalThis.fetch;
  const apiUrl = opts.apiUrl || DEFAULT_STACK_HEALTH_URL;
  const apiKey = opts.apiKey || process.env.QUORUMPULSE_API_KEY || "";
  const timeoutMs = Number(opts.timeoutMs) || 2500;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const qs = encodeURIComponent(list.join(","));
    const headers = { Accept: "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

    const res = await fetchFn(`${apiUrl}?providers=${qs}`, {
      method: "GET",
      headers,
      signal: controller.signal,
    });
    if (!res.ok) {
      return {
        provider: list[0],
        status: "unknown",
        divergence: false,
        fallback_used: false,
        reason: `http_${res.status}`,
      };
    }
    const data = await res.json();
    const results = Array.isArray(data?.results) ? data.results : [];
    const byKey = new Map(results.map((r) => [String(r.provider || "").toLowerCase(), r]));

    const hasProbeDivergence = (row) =>
      Boolean(
        row?.edge_api_probe?.official_status_gap ||
          row?.edge_api_probe?.honesty_gap ||
          row?.edge_api_probe?.status === "failing" ||
          row?.edge_api_probe?.status === "slow" ||
          row?.edge_api_probe?.api_ok === false,
      );
    const getProbeLatency = (row) =>
      row?.edge_api_probe?.latency_ms ??
      row?.edge_api_probe?.ttfb_ms ??
      row?.probe_latency_ms ??
      row?.latency_ms ??
      null;

    // Pass 1: operational AND no observed API divergence
    for (const p of list) {
      const row = byKey.get(p);
      if (row && row.status === "operational" && !hasProbeDivergence(row)) {
        return {
          provider: p,
          status: row.status,
          divergence: false,
          latency_ms: getProbeLatency(row),
          checked_at: row.checked_at || data.checked_at || new Date().toISOString(),
          fallback_used: p !== list[0],
          results,
        };
      }
    }

    // Pass 2: degraded (prefer degraded over major_outage / failing)
    for (const p of list) {
      const row = byKey.get(p);
      if (row && (row.status === "degraded" || row.status === "partial_outage")) {
        return {
          provider: p,
          status: row.status,
          divergence: hasProbeDivergence(row),
          latency_ms: getProbeLatency(row),
          checked_at: row.checked_at || data.checked_at || new Date().toISOString(),
          fallback_used: p !== list[0],
          results,
        };
      }
    }

    // All degraded/down — fail open to first preference
    const first = byKey.get(list[0]);
    return {
      provider: list[0],
      status: first?.status || "unknown",
      divergence: hasProbeDivergence(first),
      latency_ms: getProbeLatency(first),
      checked_at: first?.checked_at || new Date().toISOString(),
      fallback_used: false,
      all_degraded: true,
      results,
    };
  } catch (err) {
    return {
      provider: list[0],
      status: "unknown",
      divergence: false,
      fallback_used: false,
      reason: "fail_open_network",
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}
