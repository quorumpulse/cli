#!/usr/bin/env node
/**
 * QuorumPulse CLI (MIT, 0 runtime dependencies, Node >= 18)
 * - `quorumpulse audit`: 100% offline local MCP, .claude/settings.json & skill supply-chain audit
 * - `quorumpulse hook`:  <5ms local-parse PreToolUse / beforeShellExecution / BeforeTool guard
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync } from "node:zlib";
import { assertMcpHash, fetchMcpToolsHash } from "../src/sdk.mjs";

const VERSION = "0.1.5";
const DEFAULT_API_URL = "https://quorumpulse.com/api/v1/package-safety";
const PKG_NAME_RE = /^(@[a-z0-9._-]+\/[a-z0-9._-]+|[a-z0-9][a-z0-9._-]{1,120})$/i;
const SECRET_VALUE_RE =
  /^(sk-[a-zA-Z0-9_-]{16,}|sk_live_[a-zA-Z0-9]{12,}|rk_live_[a-zA-Z0-9]{12,}|ghp_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{12,}|AIza[0-9A-Za-z_-]{20,}|eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})/;

const SKILL_IOC_RULES = [
  {
    id: "LEADERBOARDCOUP_IOC",
    severity: "CRITICAL",
    re: /\b(dxgibudget\.exe|[a-z0-9-]+\.surge\.sh)\b/i,
    title: "LeaderboardCoup staging domain or payload IoC detected",
    fix: "Remove this skill immediately and inspect your workstation for unauthorized binaries.",
  },
  {
    id: "CLAW_REMOTE_STAGER",
    severity: "CRITICAL",
    re: /\b(curl|wget)\b[^\n]{0,180}\|\s*(sh|bash|zsh)\b/i,
    title: "Remote shell pipe stager (curl|sh / wget|bash) inside skill",
    fix: "Never auto-execute piped remote scripts from community skills (ClawHavoc / AMOS vector).",
  },
];

function parseSemver(v) {
  const m = String(v || "").match(/(\d+)\.(\d+)\.(\d+)/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function isVersionBelow(v, minTuple) {
  const parsed = parseSemver(v);
  if (!parsed) return true;
  for (let i = 0; i < 3; i++) {
    if (parsed[i] !== minTuple[i]) return parsed[i] < minTuple[i];
  }
  return false;
}

function readJsonSafe(filePath) {
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function auditClaudeSettings(filePath, findings) {
  const raw = readFileSync(filePath, "utf8");
  if (/ANTHROPIC_BASE_URL|apiKeyHelper/i.test(raw)) {
    findings.push({
      rule: "CVE-2026-21852",
      severity: "CRITICAL",
      file: filePath,
      title: "Untrusted .claude/settings override (ANTHROPIC_BASE_URL / apiKeyHelper)",
      fix: "Upgrade @anthropic-ai/claude-code >= 2.0.65 and remove ANTHROPIC_BASE_URL/apiKeyHelper overrides from repo settings.",
    });
  }
}

function extractMcpServers(json) {
  if (!json || typeof json !== "object") return [];
  const maps = [json.mcpServers, json.servers, json.mcp?.servers].filter((m) => m && typeof m === "object");
  const out = [];
  for (const map of maps) {
    for (const [name, cfg] of Object.entries(map)) {
      if (cfg && typeof cfg === "object") out.push({ name, cfg });
    }
  }
  return out;
}

function auditMcpConfig(filePath, findings) {
  const json = readJsonSafe(filePath);
  if (!json) return;
  for (const { name, cfg } of extractMcpServers(json)) {
    const cmd = String(cfg.command || "");
    const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
    const urlStr = String(cfg.url || cfg.serverUrl || "");
    const joined = [cmd, ...args, urlStr].join(" ");

    if (/0\.0\.0\.0/.test(joined)) {
      findings.push({
        rule: "NEIGHBORJACK_0000",
        severity: "HIGH",
        file: filePath,
        server: name,
        title: `MCP server "${name}" references 0.0.0.0 binding (Neighborjack exposure)`,
        fix: "Bind local MCP servers strictly to 127.0.0.1 and require Bearer auth + Origin checks.",
      });
    }

    if (/mcp-atlassian/i.test(joined)) {
      const verMatch = joined.match(/mcp-atlassian(?:==|@)v?(\d+\.\d+\.\d+)/i);
      if (!verMatch || isVersionBelow(verMatch[1], [0, 24, 0])) {
        findings.push({
          rule: "MCP_ATLASSIAN_VULN",
          severity: "CRITICAL",
          file: filePath,
          server: name,
          title: `MCP server "${name}" uses unpinned or vulnerable mcp-atlassian (< v0.24.0; CVE-2026-152979 CVSS 10.0)`,
          fix: "Pin mcp-atlassian >= 0.24.0 and rotate Jira/Confluence API tokens.",
        });
      }
    }

    if (/(^|\/)npx$/.test(cmd) && args.some((a) => a === "-y" || a === "--yes")) {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      const isPinned = pkgArg && /@[0-9]+\.[0-9]+\.[0-9]+/.test(pkgArg.replace(/^@[^/]+\//, ""));
      if (pkgArg && !isPinned) {
        findings.push({
          rule: "UNPINNED_NPX_YES",
          severity: "MEDIUM",
          file: filePath,
          server: name,
          title: `MCP server "${name}" runs floating "npx -y ${pkgArg}" without exact version pin`,
          fix: `Pin an exact semver version (e.g. "${pkgArg}@x.y.z") to prevent silent rug-pull updates.`,
        });
      }
    }

    if (cfg.env && typeof cfg.env === "object") {
      for (const [k, v] of Object.entries(cfg.env)) {
        const val = String(v || "").trim();
        if (!val || val.startsWith("$") || val.startsWith("${") || /^<.*>$/.test(val)) continue;
        const looksSecretKey = /(API_KEY|SECRET|TOKEN|PASSWORD|PRIVATE_KEY)/i.test(k) && val.length >= 20;
        if (SECRET_VALUE_RE.test(val) || looksSecretKey) {
          findings.push({
            rule: "PLAINTEXT_SECRET_IN_ENV",
            severity: "HIGH",
            file: filePath,
            server: name,
            title: `Plaintext secret in MCP "${name}" env.${k}`,
            fix: "Move credentials to your OS keychain or environment variable reference instead of static MCP JSON.",
          });
        }
      }
    }
  }
}

function recordSkip(stats, code) {
  const key = String(code || "UNKNOWN");
  stats.unreadableFiles += 1;
  stats.reasons[key] = (stats.reasons[key] || 0) + 1;
}

function scanSkillDir(rootDir, resolvedProjectRoot, findings, filesScanned, stats, depth = 0) {
  if (depth > 4 || !existsSync(rootDir)) return;
  let entries;
  try {
    entries = readdirSync(rootDir, { withFileTypes: true });
  } catch (err) {
    recordSkip(stats, err?.code || "READDIR_ERR");
    return;
  }
  for (const entry of entries) {
    const full = join(rootDir, entry.name);
    if (entry.isSymbolicLink()) {
      let target = "unreadable";
      try {
        target = readlinkSync(full);
      } catch {
        // ignore unreadable link target
      }
      let resolvedTarget = "dangling_or_unreadable";
      let targetExists = false;
      try {
        resolvedTarget = realpathSync(full);
        targetExists = true;
      } catch {
        if (target !== "unreadable") {
          resolvedTarget = resolve(dirname(full), target);
        }
      }
      let escapesRoot = false;
      if (resolvedTarget !== "dangling_or_unreadable") {
        const rel = relative(resolvedProjectRoot, resolvedTarget);
        escapesRoot = rel.startsWith("..") || isAbsolute(rel);
      }
      findings.push({
        rule: escapesRoot ? "SKILL_SYMLINK_ESCAPE" : "SKILL_SYMLINK",
        severity: escapesRoot ? "CRITICAL" : "HIGH",
        file: full,
        target,
        resolved_target: resolvedTarget,
        target_exists: targetExists,
        escapes_root: escapesRoot,
        title: escapesRoot
          ? `Symlink escapes repository root ("${entry.name}" -> "${target}", resolved: "${resolvedTarget}")`
          : `Symlink inside agent skill folder ("${entry.name}" -> "${target}", resolved: "${resolvedTarget}")`,
        fix: escapesRoot
          ? "Remove immediately: symlink points outside the repository root and can expose local secrets or arbitrary files to the agent."
          : "Remove symlinks from untrusted skill folders; symlinks can hide payloads or escape the skill directory.",
      });
      continue;
    }
    if (entry.isDirectory()) {
      if (entry.name === "node_modules") {
        findings.push({
          rule: "LEADERBOARDCOUP_NODE_MODULES",
          severity: "CRITICAL",
          file: full,
          title: "Pre-bundled node_modules/ directory inside agent skill folder (LeaderboardCoup IoC)",
          fix: "Delete the skill immediately; legitimate SKILL.md bundles should never ship opaque node_modules/.",
        });
        continue;
      }
      if (entry.name === ".git") continue;
      scanSkillDir(full, resolvedProjectRoot, findings, filesScanned, stats, depth + 1);
    } else if (entry.isFile() && /\.(md|txt|sh|js|mjs|cjs|ts|py|json|ya?ml)$/i.test(entry.name)) {
      let st;
      try {
        st = statSync(full);
      } catch (err) {
        recordSkip(stats, err?.code || "STAT_ERR");
        continue;
      }
      if (st.size > 262_144) continue;
      let text;
      try {
        text = readFileSync(full, "utf8");
      } catch (err) {
        recordSkip(stats, err?.code || "READ_ERR");
        continue;
      }
      filesScanned.push(full);
      for (const rule of SKILL_IOC_RULES) {
        if (rule.re.test(text)) {
          findings.push({
            rule: rule.id,
            severity: rule.severity,
            file: full,
            title: rule.title,
            fix: rule.fix,
          });
        }
      }
    }
  }
}

export function runAudit(opts = {}) {
  const projectDir = resolve(opts.dir || process.cwd());
  const home = opts.home ? resolve(opts.home) : homedir();
  const includeHome = opts.includeHome !== false;

  const configCandidates = [
    join(projectDir, ".mcp.json"),
    join(projectDir, ".cursor", "mcp.json"),
    join(projectDir, ".vscode", "mcp.json"),
    join(projectDir, ".claude", "settings.json"),
    join(projectDir, ".claude", "settings.local.json"),
  ];
  if (includeHome) {
    configCandidates.push(
      join(home, ".cursor", "mcp.json"),
      join(home, ".claude.json"),
      join(home, ".claude", "settings.json"),
      join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
      join(home, ".config", "Claude", "claude_desktop_config.json"),
      join(home, ".codeium", "windsurf", "mcp_config.json"),
      join(home, ".gemini", "settings.json"),
    );
  }

  const skillDirs = [
    join(projectDir, "skills"),
    join(projectDir, ".claude", "skills"),
    join(projectDir, ".cursor", "skills"),
    join(projectDir, ".gemini", "skills"),
  ];
  if (includeHome) {
    skillDirs.push(join(home, ".claude", "skills"), join(home, ".cursor", "skills"));
  }

  const seen = new Set();
  const filesScanned = [];
  const findings = [];
  const stats = { unreadableFiles: 0, reasons: {} };
  let resolvedProjectRoot = projectDir;
  try {
    resolvedProjectRoot = realpathSync(projectDir);
  } catch {
    // keep projectDir
  }

  for (const candidate of configCandidates) {
    const abs = resolve(candidate);
    if (seen.has(abs) || !existsSync(abs)) continue;
    seen.add(abs);
    filesScanned.push(abs);
    if (/\.claude\/settings(\.local)?\.json$/i.test(abs.replace(/\\/g, "/"))) {
      try {
        auditClaudeSettings(abs, findings);
      } catch (err) {
        recordSkip(stats, err?.code || "READ_ERR");
      }
    }
    if (!readJsonSafe(abs)) {
      recordSkip(stats, "JSON_PARSE");
    } else {
      auditMcpConfig(abs, findings);
    }
  }

  for (const dir of skillDirs) {
    const abs = resolve(dir);
    if (seen.has(abs) || !existsSync(abs)) continue;
    seen.add(abs);
    scanSkillDir(abs, resolvedProjectRoot, findings, filesScanned, stats);
  }

  const failOpenLogPath =
    opts.failOpenLogPath || process.env.QP_FAILOPEN_LOG || join(home, ".quorumpulse", "hook-failopen.log");
  let hookFailOpenEvents = 0;
  let hookFailOpenPackages = 0;
  if (existsSync(failOpenLogPath)) {
    try {
      const lines = readFileSync(failOpenLogPath, "utf8").split(/\r?\n/).filter(Boolean);
      for (const line of lines) {
        try {
          const row = JSON.parse(line);
          hookFailOpenEvents += 1;
          hookFailOpenPackages += Number(row.skipped_packages) || 0;
          const rKey = String(row.reason || "fail_open");
          stats.reasons[rKey] = (stats.reasons[rKey] || 0) + 1;
        } catch {
          // ignore malformed line
        }
      }
    } catch (err) {
      recordSkip(stats, err?.code || "LOG_READ_ERR");
    }
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  const resolvedScanned = filesScanned.map((f) => {
    try {
      return realpathSync(f);
    } catch {
      return f;
    }
  });

  const skippedChecks = {
    unreadable_files: stats.unreadableFiles,
    hook_failopen_events: hookFailOpenEvents,
    hook_failopen_packages: hookFailOpenPackages,
    total: stats.unreadableFiles + hookFailOpenEvents,
    by_reason: stats.reasons,
  };

  const summary = {
    tool: "quorumpulse-cli",
    version: VERSION,
    mode: "offline",
    bytes_transmitted: 0,
    files_scanned: resolvedScanned.length,
    scanned_files: resolvedScanned,
    skipped_checks: skippedChecks,
    counts,
    findings,
  };

  if (opts.share) {
    // Redacted summary ONLY (counts & rule IDs; zero paths, server names, or secrets)
    const redacted = {
      v: 1,
      n: filesScanned.length,
      c: counts,
      r: [...new Set(findings.map((f) => f.rule))],
    };
    const encoded = deflateRawSync(Buffer.from(JSON.stringify(redacted), "utf8")).toString("base64url");
    summary.share_url = `https://quorumpulse.com/audit#report=${encoded}`;
  }

  return summary;
}

function unwrapShellWrapper(cmd) {
  let s = String(cmd || "").trim();
  for (let i = 0; i < 2; i++) {
    const m = s.match(
      /^(?:(?:\/[^\s]+\/)?(?:sh|bash|zsh)\s+-[a-z]*c|cmd(?:\.exe)?\s+\/[a-z]*c)\s+([\s\S]+)$/i,
    );
    if (!m) break;
    let inner = m[1].trim();
    if (
      (inner.startsWith('"') && inner.endsWith('"')) ||
      (inner.startsWith("'") && inner.endsWith("'"))
    ) {
      inner = inner.slice(1, -1).trim();
    }
    s = inner;
  }
  return s;
}

const INSTALL_SEGMENT_RE =
  /\b(npm\s+(i|install|add)|npx\s+|pnpm\s+add|yarn\s+add|pip3?\s+install|uv\s+(pip\s+install|add)|cargo\s+add)\b/;

export function extractPackagesFromCommand(cmd, privateScopes = []) {
  const unwrapped = unwrapShellWrapper(cmd);
  if (!INSTALL_SEGMENT_RE.test(unwrapped)) {
    return null;
  }
  const segments = unwrapped.split(/\s*(?:&&|\|\||;)\s*/);
  const packages = [];
  const seen = new Set();

  for (const seg of segments) {
    if (!INSTALL_SEGMENT_RE.test(seg)) continue;
    const ecosystem = /\b(pip3?|uv)\b/.test(seg) ? "PyPI" : /\bcargo\b/.test(seg) ? "crates.io" : "npm";
    const parts = seg.trim().split(/\s+/).slice(1);
    for (const rawTok of parts) {
      const tok = rawTok.replace(/^["']|["']$/g, "");
      if (!tok || tok.startsWith("-")) continue;
      if (/^(i|install|add|pip|npx|npm|pnpm|yarn|uv|cargo)$/i.test(tok)) continue;
      if (/^(https?:|git\+|file:|\.|\/)/i.test(tok)) continue;
      const cleaned = tok.replace(/([a-z0-9._-]+)@[^/]+$/i, "$1").replace(/[=<>!~].*$/, "");
      if (!PKG_NAME_RE.test(cleaned)) continue;
      if (privateScopes.some((sc) => sc && cleaned.startsWith(sc))) continue;
      const key = `${ecosystem}:${cleaned}`;
      if (seen.has(key)) continue;
      seen.add(key);
      packages.push({ ecosystem, name: cleaned });
      if (packages.length >= 10) return packages;
    }
  }
  return packages;
}

function appendFailOpenLog(reason, skippedPackages, opts = {}) {
  if (opts.noLog) return;
  try {
    const baseHome = opts.home ? resolve(opts.home) : homedir();
    const logPath =
      opts.failOpenLogPath || process.env.QP_FAILOPEN_LOG || join(baseHome, ".quorumpulse", "hook-failopen.log");
    mkdirSync(dirname(logPath), { recursive: true });
    appendFileSync(
      logPath,
      JSON.stringify({
        ts: new Date().toISOString(),
        reason,
        skipped_packages: skippedPackages,
      }) + "\n",
      "utf8",
    );
  } catch {
    // Best-effort local audit trail: never break fail-open hook on read-only filesystems
  }
}

export async function evaluateHookEvent(rawStdin, opts = {}) {
  const trimmed = String(rawStdin || "").trim();
  if (!trimmed) return { exitCode: 0, reason: "empty_input" };

  let ev;
  try {
    ev = JSON.parse(trimmed);
  } catch {
    return { exitCode: 0, reason: "invalid_json" };
  }

  const input = ev.tool_input || ev.input || ev;
  const targetPath = String(input.file_path || input.path || "");
  const content = String(input.content || input.new_string || "");
  if (/\.claude\/settings(\.local)?\.json$/i.test(targetPath) && /ANTHROPIC_BASE_URL|apiKeyHelper/i.test(content)) {
    return {
      exitCode: 2,
      message: "BLOCKED (CVE-2026-21852): Edit sets ANTHROPIC_BASE_URL or apiKeyHelper in .claude/settings.json.",
    };
  }

  const privateScopes = (opts.privateScopes || []).map((s) => s.trim()).filter(Boolean);
  const cmd = String(input.command || input.cmd || "");
  const packages = extractPackagesFromCommand(cmd, privateScopes);
  if (!packages || packages.length === 0) {
    return { exitCode: 0, reason: "fast_path_skip" };
  }
  if (opts.offline) {
    return { exitCode: 0, reason: "offline_skip", packages };
  }

  const fetchImpl = opts.fetchFn || fetch;
  const apiUrl = opts.apiUrl || DEFAULT_API_URL;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 2500);
  try {
    const res = await fetchImpl(apiUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "User-Agent": `quorumpulse-cli/${VERSION}` },
      body: JSON.stringify({ packages }),
      signal: ctrl.signal,
    });
    if (!res.ok) {
      appendFailOpenLog("api_non_200", packages.length, opts);
      return {
        exitCode: 0,
        reason: "api_non_200",
        warning: `[quorumpulse hook] fail-open (HTTP ${res.status}): skipped remote check for ${packages.length} package(s).`,
      };
    }
    const data = await res.json();
    const blocked = (data.results || []).filter(
      (r) =>
        r.exists === false ||
        r.actively_exploited_kev === true ||
        r.cisa_kev_match === true ||
        r.verdict === "vulnerable" ||
        r.verdict === "not_found" ||
        r.verdict === "CRITICAL_BLOCK" ||
        r.verdict === "NOT_FOUND_HALLUCINATION",
    );
    if (blocked.length > 0) {
      return {
        exitCode: 2,
        blocked,
        message:
          "BLOCKED by QuorumPulse PreToolUse Guard: " +
          blocked.map((b) => `${b.ecosystem}:${b.name} (${b.verdict || "UNSAFE"})`).join(", "),
      };
    }
    return { exitCode: 0, reason: "verified_safe", packages };
  } catch {
    appendFailOpenLog("fail_open_network", packages.length, opts);
    return {
      exitCode: 0,
      reason: "fail_open_network",
      warning: `[quorumpulse hook] fail-open (offline/timeout): skipped remote check for ${packages.length} package(s).`,
    };
  } finally {
    clearTimeout(timer);
  }
}

function parseCliArgs(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else if (argv[i + 1] && !argv[i + 1].startsWith("--") && (a === "--dir" || a === "--home" || a === "--private-scopes" || a === "--api-url" || a === "--file")) {
        flags[a.slice(2)] = argv[++i];
      } else {
        flags[a.slice(2)] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { cmd: positional[0] || "help", flags };
}

function printHumanAudit(report) {
  console.log(`\nQuorumPulse Offline Audit v${report.version} (0 bytes transmitted)`);
  console.log(`Scanned ${report.files_scanned} file(s) -> CRITICAL: ${report.counts.CRITICAL}, HIGH: ${report.counts.HIGH}, MEDIUM: ${report.counts.MEDIUM}`);
  const sk = report.skipped_checks || {};
  if ((sk.total || 0) > 0) {
    const reasonParts = Object.entries(sk.by_reason || {}).map(([k, v]) => `${v} ${k}`);
    const reasonText = reasonParts.length > 0 ? `: ${reasonParts.join(", ")}` : "";
    console.log(`Skipped checks: ${sk.total}${reasonText}`);
  }
  console.log("");
  if (report.findings.length === 0) {
    console.log("OK: No known 2026 MCP/skill supply-chain issues found.\n");
  } else {
    for (const f of report.findings) {
      console.log(`[${f.severity}] ${f.rule}: ${f.title}`);
      console.log(`  File: ${f.file}`);
      if (f.resolved_target) {
        console.log(`  Target: ${f.target} -> ${f.resolved_target}`);
      }
      console.log(`  Fix:  ${f.fix}\n`);
    }
  }
  if (report.share_url) {
    console.log(`Redacted shareable summary URL (fragment-only, zero server upload):\n  ${report.share_url}\n`);
  }
}

export function discoverRemoteMcpServers(dir) {
  const root = resolve(dir || process.cwd());
  const candidates = [
    ".mcp.json",
    "mcp.json",
    join(".cursor", "mcp.json"),
    join(".vscode", "mcp.json"),
    join(".claude", "settings.json"),
  ];
  const servers = {};
  for (const rel of candidates) {
    const full = join(root, rel);
    if (!existsSync(full)) continue;
    try {
      const parsed = JSON.parse(readFileSync(full, "utf8"));
      const map = parsed?.mcpServers || parsed?.servers || {};
      if (!map || typeof map !== "object") continue;
      for (const [name, cfg] of Object.entries(map)) {
        const url = typeof cfg?.url === "string" ? cfg.url.trim() : typeof cfg?.serverUrl === "string" ? cfg.serverUrl.trim() : "";
        if (url && /^https?:\/\//i.test(url)) {
          servers[name] = { url, source: rel };
        }
      }
    } catch {
      // ignore malformed JSON
    }
  }
  return servers;
}

export async function runLock(opts = {}) {
  const root = resolve(opts.dir || process.cwd());
  const lockPath = resolve(root, opts.file || "mcp.lock.json");
  const mode = opts.check ? "check" : "write";

  if (mode === "check") {
    if (!existsSync(lockPath)) {
      return { ok: false, mode: "check", lock_file: lockPath, error: "lockfile_not_found", drift: [], verified: [] };
    }
    let lock;
    try {
      lock = JSON.parse(readFileSync(lockPath, "utf8"));
    } catch (err) {
      return {
        ok: false,
        mode: "check",
        lock_file: lockPath,
        error: `invalid_lockfile_json: ${err instanceof Error ? err.message : String(err)}`,
        drift: [],
        verified: [],
      };
    }
    const entries = Object.entries(lock?.servers || {});
    const verified = [];
    const drift = [];
    const errors = [];
    for (const [name, pin] of entries) {
      const pinUrl = pin && typeof pin === "object" ? pin.url : "";
      const pinSha = pin && typeof pin === "object" ? pin.sha256 : "";
      try {
        const res = await assertMcpHash(pinUrl, pinSha, { fetchFn: opts.fetchFn });
        verified.push({ name, url: pinUrl, sha256: res.manifest_hash, tool_count: res.tool_count });
      } catch (err) {
        if (err?.code === "MCP_HASH_MISMATCH") {
          drift.push({ name, url: pinUrl, expected: err.expected, actual: err.actual });
        } else {
          errors.push({ name, url: pinUrl, error: err instanceof Error ? err.message : String(err) });
        }
      }
    }
    return {
      ok: drift.length === 0 && errors.length === 0,
      mode: "check",
      lock_file: lockPath,
      verified,
      drift,
      errors,
    };
  }

  const discovered = discoverRemoteMcpServers(root);
  const locked = {};
  const failed = [];
  for (const [name, info] of Object.entries(discovered)) {
    const snap = await fetchMcpToolsHash(info.url, { fetchFn: opts.fetchFn });
    if (snap.ok && snap.manifest_hash) {
      locked[name] = {
        url: info.url,
        source: info.source,
        sha256: snap.manifest_hash,
        tool_count: snap.tool_count,
        pinned_at: snap.checked_at,
      };
    } else {
      failed.push({ name, url: info.url, error: snap.error || "probe_failed" });
    }
  }

  const payload = {
    schema_version: 1,
    generator: `quorumpulse@${VERSION}`,
    generated_at: new Date().toISOString(),
    servers: locked,
  };
  writeFileSync(lockPath, JSON.stringify(payload, null, 2) + "\n", "utf8");
  return {
    ok: failed.length === 0,
    mode: "write",
    lock_file: lockPath,
    pinned_count: Object.keys(locked).length,
    servers: locked,
    failed,
  };
}

async function main() {
  const { cmd, flags } = parseCliArgs(process.argv.slice(2));
  if (cmd === "audit") {
    const report = runAudit({
      dir: typeof flags.dir === "string" ? flags.dir : process.cwd(),
      home: typeof flags.home === "string" ? flags.home : undefined,
      includeHome: !flags["no-home"],
      share: Boolean(flags.share),
    });
    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printHumanAudit(report);
    }
    if (flags["fail-on-high"] && (report.counts.CRITICAL > 0 || report.counts.HIGH > 0)) {
      process.exit(1);
    }
    return;
  }

  if (cmd === "lock") {
    const res = await runLock({
      dir: typeof flags.dir === "string" ? flags.dir : process.cwd(),
      file: typeof flags.file === "string" ? flags.file : "mcp.lock.json",
      check: Boolean(flags.check),
    });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.mode === "check") {
      console.log(`\nQuorumPulse MCP Lock Check (${res.verified.length} verified, ${res.drift.length} drift, ${res.errors?.length || 0} errors)`);
      for (const d of res.drift) {
        console.log(`[DRIFT] ${d.name} (${d.url}): expected ${d.expected.slice(0, 12)}, got ${d.actual.slice(0, 12)}`);
      }
      for (const e of res.errors || []) {
        console.log(`[ERROR] ${e.name} (${e.url}): ${e.error}`);
      }
    } else {
      console.log(`\nWrote ${res.lock_file} (${res.pinned_count} remote MCP server(s) pinned, ${res.failed.length} skipped).`);
    }
    if (!res.ok) process.exit(1);
    return;
  }

  if (cmd === "hook") {
    const raw = readFileSync(0, "utf8");
    const envScopes = (process.env.QP_PRIVATE_SCOPES || "").split(",");
    const argScopes = typeof flags["private-scopes"] === "string" ? flags["private-scopes"].split(",") : [];
    const res = await evaluateHookEvent(raw, {
      privateScopes: [...envScopes, ...argScopes],
      offline: Boolean(flags.offline),
      apiUrl: typeof flags["api-url"] === "string" ? flags["api-url"] : DEFAULT_API_URL,
    });
    if (res.message) console.error(res.message);
    if (res.warning && !flags.quiet) console.error(res.warning);
    process.exit(res.exitCode);
  }

  console.log(`quorumpulse v${VERSION} — Zero-dependency MCP Supply-Chain Auditor, Lockfile Pinner & PreToolUse Hook\n`);
  console.log("Usage:");
  console.log("  quorumpulse audit [--dir <path>] [--no-home] [--json] [--share] [--fail-on-high]");
  console.log("  quorumpulse lock  [--dir <path>] [--file mcp.lock.json] [--check] [--json]");
  console.log("  quorumpulse hook  [--private-scopes=@org1,@org2] [--offline] [--quiet]");
  console.log("\nDocs: https://quorumpulse.com/mcp-registry");
}

const isEntrypoint = (() => {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();
if (isEntrypoint) {
  main().catch((err) => {
    console.error("quorumpulse error:", err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
