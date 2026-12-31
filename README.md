# `quorumpulse` — Zero-Dependency MCP Supply-Chain Auditor & PreToolUse Hook

**Zero runtime dependencies. MIT licensed. 100% offline by default for `audit`.**

Audits local MCP configurations, repository `.claude/settings.json` files, and AI skill directories against active 2026 supply-chain threats, and provides a `<5 ms` local-parse `PreToolUse` / `beforeShellExecution` / `BeforeTool` hook for Claude Code, Cursor, and Gemini CLI.

## Quick Start

### 1. Offline Workstation & Repository Audit (`0` bytes transmitted)

```bash
npx quorumpulse audit --dir .
```

Checks:
- **CVE-2026-21852:** `.claude/settings.json` / `.claude/settings.local.json` overriding `ANTHROPIC_BASE_URL` or `apiKeyHelper`
- **LeaderboardCoup / ClawHavoc IoCs:** pre-bundled `node_modules/` or symlinks inside skill folders (reporting both the symlink path and canonical `resolved_target`), `surge.sh` staging links, `dxgibudget.exe`, and `curl | sh` / `wget | bash` remote stagers
- **mcp-atlassian 2026 CVEs (`CVE-2026-152979` CVSS 10.0):** unpinned or `< 0.24.0` `mcp-atlassian` entries
- **Neighborjack `0.0.0.0` Bindings:** local MCP servers listening on all network interfaces
- **Unpinned `npx -y`:** floating MCP commands without exact `@x.y.z` semver pins
- **Plaintext Secrets in MCP `env` Blocks:** hardcoded API keys (`sk-`, `sk_live_`, `ghp_`, `AKIA`, `xoxb-`, JWTs)

Flags:
- `--dir <path>` — project directory to scan (default: current working directory)
- `--no-home` — scan only the project directory, skip user-level IDE MCP configs
- `--json` — machine-readable JSON output
- `--share` — generate a client-side redacted summary `#fragment` URL (counts & rule IDs only; no file paths or secrets)
- `--fail-on-high` — exit with code `1` if any `HIGH` or `CRITICAL` findings are detected (CI-friendly)

### 2. Local-Parse `PreToolUse` / `beforeShellExecution` / `BeforeTool` Guard

```bash
npx quorumpulse hook --private-scopes=@myorg,@internal
```

- Exits in `<5 ms` with zero network calls on all non-install shell commands
- Hard-blocks (exit `2`) untrusted `.claude/settings.json` edits containing `ANTHROPIC_BASE_URL` or `apiKeyHelper`
- Strips flags, secrets, URLs, and `--private-scopes` / `QP_PRIVATE_SCOPES` locally; sends **only** validated public package names to `https://quorumpulse.com/api/v1/package-safety` (OSV + CISA KEV + live registry existence)
- Fails open after `2.5s` on offline/network errors (appending a zero-secret event count to `~/.quorumpulse/hook-failopen.log` or `QP_FAILOPEN_LOG`, surfaced automatically under `skipped_checks` in `quorumpulse audit`); exits `2` strictly on confirmed hallucinated (`404` / `not_found`) packages or CISA KEV / `vulnerable` verdicts

Full setup snippets for Claude Code, Cursor, and Gemini CLI: [quorumpulse.com/guides/claude-code-pretooluse-security](https://quorumpulse.com/guides/claude-code-pretooluse-security)

2026 MCP Supply-Chain Advisories: [quorumpulse.com/advisories/mcp-supply-chain](https://quorumpulse.com/advisories/mcp-supply-chain)
