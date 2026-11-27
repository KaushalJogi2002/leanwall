# Contributing to Leanwall

Thanks for helping. Leanwall sits between an AI agent and real systems, so correctness and security come first.

## Setup

```bash
git clone https://github.com/<you>/leanwall && cd leanwall
uv sync --extra dense
uv run pytest -q
uv run leanwall demo
```

## Before opening a PR

- `uv run ruff check src tests && uv run ruff format --check src tests` passes.
- `uv run pytest -q` passes. New behaviour comes with a test.
- If you touched discovery, redaction, the scanner or the policy gate, run `uv run leanwall benchmark` and include the
  summary table in the PR. CI fails if any adversarial case gets through or any write is duplicated.

## Security rules for changes

1. **Security decisions stay in deterministic code.** Never rely on the model or a prompt to enforce a rule.
2. **No meta-tool may approve, mint tokens, or change policy.** Approvals come only from the dashboard or the CLI.
3. **Fail closed.** Unknown tools are blocked, unpinned tools are quarantined, and malformed tokens are denied.
4. **Escape everything the dashboard renders.** Tool arguments are chosen by the model and can be attacker-controlled.
5. **In `serve` mode, nothing writes to stdout.** stdout carries the MCP protocol; log to stderr.

## Layout

| Path | Purpose |
|---|---|
| `src/leanwall/core.py` | The three meta-tools, independent of transport |
| `src/leanwall/proxy.py` | MCP server wiring and lifespan |
| `src/leanwall/upstream.py` | Concurrent connections to downstream servers |
| `src/leanwall/scanner.py` | Lockfile and tool-poisoning scanner |
| `src/leanwall/indexer.py` | BM25 + dense retrieval with RRF |
| `src/leanwall/policy_gate.py`, `state.py` | Policies, HMAC approvals, idempotency (SQLite) |
| `src/leanwall/response_guard.py` | Redaction and output slicing |
| `src/leanwall/dashboard.py` | Local approval UI |
| `src/leanwall/wrap.py` | Client config migration |
| `src/leanwall/mock_servers/` | 49 mock tools used by the demo, tests and benchmark |

## Reporting a vulnerability

Please don't open a public issue for a bypass. Email the maintainer with steps to reproduce.
