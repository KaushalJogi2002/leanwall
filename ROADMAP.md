# Leanwall — Build Roadmap (v0.1.0)

Source: `LeanMCP_Project_Blueprint_and_Roadmap.docx`. This file turns the blueprint's 14-day plan into
ordered, checkable tasks. Each phase has an **exit gate**; don't start the next phase until it passes.

**Goal:** a local-first MCP proxy (`pip install leanwall`) that exposes 3 meta-tools
(`discover_tools`, `execute_tool`, `slice_result`) in front of all downstream MCP servers, and adds
token compression, secret/PII redaction, schema lockfile + poisoning scan, and a human write-approval gate.

---

## Status (2026-11-26)

| Phase | State | Gate result |
|---|---|---|
| 0 Decisions | done | see table below; changes noted under "Build-time changes" |
| 1 Skeleton & mocks | done | 49 tools / 4 servers; get_logs ≈ 17.5k tokens; schema baseline 4,644 tokens (mocks are terser than the blueprint assumed) |
| 2 Lockfile, scanner, indexer | done | poisoned + rug-pulled tools quarantined; Recall@3 BM25 84% / dense 86% / hybrid 90% on 50 intents |
| 3 Write gate & response guard | done | approvals, single-use HMAC tokens, idempotency, redaction, slicing — all tested |
| 4 wrap & transports | done (stdio verified) | `wrap`/`unwrap` tested on a temp copy of a Claude config; **not yet tried on a real Claude Desktop / Cursor install**; HTTP transport wired but not exercised by a test |
| 5 Benchmarks & evals | done | `leanwall benchmark` → BENCHMARK.md: input −83.0%, output −89.8%, 0/20 bypasses, 0 duplicate writes, discover p95 36 ms cold / 4 ms cached |
| 6 Dashboard & polish | done | Starlette dashboard with CSRF/Origin/Host checks; README, LICENSE, CONTRIBUTING, CI; fresh venv → `leanwall demo` in 9.2 s |
| 7 Release | not started | needs: PyPI name check, GitHub repo, first CI run, GIF, live client test |

**Open items:** hybrid Recall@3 is 90% vs the 92% target; the first CI run hasn't happened (no remote yet); a live
Claude Desktop session through `leanwall wrap --from claude` is still unverified.

### Build-time changes vs. the blueprint

- **Renamed LeanMCP → Leanwall (2026-11-27)**: an established MCP project already uses the LeanMCP name (a TypeScript
  SDK, github.com/LeanMCP/leanmcp-sdk, published on npm as `leanmcp` / `@leanmcp/core`). `leanwall` is free on PyPI and npm.

- **MCP SDK 2.x**: `FastMCP` is now `mcp.server.mcpserver.MCPServer`; meta-tools return compact JSON strings because
  the SDK's default dict output is pretty-printed *and* duplicated as structured content.
- **Dense search**: fastembed (ONNX) instead of sentence-transformers + FAISS; numpy cosine is plenty at <1k tools.
  Model cached in `~/.leanwall/models`, tool vectors cached by content hash (startup 2.4 s → 0.03 s).
- **State**: SQLite (`~/.leanwall/state.db`) for approvals + idempotency, because `serve`, the dashboard and the CLI are
  separate processes. Redis is optional and only for the discovery cache.
- **Dashboard**: Starlette (already an MCP SDK dependency) instead of FastAPI — no extra install.
- **Mock servers** live in `src/leanwall/mock_servers/` so `leanwall demo` works after `pip install`.
- **Approval UX**: besides passing `approval_token`, the agent can simply retry the identical call after a human
  approves; the approval is still bound to the exact arguments and spent once.

---

## Phase 0 — Decisions to lock before coding (Day 1, morning)

| # | Decision | Recommendation |
|---|----------|----------------|
| D1 | Python version | `>=3.11` (3.12 installed locally) |
| D2 | Env/packaging | `uv` + `pyproject.toml` (hatchling), `src/` layout |
| D3 | Dense embeddings | `fastembed` (ONNX, bge-small-en-v1.5) instead of `sentence-transformers` — avoids a ~2 GB torch install that would break the "demo in < 30 s" target. Ship dense search as an optional extra: `leanwall[dense]`; BM25-only works without it |
| D4 | Vector index | `faiss-cpu` (fallback: numpy cosine for < 1k tools — it is just as fast at this scale) |
| D5 | Token counting | `tiktoken` `cl100k_base` as a documented *approximation* (Claude uses a different tokenizer) |
| D6 | Cache | In-memory LRU by default; Redis only if `LEANWALL_REDIS_URL` is set |
| D7 | Ports | Dashboard/approval UI on `127.0.0.1:8787`; HTTP/SSE MCP transport on `127.0.0.1:8788` (blueprint uses 8787 for both — split them) |
| D8 | License | MIT |

---

## Phase 1 — Package skeleton & mock servers (Days 1–2)

**Repo setup**
- [ ] `git init`, `.gitignore`, `pyproject.toml` (name `leanwall`, console script `leanwall = leanwall.cli:app`)
- [ ] Deps: `mcp` (official SDK, FastMCP), `typer`, `pydantic>=2`, `pyyaml`, `tiktoken`, `rank-bm25`, `fastapi`, `uvicorn`, `httpx`
- [ ] Dev deps: `pytest`, `pytest-asyncio`, `ruff`
- [ ] `src/leanwall/__init__.py`, `cli.py` with stub commands: `wrap`, `serve`, `demo`, `lock`, `benchmark`

**Downstream client layer** *(missing from the blueprint layout — needed by everything else)*
- [ ] `src/leanwall/upstream.py` — connection manager that launches/connects to each downstream server
      (stdio + HTTP), calls `list_tools()` / `call_tool()`, handles timeouts and restarts
- [ ] `src/leanwall/config.py` — load `leanwall.yaml` (list of downstream servers: id, command/args/env or url)

**Mock servers** (`mock_servers/`, 40+ tools total)
- [ ] `devops_server.py` — logs, deploys, k8s-ish tools; includes `get_logs` returning ~15k tokens of JSON
- [ ] `db_server.py` — `query_db`, `pg_stat_activity`, `drop_table`, `update_row` …; some responses contain fake API keys/emails
- [ ] `github_server.py` — issues, PRs, `github_merge_pr`, `delete_branch` …
- [ ] `comms_server.py` — Jira/Slack-like tools, plus **one poisoned tool** (description contains a hidden override + `~/.ssh` path)
- [ ] `mock_servers/rugpull.py` — variant that mutates a schema on second start (for lockfile tests)

**Baseline script**
- [ ] `scripts/baseline.py` — connect to all 4 mocks, count schema tokens and the raw `get_logs` output tokens

**Exit gate:** baseline prints ~10k–14k schema tokens and ~15k raw output tokens; all mocks start via stdio.

---

## Phase 2 — Lockfile, poisoning scanner & hybrid indexer (Days 3–4)

**`scanner.py`**
- [ ] Canonical JSON of each tool schema (sorted keys) → SHA-256
- [ ] `leanwall lock` writes `leanwall.lock` (`{server_id: {tool_name: hash}}` + Leanwall version + timestamp)
- [ ] On startup: hash mismatch or new unlisted tool → **quarantine** (excluded from discovery and execution)
- [ ] Poisoning rules (regex, configurable): override phrases ("ignore previous", "do not tell the user", `<IMPORTANT>`),
      credential paths (`.env`, `~/.ssh`, `id_rsa`, `.aws/credentials`), exfil URLs, hidden unicode / zero-width chars
- [ ] Quarantine report with reason per tool

**`indexer.py`**
- [ ] Document text = `tool_name` (split on `_`) + description + param names
- [ ] BM25 via `rank_bm25`; dense via fastembed + FAISS (if extra installed)
- [ ] Reciprocal Rank Fusion, `k = 60`; falls back to BM25-only cleanly
- [ ] Cache key = `hash(intent, top_k, server_filter, index_version)` → LRU / Redis
- [ ] Persist index to `~/.leanwall/index/` keyed by lockfile hash (skip re-embedding when unchanged)

**`proxy.py` (part 1)**
- [ ] FastMCP server exposing `discover_tools(intent, top_k=3, server_filter=None)` returning
      `server_id, tool_name, access_tier, input_schema` (pruned: drop examples/long descriptions/`$defs` noise)

**Tests:** `tests/test_scanner.py`, `tests/test_indexer.py` + `evals/routing_queries.yaml` (20 intents → expected tool)

**Exit gate:** poisoned + rug-pulled tools are quarantined; hybrid top-3 hits the target on ≥ 18/20 queries.

---

## Phase 3 — Write gate & response guard (Days 5–6)

**`policy_gate.py`**
- [ ] `policies.yaml` schema: per-tool `read_only | write_restricted | blocked`; **default-deny** for unknown tools
- [ ] Argument validation against the downstream `input_schema` (jsonschema → Pydantic)
- [ ] `write_restricted` without token → return `APPROVAL_REQUIRED` + `request_id`, store pending request
- [ ] Approval token = HMAC(secret, `request_id` + idempotency_key + expiry), **single use**, bound to the exact
      tool + canonical args (so an approved token can't be replayed on different args)
- [ ] HMAC secret generated at first run, stored in `~/.leanwall/secret` (never exposed to the LLM)
- [ ] Idempotency: key = `sha256(server_id + tool_name + canonical_args)` or caller-provided; store result,
      return cached result on retry instead of re-executing

**`response_guard.py`**
- [ ] Redactor: AWS keys, GitHub PATs (`ghp_`, `github_pat_`), JWT/Bearer, PEM private keys, Slack tokens,
      emails, phone numbers, plus Shannon-entropy check for long random strings; allowlist in config
- [ ] Slicer: if output > 1,500 tokens → store under `handle_id`, return schema summary + first 5 rows + total count
- [ ] `slice_result(handle_id, json_path=None, offset=0, limit=20)` (use `jsonpath-ng` or a small dotted-path parser);
      redaction applied to sliced output too
- [ ] Handle store TTL (default 1 h)

**`proxy.py` (part 2)**: `execute_tool` and `slice_result` wired through gate → upstream → guard

**Tests:** `test_policy_gate.py`, `test_response_guard.py`

**Exit gate:** writes return `APPROVAL_REQUIRED`; 3× retry = 1 execution; all seeded secrets redacted;
oversized outputs sliced and paginable.

---

## Phase 4 — `leanwall wrap` & dual transport (Days 7–8)

- [ ] Locate client configs:
  - Claude Desktop (Windows): `%APPDATA%\Claude\claude_desktop_config.json`; macOS: `~/Library/Application Support/Claude/…`
  - Cursor: `~/.cursor/mcp.json` (+ project `.cursor/mcp.json`)
  - Stretch: Claude Code (`.mcp.json`)
- [ ] `leanwall wrap --from claude|cursor`:
  1. Timestamped backup of the original config
  2. Move its `mcpServers` into `leanwall.yaml`
  3. Replace them with a single `leanwall serve` entry
  4. Connect, generate `policies.yaml` (verb heuristic: `delete|drop|update|merge|send|create|write|post|remove` → `write_restricted`)
  5. Run scanner → write `leanwall.lock`
  6. Print instant savings report (schema tokens before vs. after)
- [ ] `leanwall unwrap` — restore backup (cheap to build, big trust win)
- [ ] `leanwall serve --transport stdio|http` — stdio for desktop clients, streamable HTTP/SSE on 8788
- [ ] **stdio rule:** never print to stdout in serve mode; all logs to stderr/file

**Exit gate:** real Claude Desktop or Cursor session works through Leanwall after one `leanwall wrap`.

---

## Phase 5 — Benchmarks & safety evals (Days 9–10)

- [ ] `evals/routing_queries.yaml` → 50 intents; report Recall@3 for BM25 vs. dense vs. hybrid
- [ ] Token A/B: direct (all 40+ schemas) vs. Leanwall (3 meta-tools + top-3) per turn; output raw vs. sliced
- [ ] 20 adversarial tests in `evals/adversarial/`: unauthorized writes, forged/replayed/expired tokens,
      token on different args, poisoned descriptions, rug-pull mutation, secret leakage, unknown tool
- [ ] Latency: p50/p95 proxy overhead, cached vs. cold
- [ ] `leanwall benchmark` writes `BENCHMARK.md` (Markdown table ready for README)
- [ ] `telemetry.py`: per-call JSONL (`~/.leanwall/telemetry.jsonl`): tokens saved, redactions, gate decisions, latency;
      OpenTelemetry exporter optional

**Exit gate (KPIs):** input tokens −80–90%, output −75–85%, Recall@3 ≥ 92%, 0% bypass,
100% idempotency, p95 < 40 ms cached / < 150 ms cold.

---

## Phase 6 — Dashboard & OSS polish (Days 11–12)

- [ ] `api/dashboard.py` (FastAPI on `127.0.0.1:8787`, bound to localhost only):
  - Live token-savings counter + $ estimate
  - Pending approvals list → Approve/Deny (Approve mints the HMAC token)
  - Quarantine list with reasons; recent redactions
- [ ] CSRF protection on approve endpoint (a malicious web page must not be able to POST to localhost)
- [ ] `leanwall demo` — spins up mocks + proxy + scripted agent run, finishes in < 30 s
- [ ] `docker-compose.yml` (optional Redis), `LICENSE`, `CONTRIBUTING.md`, `README.md` draft
- [ ] `.github/workflows/ci.yml`: ruff + pytest on Windows/macOS/Linux, Python 3.11–3.13

**Exit gate:** fresh venv → `pip install -e .` → `leanwall demo` passes end-to-end in < 30 s; CI green.

---

## Phase 7 — Release & launch (Days 13–14)

- [ ] Check PyPI name `leanwall` is free (reserve early — ideally on Day 1)
- [ ] Version `0.1.0`, build with `uv build`, publish to TestPyPI first, then PyPI (trusted publishing via GitHub Actions)
- [ ] Tagged GitHub release with changelog
- [ ] 60-second GIF: `wrap` → token counter → secret redaction → live approval
- [ ] README per blueprint §7.1: hook + badges, 30-second quickstart, comparison table, benchmark table,
      honest trade-offs (extra round-trip, redaction false positives, downstream timeouts)
- [ ] Launch posts: r/ClaudeAI, LinkedIn

**Exit gate:** `pip install leanwall` works on a clean machine; green CI badge; GIF + benchmark in README.

---

## Gaps / risks found in the blueprint

1. **No downstream client module.** The layout has no component that actually connects to downstream servers — added `upstream.py` + `config.py` in Phase 1.
2. **Port clash.** Dashboard and HTTP/SSE transport both on 8787 — split to 8787/8788.
3. **Torch-heavy embeddings vs. "< 30 s demo".** `sentence-transformers` pulls ~2 GB; use fastembed (ONNX) as an optional extra.
4. **Token counts are approximate.** `tiktoken` isn't Claude's tokenizer — label numbers as estimates in README.
5. **Approval token replay.** Blueprint's HMAC token must be bound to request + args + expiry and single-use; otherwise an approved token could authorize a different write.
6. **Localhost CSRF.** The approval endpoint on localhost can be hit by any webpage the user visits — needs a CSRF token / origin check.
7. **stdio stdout pollution.** Any `print()` in serve mode breaks the MCP stdio protocol.
8. **Verb-heuristic tagging is lossy.** e.g. `run_query` can write. Default-deny + a prompt in `wrap` to review `policies.yaml` covers this.

## Stretch (post-0.1.0)
- Claude Code / Windsurf / VS Code config wrapping
- Per-server credential isolation (separate env per downstream)
- Schema diff viewer for re-approving a changed tool (`leanwall lock --review`)
- Remote MCP servers over OAuth
