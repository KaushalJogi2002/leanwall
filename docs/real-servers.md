# Leanwall on real MCP servers

Measured on 2026-11-27 with `python scripts/real_servers.py leanwall.yaml`. Only `tools/list` is called, so no accounts or keys are needed. Token counts are tiktoken `cl100k_base` estimates. Search mode: hybrid (BM25 + bge-small-en-v1.5).

## Configuration used

```yaml
servers:
  filesystem: {command: npx, args: ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/a/folder"]}
  memory: {command: npx, args: ["-y", "@modelcontextprotocol/server-memory"]}
  sequential-thinking: {command: npx, args: ["-y", "@modelcontextprotocol/server-sequential-thinking"]}
  playwright: {command: npx, args: ["-y", "@playwright/mcp@latest"]}
  git: {command: uvx, args: ["mcp-server-git"]}
  fetch: {command: uvx, args: ["mcp-server-fetch"]}
  time: {command: uvx, args: ["mcp-server-time"]}
settings:
  call_timeout_s: 600
  dense: "on"
```

## Results

| Server | Tools | Schema tokens (direct) |
|---|---|---|
| `fetch` | 1 | 293 |
| `filesystem` | 14 | 1,666 |
| `git` | 14 | 1,488 |
| `memory` | 9 | 925 |
| `playwright` | 25 | 3,862 |
| `sequential-thinking` | 1 | 861 |
| `time` | 3 | 505 |
| **All 7 servers** | **67** | **9,586** |

Direct: 9,586 tokens per turn. Leanwall: 942 (meta-tools 509 + avg discover 433).
Reduction: 90.2%  (search mode: hybrid)

| Request | Top 3 tools returned by discover_tools |
|---|---|
| read a file from the project | `filesystem/read_file`, `filesystem/read_text_file`, `filesystem/read_multiple_files` |
| list files in a directory | `filesystem/list_directory`, `filesystem/list_directory_with_sizes`, `filesystem/list_allowed_directories` |
| search for files matching a pattern | `filesystem/search_files`, `playwright/browser_find`, `memory/search_nodes` |
| remember a fact about the user | `filesystem/get_file_info`, `sequential-thinking/sequentialthinking`, `fetch/fetch` |
| look up stored entities | `memory/delete_entities`, `memory/create_entities`, `memory/delete_observations` |
| take a screenshot of a web page | `playwright/browser_take_screenshot`, `playwright/browser_snapshot`, `playwright/browser_click` |
| click a button on the page | `playwright/browser_click`, `playwright/browser_hover`, `playwright/browser_navigate_back` |
| fill in a form in the browser | `playwright/browser_fill_form`, `playwright/browser_press_key`, `playwright/browser_navigate` |
| show the git log | `git/git_log`, `git/git_status`, `git/git_commit` |
| diff staged changes | `git/git_diff_staged`, `git/git_diff_unstaged`, `git/git_reset` |
| fetch the contents of a URL | `fetch/fetch`, `playwright/browser_navigate`, `playwright/browser_tabs` |
| what time is it in Tokyo | `time/get_current_time`, `time/convert_time`, `time/get_time_ago` |
| think through a problem step by step | `sequential-thinking/sequentialthinking`, `memory/search_nodes`, `memory/create_relations` |
