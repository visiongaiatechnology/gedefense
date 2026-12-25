# `internal/preconfig`

GeDefense V7.0.0 role-based pre-configuration profiles (`desktop_sovereign`,
`desktop_gamer`, `desktop_office`, `server_sovereign`, `server_office`,
`server_fortress`), dead-man's-switch auto-rollback for `direct_enforce`
(2–5 min window, persisted across restarts), staged `observe -> canary -> enforce`
promotion, and zero-MCP `AGENTS.md` prompt generation.

Layer 3 module: imports only Go stdlib, `internal/secguard`, and `internal/settings`.
