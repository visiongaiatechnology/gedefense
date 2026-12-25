# GeDefense Linux 6.3.0 — Configuration & Operational Lifecycle

> **Reference:** [`operations/OPERATIONS.md`](operations/OPERATIONS.md) · [`audits/PRODUCTION-BETA-GATE.md`](audits/PRODUCTION-BETA-GATE.md) · [`API-REFERENCE.md`](API-REFERENCE.md)

---

## 1. Promotion Gates (`Observe → Canary → Enforce`)

New installations always boot cleanly into **`observe`** mode with zero active kernel blocking until core IPC (`VGT3`), signed policies, and management allowlists synchronize:

```text
Observe ───────────▶ Canary ───────────▶ Enforce
  │                    │                   │
  │ XDP active,        │ Evidence-checked  │ Signed XDP/CIDR enforcement +
  │ zero block rules,  │ SIGSTOP only      │ broker-verified SIGKILL +
  │ recording telemetry│ (network observe) │ safe V6 defaults (StyX/Titan/Cells)
```

| State | Network Plane | Host / Process Reaction | Mandatory Gate |
|---|---|---|---|
| **Observe** | XDP attached, empty blocklist (`VERIFY_EMPTY`) | Record telemetry only | Authenticated `core_connected=true` + signed Observe policy |
| **Canary** | Observe + telemetry soak | Evidence-checked `SIGSTOP` (`AlertOnly` on web tier) | Policy verified + healthy XDR + soak period |
| **Enforce** | Signed LPM block rules | Broker-verified `pidfd` `SIGKILL` / Quarantine Vault | Non-empty `ManagementAllowlist` synchronized in XDP (`Allowlist SYNC`) |
| **Degraded** | Fail-safe / unconfirmed | Active blocking suspended | Visible incident / operator recovery required |

> [!IMPORTANT]
> Never lock yourself out: configure your operator management IP/CIDR in `/etc/vgt/gedefense/gedefense.toml` under `[defense] allowlist` or via Runtime Settings before promoting to `enforce`. Enforce transitions fail closed if `allowlist` is empty.

---

## 2. Promoting Phases & Sealing Release FIM

All state-changing calls to `/api/v1/*` require a Bearer token (plus Gateway CSRF/Step-Up when proxied via HTTPS `:9843`) and a unique `X-VGT-Request-ID` UUID:

```bash
# Promote Observe -> Canary -> Enforce (on local loopback :9844 or via Gateway RBAC step-up)
curl -X POST http://127.0.0.1:9844/api/v1/release/transition \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(uuidgen)" \
  -H "Content-Type: application/json" -d '{"target_phase":"canary","confirm":"PROMOTE:CANARY"}'

curl -X POST http://127.0.0.1:9844/api/v1/release/transition \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(uuidgen)" \
  -H "Content-Type: application/json" -d '{"target_phase":"enforce","confirm":"PROMOTE:ENFORCE"}'

# Initial FIM baseline for the configured stable roots (operator opt-in, no body)
curl -X POST http://127.0.0.1:9844/api/v1/fim/baseline \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(uuidgen)"

# After a verified release update only: release-scope rebaseline of release
# artifacts and the fixed allowlisted config files (never changes the roots)
curl -X POST http://127.0.0.1:9844/api/v1/fim/baseline \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(uuidgen)" \
  -H "Content-Type: application/json" \
  -d '{"scope":"release","reason":"verified release update applied","confirm":"REBASELINE RELEASE"}'
```

> Initial baseline and release rebaseline are different operations: only the body-less
> initial baseline establishes a root set. The release scope can never change the roots.
> See [Section 5](#5-file-integrity-monitoring-fim-stable-roots-baseline-and-traversal-errors)
> for stable FIM root rules and how to read traversal errors.

---

## 3. Emergency Stop & Recovery

Triggered via Web UI or `POST /api/v1/release/emergency-stop`:
1. Immediately writes `/var/lib/vgt/gedefense/EMERGENCY_STOP` and halts response triggers.
2. Commands `gedefense-core` to empty all XDP block maps and return authenticated `VERIFY_EMPTY`.
3. Persists a signed `observe` policy (`verified-empty` reported only when all three steps succeed; `/readyz` flips red while `/livez` stays green).
4. After root-cause review, clear the anchor via `POST /api/v1/release/emergency-stop/clear` and review posture before re-promoting.

---

## 4. Runtime Settings Namespaces & Hardened Benchmark Profile (`EDR/Hardened Max`)

Runtime policies persist versioned settings with dry-run preview (`POST /api/v1/settings/{module}/preview` → `PUT /api/v1/settings/{module}`), schema validation, and instant rollback (`/api/v1/settings/rollback`):

| Namespace | Purpose | Conservative Default on `enforce` | Max-Hardness Benchmark Profile |
|---|---|---|---|
| `kinetic` | eBPF/XDP LPM + flood/portscan defense | Active per allowlist | `enforcement_mode="block"`, `ip_threshold=20`, `velocity_limit=10`, `portscan_threshold=3`, `auto_contain_*=true` |
| `l7` | Native Go L7 WAF & normalization | `alert` / optional inline | `mode="block"`, `inline_enabled=true`, `alert_score=30`, `block_score=70`, rate-limits `20/m` & `180/m` |
| `xdr` | Host behavioral & Anti-Spyware correlation | Active correlation | `alert=30`, `contain=60`, `kill=90`, all 6 rule modules + `advanced.malware_correlation=true` |
| `titan` / `titan_exec` | FIM Contraband + BPF-LSM Exec Gate | `titan_exec="contain"` | `titan.mode="STRICT"` + `titan_exec.mode="untrusted"` (`require_ctime=true`) |
| `styx` | Cgroup Egress + Phase-2 PCR + DNS Tunnel | `mode="monitor"` | Global `monitor` + `per_cell mode="enforce"` on web worker cgroups (`php-fpm`/`nginx`) |
| `worker_guard` / `tls_sensor` / `lpe_guard` | Modules B–D (crashes, ALPN, kernel LPE) | Opt-in on web hosts | All 3 active (`strict_exec`, `strict_mmap`, deny `AF_PACKET`/`VSOCK`/`SCTP`, `enforce_aslr=true`) |
| `parser_cells` / `lockdown` | Ephemeral burn cells & Emergency Lockdown | `parser_cells=enabled`, `lockdown` opt-in | `parser_cells.burn_on_incident=true`; `lockdown` `auto_arm=true`, `freeze_processes/brokers=true` |
| `chameleon` | Load-time kernel symbol obfuscation (`AP-8`) | Off (`default-off`) | Signed install manifest via `scripts/apply-chameleon-profile.sh` |
| `hardening` | Transactional sysctl (`astraeaos-cis-l1`) | Operator-applied | Preview → Apply via `/api/v1/transactions/*` + opt-in `gedefense-cis-baseline --apply` |

### StyX allowlist: subnet wildcard vs. IPv4 host/port rules

`settings.styx.allowlist[]` accepts two shapes. Everything else is rejected with
an actionable message instead of being widened or silently narrowed:

| Shape | CIDR | `proto` | `port_lo` / `port_hi` | Meaning |
|---|---|---|---|---|
| Subnet wildcard | IPv4 prefix `/4`–`/32` or IPv6 prefix `/8`–`/128` | `"any"` (or empty) | `0` / `0` (IPv4 input also accepts `0` / `65535`) | Every port and protocol for the whole prefix. Persisted as `port_lo:0, port_hi:65535`. |
| IPv4 host single port | IPv4 host `/32`, e.g. `192.0.2.10/32` | `"any"`, `"tcp"`, `"udp"` or `"tcp+udp"` | same value twice, `1`–`65535`, e.g. `443` / `443` | One exact port. A protocol restriction applies only to that port; `tcp+udp` is accepted and adds no protocol filter. |

- **Subnet CIDRs are wildcard-only.** A subnet with `proto:"any", port_lo:0,
  port_hi:0` is valid and covers all ports/protocols. Adding a protocol
  restriction, an exact port or a port range to a subnet is refused: the core
  encodes port/protocol after the full address, so accepting it would silently
  change the rule.
- **IPv6 cell rules are wildcard-only in phase 1** (including `/128`): the
  cell-v6 LPM key has no port/proto slot. Use `proto:"any", port_lo:0,
  port_hi:0` for IPv6; port or protocol rules require an IPv4 host CIDR `/32`.
- `0/0` and (for IPv4 input) `0/65535` mean "all ports". IPv6 input accepts only
  the literal `0/0` wildcard. Only the wildcard or one exact port
  (`port_lo == port_hi`, `1..65535`) is accepted; inverted or multi-port ranges
  are rejected, not widened.
- CIDRs must be canonical (`198.51.100.0/24`, not `198.51.100.5/24`).
  IPv4-mapped IPv6, unspecified addresses and prefixes outside the ranges above
  are rejected. A bare address is treated as a host prefix (`/32` or `/128`).

Example (RFC 5737/3849 placeholders only; cgroup paths and IDs are
deployment-specific):

```json
"allowlist": [
  {"cgroup_path": "/system.slice/nginx.service", "cidr": "198.51.100.0/24", "port_lo": 0, "port_hi": 0, "proto": "any"},
  {"cgroup_path": "/system.slice/nginx.service", "cidr": "192.0.2.10/32", "port_lo": 443, "port_hi": 443, "proto": "tcp"},
  {"cgroup_path": "/system.slice/nginx.service", "cidr": "2001:db8::1/128", "port_lo": 0, "port_hi": 0, "proto": "any"}
]
```

Rejected combinations name the offending value and the supported corrections:
use `proto:"any", port_lo:0, port_hi:0` for a subnet CIDR, or an IPv4 host CIDR
`/32` with one exact port for a protocol/port rule. Invalid rules are never
auto-repaired: correct the rule and re-apply the namespace through the settings
API. The `mode=off` with non-empty rules rejection is unchanged.

### Integrity / Evidence archive hygiene (V6.4.1 AP E3)

The sealed evidence and incident archives are pruned by one administrable policy
(`Settings > Integrity > evidence` / `PUT /api/v1/settings/integrity`):

| Setting | Default | Safe floor | Meaning |
|---|---|---|---|
| `archive_max_age_days` | `30` | `1` | Delete sealed archives older than this many days. |
| `archive_max_bytes` | `2147483648` (2 GiB) | `268435456` (256 MiB) | Combined ceiling for `archive/` and `xdr-recovery/`. |
| `archive_max_count` | `24` | `2` | Maximum number of complete archives kept (oldest first). |

`0`/unset selects the default. The archive named by an authenticated rotation
marker, incomplete archives and the live ledger are never touched. Sealed archives
are stored as deterministic gzip (`evidence.jsonl.gz`, `incident-log.bin.gz`) and
`manifest.json` carries the SHA-256 of both the compressed and the plaintext
artifact plus both sizes; older uncompressed archives remain verifiable/readable.
Archive cleanup counts are logged once per rotation.

---

## 5. File Integrity Monitoring (FIM): Stable Roots, Baseline and Traversal Errors

FIM compares SHA-256, size and mode of every file below its protected roots against an
AEAD-encrypted, authenticated baseline. It can only stay `VERIFIED` when the covered files
are expected to remain unchanged between scans, so roots must be **stable system, binary,
configuration or code paths**, not runtime-written web content.

### 5.1 Root scope

Accepted examples: `/etc`, `/usr/bin`, `/usr/sbin`, `/opt/vgt/gedefense/current` and
explicit stable code subpaths (for example a deployed plugin directory such as
`/var/www/html/wp-content/plugins/<name>`). `t.TempDir()` roots below `/tmp` remain allowed;
`/tmp` is not generally refused, but it is not a persistent production baseline root.

`normalizeFIMRoots` refuses dynamic web/content roots with an actionable message (path,
reason, recommendation):

| Refused class | Examples |
|---|---|
| Web document roots | `/var/www`, `/var/www/html`, `/usr/share/nginx/html`, `/srv/www` (plus common variants such as `htdocs`, `wordpress`, `public_html`, `/srv/http`) |
| Dynamic path segments, at any depth | `upload`, `uploads`, `cache`, `caches`, `upgrade`, `upgrades`, `session`, `sessions`; the aggregate `wp-content` directory itself |
| Runtime state directories | `/var/cache`, `/var/tmp`, `/var/run`, `/run`, `/dev/shm`, `/var/log` and everything below them |

A stable code subpath is accepted only while no dynamic segment is part of it: for example
`/var/www/html/wp-content/plugins/example` is accepted, whereas `/var/www/html`,
`/var/www/html/wp-content` and `/var/www/html/wp-content/uploads` are refused. Cleaning
(`/var/www/`, `/var/cache/./nginx`) happens before the check, so it cannot bypass the rule.
The names cover common distributions; a custom vhost document root or another runtime-written
tree is still unsuitable even if the path heuristic does not name it, so leave it outside the
FIM baseline.

`xdr.protected_security_roots` (default `true`) still feeds the attack-visibility preset,
including web roots, for XDR. Before `NewFIMEngine` runs, FIM filters only the
**automatically added** dynamic candidates and logs each one:

```text
FIM skipped dynamic web root /var/www: stable system/binary roots are monitored instead; configure explicit stable code roots if needed
```

An **explicitly configured** dynamic root is never filtered: FIM initialization fails closed
with a message such as `FIM root "/var/www" refused: web document root with dynamic
application content. Keep uploads, caches, upgrades, sessions and other runtime-written
content outside the FIM baseline; use stable system/binary roots such as /etc, /usr/bin or
/opt/vgt/gedefense/current, or configure an explicit stable code subpath`. Root changes are
restart-class (`restart_required`); the boot-time root set is refused when
`gedefense-control` starts if it contains a dynamic root, so validate the roots before
restarting.

### 5.2 Roots clean-up, baseline and rebaseline

1. Inspect `GET /api/v1/fim` (`health`, `roots`, `last_scan`) and the control journal.
2. Remove dynamic roots from the operator-configured root list (`[xdr] protected_paths` in
   `gedefense.toml`) and, if present, from the persisted `fim.roots` Integrity view, then
   restart. The engine root set is built at startup from the configured protected paths plus
   the security-root preset. Automatically added web candidates no longer need to be removed
   by hand.
3. If the root set changed (including the automatic removal of `/var/www` and similar
   candidates), the stored baseline is bound to the old roots and FIM reports `QUARANTINED`
   (`FIM baseline roots are invalid: ...` or `FIM baseline roots differ from configured
   protected roots`; the journal logs the concrete reason). That is expected after cleaning
   the scope, not evidence of tampering.
4. Create a fresh initial baseline only after the host is in a known-good state:
   `POST /api/v1/fim/baseline` **without body** (Bearer token and unique
   `X-VGT-Request-ID`). Then confirm `GET /api/v1/fim` shows the intended stable `roots` and
   `health` reaches `VERIFIED` with zero deviations in `last_scan`.
5. After a verified release update use the release-scope rebaseline (section 2). It
   refreshes only release artifacts plus the fixed allowlisted config files and never
   changes the protected root set. Never edit the baseline file or its MACs by hand, and do
   not copy an old baseline onto a different root set.

### 5.3 Traversal errors and health

`collect()` no longer hides the cause. A failed walk is returned as
`protected root traversal failed: root="<root>" path="<concrete path>": <cause>`; an
unavailable root as `protected root unavailable: root="<root>": <cause>`. A root `Lstat`
failure never silently drops a root.

- A **non-root** entry that disappears between listing and `stat` (`fs.ErrNotExist`, through
  `WalkDir` or `DirEntry.Info`) is transient, e.g. in dynamic uploads/cache directories, and
  is skipped.
- A missing **root**, any `fs.ErrPermission` (unreadable directory or entry) and every other
  traversal error remain fail-closed: `CreateBaseline`/`Scan` return an error, the engine
  moves to `QUARANTINED`, and no `VERIFIED` status is published.
- The HTTP API stays opaque by design: the response carries the approved message plus
  `error_id` (for example `{"error":"file integrity baseline rejected","error_id":"..."}`
  or `file integrity scan rejected`), while root, concrete path and cause are logged in the
  control journal (`journalctl -u gedefense-control`) under that `error_id`. Read the cause
  (permission, missing mount, wrong root) and fix the environment or the root scope; do not
  weaken FIM or ignore the fault.

## 6. Worker Guard & LPE Guard on shared systemd cgroups

On standard Debian/Ubuntu, Nginx/PHP-FPM master and workers share one systemd cgroup
(for example `/system.slice/nginx.service`). A cgroup that contains an excluded master is
intentionally kept out of the strict Titan scope; `lpe_guard` consequently has no worker
cgroup for its socket policy and stays in observe mode. This is an availability decision,
not a forgotten bug: a master in a strict exec/mmap scope could take the whole service down.
L7, Kinetic/XDR, global Titan-Exec, StyX per-cell rules and hardening remain active. See
[`WORKER-GUARD-SHARED-CGROUPS.md`](WORKER-GUARD-SHARED-CGROUPS.md) for the full decision,
status fields (`skipped_cgroups[]`, `strict_reason`, `socket_policy[]`), safe full-scope
deployment options and limits. Do not force `lpe_guard` apply with an empty socket plan and
do not widen allowlists to “make it work”.
