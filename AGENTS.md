# AGENTS.md — GeDefense Linux 7.0.0 (*Community Edition*)

**Verbindliche Arbeits-, Aktivierungs- und Betriebsanleitung für jede neue KI-Session (Claude, Gemini, Codex, DeepSeek, ChatGPT, …).**
Stand: 2026-12-26 · Zielversion: **7.0.0** · Edition: Community Edition (`AGPL-3.0-only`) · Status: Public Beta, nicht unabhängig extern auditiert.

> **Upload-fähig / Zero-Secret:** Keine Tokens, keine Private Keys, keine Pairing-QR-Codes, keine echten Host- oder Produktions-IPs.
> Alle Beispiele nutzen ausschließlich Platzhalter aus Dokumentations-/Labornetzen (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.168.56.0/24`). Niemals Zugangsdaten, Seeds, Passwörter oder Host-Adressen in Repo, Logs, Issues oder Berichte schreiben.
>
> **Sicherheitsmodell (KEIN MCP!):** GeDefense Linux stellt bewusst **keinen** MCP-Server und **keine** Remote-KI-API bereit, um keine zusätzliche Angriffsfläche zu schaffen. Diese Anleitung gilt ausschließlich für **lokale Operator-/Admin-Sitzungen** oder bereits autorisierte SSH-Sessions (`sudo`/root).

---

## 0. Zuerst lesen — Reihenfolge und Quellenwahrheit

1. **Versionsanker (nicht eigenmächtig ändern):** `VERSION` (`7.0.0`), `control/main.go` (`const version = "7.0.0"`), `control/cmd/gedefense-updater/main.go` (`var version = "7.0.0"`), `gateway/main.go` (`const version = "7.0.0-access"`). Interne Test-Builds behalten `7.0.0` und werden über Commit + `vcs.modified` + SHA-256 gekennzeichnet.
2. **Überblick & Grenzen:** [`CHANGELOG.md`](CHANGELOG.md) (Abschnitte `7.0.0` + `6.4.5` + `6.4.4`), [`README.de.md`](README.de.md), [`SECURITY.md`](SECURITY.md), [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md), [`docs/security/THREAT-MODEL.md`](docs/security/THREAT-MODEL.md).
3. **Architektur & Module:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`ARCHITECTURE.md`](ARCHITECTURE.md), [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md), [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md), [`docs/INSTALLATION.md`](docs/INSTALLATION.md), [`docs/operations/OPERATIONS.md`](docs/operations/OPERATIONS.md).
4. **V7.0.0-Schwerpunkte im Code & in den Docs:**
   - Rollenbasierte Vorkonfiguration & Zero-MCP-Prompts: `control/internal/preconfig/{profiles.go,state.go,agent_prompt.go}`
   - Desktop Tray (Qt6 Nur-Lese-Client): [`desktop/tray/README.md`](desktop/tray/README.md) · `control/internal/config/config_desktop.go`
   - GeDefense Guardian (P2P Nur-Lese-Sender, Default: Aus): [`docs/architecture/GUARDIAN-SPEC.md`](docs/architecture/GUARDIAN-SPEC.md) · `control/internal/guardian/`
   - PQC, Cryptography & Link-Pin-Handoff: [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`docs/LINK-PIN-HANDOFF.md`](docs/LINK-PIN-HANDOFF.md)
   - Tiefenmodule: [`docs/L7-INLINE-PRODUCER.md`](docs/L7-INLINE-PRODUCER.md), [`docs/POINT1-TITAN-EXEC-GATE.md`](docs/POINT1-TITAN-EXEC-GATE.md), [`docs/POINT2-PARSER-CELLS.md`](docs/POINT2-PARSER-CELLS.md), [`docs/POINT3-EGRESS-BEACON.md`](docs/POINT3-EGRESS-BEACON.md), [`docs/POINT4-WITNESS.md`](docs/POINT4-WITNESS.md), [`docs/POINT5-LOCKDOWN.md`](docs/POINT5-LOCKDOWN.md), [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md)
   - ADRs (V7-Modularisierung, Glass Amethyst UI, Test-Mode): [`docs/architecture/ADRs/0003-test-mode-block-without-ban.md`](docs/architecture/ADRs/0003-test-mode-block-without-ban.md), [`docs/architecture/ADRs/0008-v7-glass-amethyst-ui.md`](docs/architecture/ADRs/0008-v7-glass-amethyst-ui.md), [`docs/architecture/ADRs/0011-wave5-httpapi-layer4-and-v7-cut.md`](docs/architecture/ADRs/0011-wave5-httpapi-layer4-and-v7-cut.md)
5. **Quellenwahrheit:** Bei Widerspruch gilt immer **aktueller Quellcode + Live-Status der Zielmaschine > Dokumentation**. Vor jedem API-Aufruf Handler-/Typdefinitionen prüfen (`control/server.go`, `control/internal/httpapi/`).

**Verbindliche Verbote:**
- Nie Sicherheitsprüfungen, TLS-Pinning, Allowlist, Replay-Schutz oder CSRF „nur zum Testen“ abschalten.
- Nie pauschale Freigaben (`python`, `bash`, `/tmp`, `0.0.0.0/0` oder komplette Schutzmodule aus) einrichten.
- Keine VM-/Produktivtests, `VERSION`-Änderungen, Release-Key-Eingriffe oder Mirror-Pushes ohne ausdrückliche Freigabe.
- Keine internen `Next.md`- oder Agentennotizen in öffentliche Commits übernehmen.

---

## 1. Architektur-Überblick (`7.0.0`)

4-stufige Vertrauensdomänen-Trennung mit striktem Go-DAG (`TestArchitectureBoundaries`, 0 Verletzungen, 0 Allowlist):

| Domäne | Prozess / Pfad | Verantwortung |
|---|---|---|
| **Domain 0 · Clients** | Admin-Browser · Guardian App (`0.1.0-alpha.1` Android) · `gedefense-tray` (Qt6) | Bedien-UI (Obsidian Champagne / Glass Amethyst Dark-Only, 4 Sprachen `DE`/`EN`/`RU`/`zh-CN`) & Nur-Lese-Statusanzeige |
| **Domain 1 · Gateway** | `gedefense-access` (`:9843`, UID `gedefense-access`) | TLS 1.3 (`X25519MLKEM768`), Argon2id, Session/RBAC, CSRF, Nonce-CSP (`require-trusted-types-for 'script'`), Header-Scrub |
| **Domain 2 · Control Plane** | `gedefense-control` (`:9844`, UID `gedefense`, **0 Linux-Caps**) | `internal/httpapi`, L7-WAF (`AlertOnly`-Barriere), XDR/SBC, `preconfig`, `guardian` (`:9846`, Default: Aus), FIM, TUF, `testmode` |
| **Isolierte Helper** | `gedefense-capture-helper` · `gedefense-cell-helper` | Read-only Capture ohne Secret-Zugriff · ephemere Parser-Cell-Isolation (`VGTGC2`) |
| **Domain 3 · Privilegierter Core** | `gedefense-core` (UID `0`, Static-PIE musl) | `flock`-geschützte `VGT4`-IPC (`HMAC-SHA-512`), `pidfd`-Broker, AES-256-GCM-Vault, Link-Pin-Handoff |
| **Domain 4 · Kernel-Datenebene** | Rust `no_std` eBPF (`gedefense-ebpf`) | XDP/TC-Ingress (250k LPM, IPv4/IPv6 Pre-Conntrack Guard), BPF-LSM (`titan_exec`, `CredentialGuard`, `BPF_GUARD`), `StyX` Cgroup-Egress, `S20`/`S21` |

---

## 2. System-, Kernel- & Desktop-/Server-Voraussetzungen

### 2.1 Gemeinsames Pflichtprofil

| Punkt | Anforderung |
|---|---|
| OS / Architektur | Linux **x86_64**, `systemd` als PID 1, `root` für Installation |
| Paketmanager | `apt` (Ubuntu/Debian/Mint), `dnf`/`yum` (RHEL/Rocky/Alma/Fedora), `pacman` (Arch/CachyOS) oder `zypper` |
| Laufzeit | `libargon2.so.1` (für `gedefense-access`), `python3` für Installer/Tooling, `openssl` für TLS-Pairing-Check |
| Kernel | **≥ 6.18** empfohlen (Ubuntu 24.04 HWE 6.18/7.0, aktuelle Arch/CachyOS/Fedora-Kernel); Desktop Gaming profitiert zusätzlich von **`/dev/ntsync` ab Kernel ≥ 6.14** |
| Pflicht-Capabilities | eBPF/XDP, BTF (`/sys/kernel/btf/vmlinux`), BPF-LSM, Tracepoints/Kprobes, cgroup v2, RingBuf, `pidfd` |
| Aktives LSM | `bpf` in `/sys/kernel/security/lsm` **und** `lsm=…,bpf` in der Boot-Cmdline (bestehende LSM-Liste erhalten!) |

### 2.2 `lsm=…,bpf`, BTF & Debian-12-Standardkernel

- **Debian-12-Standardkernel (6.1 / 6.12):** In unseren Laborläufen an der Kombination aus BTF-Geometrie, eBPF-Helpern und aktivem BPF-LSM gescheitert (kein universeller Kernel-Bug, aber **nicht qualifiziert** für reproduzierbare Voll-Enforce-/HardRed-Läufe).
- **`lsm=…,bpf` ist Boot-Parameter, kein Runtime-Setting:** Bestehende Liste erhalten (z. B. `lockdown,capability,landlock,yama,apparmor,ima,evm,bpf`) — niemals `bpf` allein setzen. Nach Reboot prüfen:

```bash
cat /sys/kernel/security/lsm          # muss "bpf" enthalten
test -s /sys/kernel/btf/vmlinux && echo "BTF vorhanden"
uname -r
```

Fehlt `bpf` oder passen BTF-Offsets nicht, melden `titan_exec`, `CredentialGuard`, `BPF_GUARD` und Zell-LSM-Policies ehrlich `inactive`/`degraded`; `exec_inode` fällt ggf. auf `comm-fallback` zurück (nicht gleichwertig!).

### 2.3 Ressourcen

- **Full-Stack-Server + Webserver/WordPress im Labor:** **≥ 4 vCPU / 4 GB RAM**, ≥ 20 GB frei. Auf **2 vCPU / 2 GB** wurde unter Last ein `gedefense-control`-Soft-Lockup/Watchdog beobachtet — keine gültige Benchmark-Umgebung.
- **Desktop/Gaming:** läuft zusätzlich mit Desktop-Session (Wayland/X11) und Spielen; beim Gaming-Einsatz `desktop_gamer` wählen (siehe §4.2) und keine unnötigen Server-Module (L7-WAF, Web-Exposure, Edge-Proxy) aktivieren.

### 2.4 Qt6-ABI-Regel für Desktop / Rolling-Release (Arch / CachyOS)

> **Wichtig (SDDM-Crash-Schutz):** Qt's `Qt_6_PRIVATE_API` bricht bereits bei **Patch-Versionen** (z. B. `qt6-base 6.12.1` vs. `qt6-wayland 6.12.0`). Ein Vergleich nur über `major.minor` reicht **nicht**!

- `scripts/desktop-oneclick-header.sh` und `scripts/rollback-gedefense.sh --check-abi` vergleichen deshalb die **volle Upstream-Version** (`pacman -Q ... | awk '{print $2}' | cut -d- -f1`).
- Bei jedem Drift-Warnhinweis **vor dem nächsten Reboot** ein vollständiges System-Upgrade fahren (`sudo pacman -Syu` — keine Partial Upgrades!) und `ldd` für `/usr/bin/sddm`, `/usr/bin/kwin_wayland` und `/usr/local/bin/gedefense-tray` gegenprüfen.

---

## 3. Installation (Full-Stack, Desktop Tray & Schnittstellenwahl)

```bash
# 1) GeDefense Linux V7.0.0 Full-Stack (Server & Desktop-Basis)
sha256sum --check VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_7.0.0_OneClick.run
sudo GEDEFENSE_INTERFACE=<echte-daten-nic> ./VGT_GeDefense_V6_7.0.0_OneClick.run

# 2) Optional (Desktop): Signiertes Qt6 Desktop Tray 7.0.0 (Nur-Lese-Statusmonitor)
sha256sum --check GeDefense-7.0.0-Desktop-OneClick.run.sha256
chmod 0755 GeDefense-7.0.0-Desktop-OneClick.run
./GeDefense-7.0.0-Desktop-OneClick.run
```

- **NIC explizit wählen:** `GEDEFENSE_INTERFACE` per `ip -br link` / `ip -o route get 1.1.1.1` ermitteln; niemals `enp0s8` blind annehmen. Temporäre Labor-NAT-NIC **nach** Paketinstallation entfernen und auf die finale Daten-NIC umschalten (`systemctl restart gedefense-core`).
- **Installed-Host-Gate:** `sudo bash scripts/validate-installed-linux-host.sh <interface>` prüft Units, TLS-Keypair-Match, `/bootz`, `/gateway/livez`, `core_mode` (**inkl. `titan-exec:`, `lockdown:`, `link-handoff:`, `map-pins:`**), Policy-/Kinetic-Gesundheit, optional `parser-cell-helper` und Manifest-Hashes.
- **Kein direktes Editieren** von `/etc/vgt/gedefense/gedefense.toml` im laufenden Betrieb (FIM-/Drift-Befunde); immer die authentifizierte Runtime-Settings-API verwenden.
- **Dienststatus:** `systemctl status gedefense-bpffs gedefense-core gedefense-capture-helper gedefense-control gedefense-access gedefense-cell-helper --no-pager`; Liveness/Readiness: `curl -sf http://127.0.0.1:9844/livez`, `curl -sf http://127.0.0.1:9844/readyz`.

---

## 4. V7.0.0 Rollenbasierte Vorkonfiguration (6 Profile + Desktop/Gaming/Server)

GeDefense V7.0.0 bringt einen eingebauten **Preconfig-Wizard** (`control/internal/preconfig/`) mit **6 kuratierten Profilen** (3 Desktop, 3 Server), **2 Aktivierungsmodi** und einem **Zero-MCP `AGENTS.md`-Prompt-Generator** (`DE`/`EN`/`RU`/`zh-CN`).

### 4.1 Profil-Matrix (Quelle: `control/internal/preconfig/profiles.go`)

| Profil-ID | Ziel | Risiko | L7-WAF | Titan Exec | StyX Egress | LPE-Guard (`AF_PACKET` / `SCTP` / `DCCP`) | Zweck |
|---|---|---|---|---|---|---|---|
| **`desktop_sovereign`** ★ | `desktop` | `low` | aus | `observe` | `monitor` | offen / offen / **zu** (`TIPC`/`VSOCK`/`RDS` zu) | Alltagstauglicher Desktop (Arch, Ubuntu, Mint, Debian, RHEL, Fedora) |
| **`desktop_gamer`** | `desktop` | `low` | aus | `observe` | `monitor` | offen / offen / **offen** (`TIPC`/`VSOCK`/`RDS` zu) | Gaming-Desktop: Steam, Proton/Wine, DXVK, GPU-Treiber, unterstützte Anti-Cheats |
| **`desktop_office`** | `desktop` | `medium` | aus | **`untrusted`** | `monitor` | **zu** / **zu** / **zu** (alle 6 zu) | BSI/CIS-orientierter Client: Smartcard/PC-SC, SSSD/Kerberos, CUPS loopback |
| **`server_sovereign`** ★ | `server` | `medium` | **`block`** | **`untrusted`** | `monitor` | **zu** / **zu** / **zu** (alle 6 zu) | Web-/API-/Mail-/Hosting-Server (SSH/PQC-SSH, Nginx, PHP-FPM, DB, ACME) |
| **`server_office`** | `server` | `medium` | **`block`** | **`untrusted`** | `monitor` | **zu** / **zu** / **zu** (alle 6 zu) | Groupware, Files, ERP, Mail, Verzeichnisdienste (BSI/NIS2-Fokus) |
| **`server_fortress`** | `server` | **`high`** | **`block`** | **`untrusted`** | **`enforce`** | **zu** / **zu** / **zu** (alle 6 zu) | Exponierte Bastions / API-Gateways — **nur mit VNC/Serial-Konsole + Dead-Man's-Switch!** |

*(In allen 6 Profilen sind `xdr_enabled=true`, `network_sensor_enabled=true`, `behavior_enabled=true`, `feeds_enabled=true`, `lpe_enforce_aslr=true` und `lpe_block_modules=true` aktiv. `★` = empfohlenes Standardprofil je Zieltyp.)*

### 4.2 Desktop- & Gaming-Playbook (`desktop_gamer`, `desktop_sovereign`, `desktop_office`)

#### `desktop_gamer` — Gaming unter Linux (Arch/CachyOS, Ubuntu/Pop!_OS, Mint, Fedora)
- **Kompatible Pfade prüfen (nie pauschal `/tmp` oder `home` freigeben!):** `~/.local/share/Steam`, `~/.steam/root/compatibilitytools.d`, `compatdata/*/pfx`, GE-Proton und Shader-Caches.
- **Debugger / Crash-Handler:** `kernel.yama.ptrace_scope` auf **`1`** belassen (**niemals `3`** — bricht Wine-/Proton-Debugger und Crash-Handler!).
- **Kernel-Sync (`NTSYNC`):** `/dev/ntsync` prüfen (`test -c /dev/ntsync`); ab Linux **≥ 6.14** verbessert es Frame-Pacing mit modernem GE-Proton / `PROTON_USE_NTSYNC=1`.
- **Netzwerk / Ports:** `StyX` bleibt in `monitor`; Steam-Traffic (`TCP 27014–27050`, `UDP 27000–27015`), Voice, LAN-Discovery und Multiplayer-Launcher laufen ungebremst (`AF_PACKET`, `SCTP`, `DCCP` offen).
- **Aktiver Kernschutz bleibt an:** Ransom-Sensor, Credential-Guard, Threat-Feeds, `TIPC`/`VSOCK`/`RDS`-Sperre, ASLR-Enforcement und LPE-Modulschutz laufen ohne Frame-Time-Opfer weiter.
- **Ehrliche Anti-Cheat-Grenzen:**
  - **EAC & BattlEye** funktionieren unter Linux/Proton **nur**, wenn der Spieleentwickler die Proton-Bridge freigeschaltet hat.
  - **Windows-Ring-0-Anti-Cheats** (z. B. Vanguard, RICOCHET) sind unter Linux systembedingt **nicht** unterstützt — kein GeDefense-Profil oder Ausnahme kann das umgehen.
  - `PROTON_USE_WOW64=1` kann bei einzelnen EAC-Titeln Konflikte auslösen.

#### `desktop_sovereign` — Alltag & Entwicklung
- Auf Wayland/X11, PipeWire/PulseAudio, NetworkManager, D-Bus und Paketmanager (`pacman`/`yay`/`paru`/`apt`/`dnf`) achten.
- Für lokale Builds (`cargo`, `npm`, `go`, `python -m venv`) konkrete **`dev_roots` / `allow_paths`** statt globaler Schutzabschaltung vorschlagen.
- Erst nach sauberem `observe`-Lauf gezielt auf `titan_exec=untrusted` hochstufen.

#### `desktop_office` — Büro / Behörde (Client)
- Smartcard/PC-SC (`pcscd.service`/`pcscd.socket`), `sssd.service` und Kerberos (`/etc/krb5.conf`) prüfen.
- CUPS ausschließlich loopback-gebunden (`Listen 127.0.0.1:631`, `WebInterface no`) oder deaktivieren, falls kein Druck nötig.
- LibreOffice-Makros, Browser-Enterprise-Policies und Flatpak/Bubblewrap/SELinux/AppArmor ergänzend härten.
- Vor Wechsel von `StyX` auf `enforce` alle VPN-, LDAPS-, Kerberos-, Proxy- und Update-Ziele explizit freigeben.

### 4.3 Aktivierungsmodi & Preconfig-API (`control/server.go:419-423`)

| Modus | Ablauf | Wann nutzen? |
|---|---|---|
| **`staged_observe`** *(Empfohlen)* | `observe` → `canary` → `enforce` (Standard `5 min`/Stufe, Grenzen `1–1440 min`) | Standard für Desktop **und** Remote-Server |
| **`direct_enforce`** | Sofort `enforce` mit atomar persistiertem **Dead-Man's-Switch (`2–5 min`, Default `3 min`)** | Nur mit SSH/VNC/GUI-Gegenprüfung — **ohne Bestätigung automatischer Rollback!** |

```bash
# Profile & aktiven Preconfig-/Dead-Man's-Switch-Status lesen
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/preconfig/profiles" | jq .

# Profil anwenden (Operator-Rolle + eindeutige X-VGT-Request-ID Pflicht!)
curl -sS -X POST "$API/api/v1/preconfig/apply" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"profile_id":"desktop_gamer","os_hint":"arch","mode":"staged_observe","stage_minutes":5}' | jq .

# Bei direct_enforce: nach erfolgreicher Prüfung bestätigen ODER sofort abbrechen/zurückrollen
curl -sS -X POST "$API/api/v1/preconfig/confirm" -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)"
curl -sS -X POST "$API/api/v1/preconfig/cancel"  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)"

# Maßgeschneiderten Zero-MCP-AGENTS.md-Prüfauftrag abrufen (os_hint: arch|ubuntu|mint|debian|rhel|fedora|server_generic; lang: de|en|ru|zh-CN)
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$API/api/v1/preconfig/agent-prompt?profile_id=desktop_gamer&os_hint=arch&mode=staged_observe&lang=de" | jq -r '.prompt'
```

`ApplyProfileToSettings` überschreibt ausschließlich die Modul-Toggles des Profils — bestehende Operator-Allowlists, Pfade, Sockets und Credentials bleiben erhalten.

---

## 5. Manuelle / Server-Aktivierungs-Checkliste — Reihenfolge einhalten

**API-Konventionen:** Control Plane loopback `http://127.0.0.1:9844` (oder Gateway `https://127.0.0.1:9843` mit TLS 1.3 `X25519MLKEM768` + Session/RBAC/Step-Up). Jeder `/api/v1/*`-Aufruf braucht `Authorization: Bearer <TOKEN>`. **Jede Mutation** (`POST`/`PUT`/`DELETE`) braucht eine eindeutige `X-VGT-Request-ID: <uuid>` (sonst `409` Replay-Schutz) und `Content-Type: application/json` bei JSON-Body.

```bash
export API=http://127.0.0.1:9844
read -rsp "Operator-Token (aus geschützter Quelle, nicht loggen): " TOKEN; echo
newid() { uuidgen; }
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/status" | jq '{version,enforcement,core_mode,core_connected,xdr:{mode:.xdr.mode,degraded:.xdr.degraded,sensor:.xdr.sensor},release:.release.phase,kernel_policy_state:.release.kernel_policy_state,protection:.protection}'
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/overview/situation" | jq .
```

**Modul-Settings-Regel (`BUG-05`):** Einzelmodule niemals pauschal über `PUT /api/v1/settings` senden — immer `GET /api/v1/settings/{module}` → `POST /api/v1/settings/{module}/preview` → `PUT /api/v1/settings/{module}` mit vollständigem Namespace + `expected_revision`!

### 5.1 Beobachten & Baseline erfassen
- `GET /api/v1/status`, `GET /api/v1/release`, `GET /api/v1/release/readiness`, `GET /api/v1/antispyware/status`, `GET /api/v1/titan/exec/status`, `GET /api/v1/hardening/posture`, `GET /api/v1/feeds/status`.
- Erwartung nach Neuinstallation: `phase=observe`, `core_connected=true`, `xdr.mode=observe`.

### 5.2 Management-Allowlist zuerst (Aussperr-Schutz)
```bash
curl -sS -X POST "$API/api/v1/allowlist" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" \
  -H "Content-Type: application/json" -d '{"target":"192.0.2.10/32"}'
```
Enforce verweigert den Übergang bei leerer Allowlist. Keine `0.0.0.0/0`-Allowlist; nur exakte Operator-CIDRs. *(Unban setzt dank `BUG-01`-Fix über `DELETE /api/v1/blocks/{id}` auch Kinetic-Sliding-Window, L7-Blockfenster und Backoff-Reputation zurück.)*

### 5.3 Observe → Canary → Enforce (`verified-enforce`)
```bash
curl -sS -X POST "$API/api/v1/release/transition" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"target":"canary","confirmation":"PROMOTE:CANARY","reason":"controlled lab canary"}'

curl -sS -X POST "$API/api/v1/release/transition" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"target":"enforce","confirmation":"PROMOTE:ENFORCE","reason":"verified enforce qualification"}'
```
Erfolg: `release.phase="enforce"`, `release.ready=true`, `release.kernel_policy_state="verified-enforce"`, `enforcement="enforce"`, `xdr.mode="enforce"`, `protection.gaps` leer (außer bewusst aktivem `test_mode_no_ip_ban`). Kein Gate umgehen!

### 5.4 L7 Inline-WAF (Server: Nginx → Unix-Socket → Origin)
- `GET /api/v1/settings/l7` → `enabled=true`, `mode="block"`, `inline_enabled=true`, `inline_upstream="http://127.0.0.1:8080"` per `PUT /api/v1/settings/l7` (+ `expected_revision`) setzen.
- Nginx-`location /` auf `http://unix:/run/vgt-gedefense-l7/edge.sock:/` proxien (`docs/L7-INLINE-PRODUCER.md`), Header `X-Gedefense-Client-Ip` + `X-Gedefense-Original-Scheme`, Webserver-User in `l7.socket_group` / `l7.allowed_peer_gids`.
- `l7.tls_enabled=false`, solange Nginx TLS terminiert. Blocktest nur mit synthetischem Payload (`?id=1 UNION SELECT 1` → HTTP `403`, korreliert seit `BUG-02` über `IngestL7HTTPBlock` mit `l7_strikes_total`, ohne `429`).

### 5.5 StyX: Per-Cell-Allowlist vor `enforce`
Standardmäßig aus; erst `monitor`, dann `enforce` mit expliziten Per-Cell-Regeln (z. B. `systemctl show -p ControlGroup nginx` → `/system.slice/nginx.service`). Subnetz-CIDRs nur als Wildcard (`proto:"any", port_lo:0, port_hi:0`), Proto-/Port-Regeln nur auf IPv4 `/32` (`docs/CONFIGURATION.md`). Verifikation: `GET /api/v1/styx/status`, `GET /api/v1/styx/beacons`.

### 5.6 LPE Guard: Worker-Cgroup-Scan vor Apply
`worker_guard` (`comms`/`uids`) prüfen → `lpe_guard.enabled=true` → `GET /api/v1/lpe-guard/status` (`capability="active"`, nicht-leere `socket_policy[]`) → erst dann `POST /api/v1/lpe-guard/apply`. Bei `409`: `socket_error`/`styx_error`/`hardening_error` lesen, nie als Erfolg werten.

### 5.7 FIM-Baseline & `REBASELINE RELEASE`
- Initiale Baseline (ohne Body, stabile System-/Binary-Pfade ohne dynamische Webroots wie `/var/www`): `POST /api/v1/fim/baseline`.
- Nach autorisierter Konfigänderung in `enforce` (`fail_safe_verified=true`, `verified-enforce`): `{"scope":"release","reason":"authorized config change after verified change window","confirm":"REBASELINE RELEASE"}`. Niemals Baseline-Dateien oder MACs manuell editieren.

### 5.8 Hardening-Profil `astraeaos-cis-l1`, Parser Cells & Threat Feeds
- **Hardening (Compare-and-Set + Auto-Rollback):** `POST /api/v1/transactions/preview` (`type:"hardening.sysctl-profile"`, `payload:{"profile":"astraeaos-cis-l1"}`) → `POST /api/v1/transactions/$TX_ID/apply` (`{"confirmation":"APPLY <TX-ID>"}`). Reverse: `{"confirmation":"REVERSE <TX-ID>"}`.
- **Parser Cells:** starten fail-safe leer; root-owned, symlink-freie Binaries mit SHA-256 in `/etc/vgt/gedefense/parser-profiles.conf` (`root:root`, `0640`), dann `systemctl restart gedefense-cell-helper.service` und `GET /api/v1/parser-cells/status`.
- **Threat Feeds:** `NEVER_SYNCED` ist auf Offline-Hosts der ehrliche Zustand. Online: TUF-Trust prüfen → `POST /api/v1/feeds/sync` (Feed Auto-Enforce bleibt opt-in!).

### 5.9 `titan_exec:untrusted`, Link-Pin-Handoff & Wartungsregel
- Voraussetzung: aktives BPF-LSM + valide BTF-Offsets. `GET /api/v1/titan/exec/status` & `GET /api/v1/status` (`core_mode` kann neben `styx-rx`, `bpf-lsm-cell`, `titan-exec:` und `lockdown:` auch **`link-handoff:`** und **`map-pins:`** enthalten — siehe [`docs/LINK-PIN-HANDOFF.md`](docs/LINK-PIN-HANDOFF.md)).
- Bei aktivem `titan_exec` niemals Binaries aus `/tmp`, `/dev/shm` oder world-writable Pfaden starten (`UNTRUSTED_PATH`/`TMPFS`/`MEMFD` → bis `SIGKILL`). Tarballs mit `tar --no-same-owner -xf …` und `chown -R root:root`.
- Hosting-Panel-Wartung (`btpanel.service`/Plesk/cPanel) ist dreifach gebunden für `XDR.RANSOM_RENAME_STORM` ausgenommen; `ENTROPY_BURST` und `MEMFD_EXEC` bleiben voll scharf.
- **Upgrade-Ausnahme:** Vor `OneClick`-Upgrades (insb. `≤ 6.4.3 → 7.0.0`) `titan_exec` kurzfristig per `PUT /api/v1/settings/titan_exec` auf `mode:"observe"` setzen, Upgrade durchführen, danach `mode:"untrusted"` wiederherstellen.

---

## 6. GeDefense Guardian (P2P Nur-Lese, `:9846`) & Desktop Tray (`7.0.0`)

### 6.1 Guardian P2P-Sender (Standard: **Aus**)
- **Topologie:** strikt einseitig **Server/PC → Guardian Android (`0.1.0-alpha.1`) / PC-Client**. Kein Cloud-Relay, kein FCM, kein eingehender Handy-Port, **jedes Client-Byte nach Handshake trennt sofort**.
- **Transport:** PQC-only TLS 1.3 (`MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768`) + `ML-DSA-87`-Client-Pin; Rate-Limit `2/s/IP`, max. `1` aktiver Stream pro Gerät, Frame-Limit `4 KiB`.
- **Pairing-Token:** Einmaliges `120 s`-CSPRNG-Token (max. 3 Fehlversuche) als QR-Code oder `POST`-only-`.vgtg.json` — **bis Ablauf als temporäres Geheimnis behandeln, nie in Screenshots teilen!**
- **Exakte API-Routen (`control/server.go:427-432`):**
  - `GET /api/v1/guardian/status`
  - `PUT /api/v1/guardian/config` (Operator)
  - `POST /api/v1/guardian/pair` (Operator — startet 120-s-Pairing)
  - `POST /api/v1/guardian/pair/download` (Operator — CSRF + Anti-Replay `.vgtg.json`)
  - `POST /api/v1/guardian/pair/cancel` (Operator)
  - `DELETE /api/v1/guardian/clients/{id}` (Operator — sofortiger Widerruf)
- **Android-Alpha-Hinweis:** `VGT_GeDefense_Guardian_0.1.0-alpha.1.apk` ist ein früher, debug-signierter Alpha-Test-Build (nicht extern auditiert).

### 6.2 Desktop Tray (`gedefense-tray`, Qt6 / C++17)
- **Read-only-Vertrag:** spricht ausschließlich über `/run/gedefense/gedefense.sock` (`0660`, Gruppe **`gedefense-desktop`**, max. `2` Verbindungen/User, `60/min`, Burst `10`) mit der festen Wire-Version `v1` (`{"v":1,"op":"status"}\n` ≤ 256 B → JSON ≤ 4096 B).
- **Sicherheit:** keinerlei Privilegien, kein Netzwerk, keine Animation; **der Client besitzt den `Stopped`-Zustand** (nach `15 s` ohne Antwort stale — ein veralteter Alert bleibt nie stehen).
- **4 Sprachen:** `DE` / `EN` / `RU` / `zh`. Vor Installation/Upgrade auf Arch/CachyOS zwingend den **vollen Qt6-ABI-Check** beachten (§2.4).

---

## 7. Test-Mode `block_without_ban` (TTL-begrenzt, opt-in)

Alle Schilde bleiben scharf (`enforce`, L7 `403`, `titan_exec:untrusted`, `xdr=enforce`, Incident + Evidence); unterdrückt wird **nur** die persistente IP-Sperre für **explizit gelistete** Test-CIDRs (IPv4 `/24` oder schmaler, IPv6 `/64` oder schmaler, TTL `1…86400 s`, niemals `0.0.0.0/0` oder `::/0`).

```bash
export EXPIRES="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/test-mode" | jq .
curl -sS -X POST "$API/api/v1/test-mode" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d "{\"enabled\":true,\"allowed_cidrs\":[\"192.168.56.101/32\"],\"suppress_kinetic_bans\":true,\"suppress_xdr_ip_bans\":true,\"expires_at\":\"$EXPIRES\",\"reason\":\"RedHard verification\"}" | jq .
curl -sS -X DELETE "$API/api/v1/test-mode" -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" | jq .
```

Solange aktiv, enthält `protection.gaps` **`test_mode_no_ip_ban`** — in jedem Bericht als Testbedingung ausweisen! Nach dem Lauf deaktivieren (`DELETE`), `active:false` prüfen und Normalmodus-Ban gegenprüfen. Manuelle Operator-Blocks (`POST /api/v1/blocks`) werden nie unterdrückt.

---

## 8. Zusammenspiel GeDefense Linux ↔ GeDefense WordPress

| Schicht | GeDefense Linux (dieses Repo) | GeDefense WordPress (`gedefensewp`) |
|---|---|---|
| Perimeter | XDP/TC, Kinetic, Allowlist, L7-Inline-WAF | ZEUS WAF / HTTP-Regeln, CSP-Header |
| Host | XDR, `AP-0`–`AP-9` (`S20`/`S21`), BPF-LSM, FIM, Hardening, Vault | (kein Kernel-Zugriff) |
| Anwendung | L7-Inspect, HTML-Tag-Kontext-Airlock (`GF-007`), Web-Evidence (`AlertOnly: true`) | HADES/Login-Cloaking, WP-Hardening, TRINITY/AEGIS |
| Grenze | Host / Sensor / Policy / Evidence | PHP-Prozess / WP-Instanz (Bridge = Alpha-Preview) |

- Ein L7-`403` löst **niemals** allein ein Host-`SIGKILL` aus (`AlertOnly: true`, `ResponseScore: 0`).
- WordPress-CSP-/Plugin-Befunde sind kein Linux-Bug; pro Schicht eigene Logs prüfen. Keine WP-Bridge-Secrets in Linux-Logs/Reports.

---

## 9. OS-Hinweise, Labor-/Kernel-Eigenheiten & Diagnose

### 9.1 OS-spezifische Prüfpunkte
- **Arch Linux / CachyOS:** `pacman -Syu` (keine Partial Upgrades!), AUR-Builds (`yay`/`paru`) beobachten, `base-devel` auf reinen Office-Clients vermeiden, **volle** Qt6-Versionsgleichheit prüfen (§2.4), `/sys/kernel/security/lsm` muss `bpf` enthalten.
- **Ubuntu / Linux Mint:** AppArmor (`aa-status`), `unattended-upgrades`, Snap/Flatpak-Pfade und `ufw status` prüfen.
- **Debian:** Kernel-Version (BPF-LSM & Helper ≥ 6.12/6.18+, Standard-6.1/6.12 im Labor nicht qualifiziert), AppArmor und `apt`-Hooks prüfen.
- **RHEL / Rocky / Alma / Fedora:** SELinux (`getenforce` → `Enforcing`), `firewalld`, `dnf`/`rpm` und optional OpenSCAP (`oscap`).

### 9.2 Klassifizierungsregel & typische Signale
- **Bestätigter Produktbefund** = reproduzierbar auf qualifizierter Zielumgebung mit Roh-Evidenz.
- **Dokumentiertes Opt-in / Phase 2** = z. B. Feed Auto-Enforce, Witness, Parser Cells, Emergency Lockdown, Chameleon, Guardian, WP-Bridge Alpha.
- **Labor-/Kernel-Artefakt** = 2 vCPU/2 GB, fehlendes `lsm=…,bpf`/BTF, Debian-6.1/6.12, WSL, KVM-Clocksource/VirtIO-Timing.

| Beobachtung | Bedeutung / Diagnose |
|---|---|
| `AP-6 dns` `read_failures` | Ring-/Drain-Lesefehler; steigende Werte mit `journalctl -u gedefense-core` prüfen (ohne BTF nicht qualifiziert). |
| `persistence` `*_offsets_ok=false` / `exec_inode` `comm-fallback` | BTF-Offsets nicht validiert → degradiert, **kein** voller Detection-/Gate-Erfolg. |
| `S20` (`XDR.S20.LOG_SATURATION`) / `S21` (`XDR.S21.LOWSLOW_BEACON`) | Syslog-Bursts/Skew (`O_NOFOLLOW`-Watcher) bzw. gestaffelte Credential-/Honey-Reads + `LOW_SLOW_TAINT` im `styx_egress`. |
| `bpf-guard` Event-Volumen | Legitime Kernel-/Container-Aktivität möglich; auf `denies`, Helper-Risiken und self-tamper achten. |
| `clocksource` / VirtIO-Meldungen | KVM-/WSL-Timing kann TTFA verfälschen; als Labor-Artefakt ausweisen. |
| `Qt6 ABI version skew` / SDDM-Crash | `qt6-base` vs. `qt6-svg`/`qt6-tools`/`qt6-declarative`/`qt6-wayland` Patch-Drift → `sudo pacman -Syu` + `rollback-gedefense.sh --check-abi`. |

```bash
journalctl -u gedefense-core -u gedefense-control -u gedefense-access -u gedefense-cell-helper -u gedefense-capture-helper -n 250 --no-pager
systemctl is-active gedefense-{bpffs,core,control,access,cell-helper,capture-helper,updater.path}
sudo bash scripts/validate-installed-linux-host.sh <interface>
sudo /opt/vgt/gedefense/current/scripts/rollback-gedefense.sh --check-abi
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/antispyware/status" | jq '{sensors, dns: .dns?, bpf_guard: .bpf_guard?}'
dmesg | grep -iE 'bpf|lsm|btf|verifier|clocksource|virtio' | tail -40
```

`NOT_TESTED` ist ein gültiger, ehrlicher Status.

---

## 10. Sichere Updates, Rollback & Verifikation

- **Bevorzugt:** signierte A/B-Offline-Bundles über `/api/v1/updates/*` / `gedefense-updater` (`>=`-Toolchain-Floor **`go1.27.5`**, hybride Signatur `ML-DSA-87` + `SLH-DSA`, Auto-Rollback).
- **Migration `≤ 6.4.3 → 7.0.0`:** einmalig per `VGT_GeDefense_V6_7.0.0_OneClick.run`; vorher bei aktivem `titan_exec` kurz auf `observe` setzen (§5.9), danach zurück auf `untrusted`. Hosts mit dynamischen Web-Roots in der Alt-FIM-Baseline einmalig per `POST /api/v1/fim/baseline` + Scan aktualisieren.
- **Kein Hot-Swap** einzelner Binaries im laufenden Enforce-Betrieb ohne ausdrückliches Wartungsfenster, VM-Snapshot und vollständige Nachprüfung.
- **Rollback:** `sudo /opt/vgt/gedefense/current/scripts/rollback-gedefense.sh --snapshot` (vor Upgrade), `--check-abi` (volle Qt6-Patch-Version + `ldd`) und `--rollback` (oder automatisches Updater-Health-Gate-Rollback).

### Verbindliche Gates & Definition of Done für jede neue Session

- [ ] `VERSION` / `const version` geprüft und unverändert gelassen (außer expliziter Release-Auftrag).
- [ ] Zielrolle geklärt (`desktop_sovereign`, `desktop_gamer`, `desktop_office`, `server_sovereign`, `server_office`, `server_fortress`), Kernel/BTF/`lsm=…,bpf` und auf Desktop/Arch volle Qt6-ABI-Gleichheit belegt.
- [ ] Read-only-Bestandsaufnahme **vor** jeder Änderung; Änderungen mit Preview (`POST /api/v1/settings/{module}/preview`), minimalen eng gebundenen Ausnahmen und Verifikation danach (`status`, `fim`, `journalctl`, SSH/GUI/App).
- [ ] Test-Mode (falls genutzt) zeitlich befristet, am Ende deaktiviert und Normalmodus-Ban gegengeprüft.
- [ ] Code-/Architektur-/Doku-Gates tatsächlich ausgeführt (Exitcodes dokumentiert):
  - `cd control && go vet ./... && go test -race -count=1 ./...` (inkl. `TestArchitectureBoundaries` & `TestAPIContractGolden`)
  - `cd gateway && go vet ./... && go test -race -count=1 ./...`
  - `bash scripts/checksec-gate.sh` (PIE + Full RELRO + stripped, `GF-009`), `bash scripts/security-audit.sh`, `python3 scripts/check-doc-links.py` (`0` broken)
  - Bei Shell-Skripten: `bash -n scripts/*.sh`
- [ ] Zero-Secret eingehalten (keine Tokens, Keys, QR-Codes, privaten IPs, keine internen `Next.md`-Notizen); offene Punkte ehrlich als `NOT_TESTED` / Artefakt / Opt-in ausgewiesen.
