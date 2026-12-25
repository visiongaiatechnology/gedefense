# AGENTS.md — GeDefense Linux 6.4.5

**Verbindliche Arbeits- und Aktivierungsanleitung für jede neue KI-Session (DeepSeek, Gemini, ChatGPT, …).**
Stand: 2026-12-23 · Zielversion: **6.4.5** · Status: Public Beta, nicht unabhängig extern auditiert.

> Dieses Dokument ist upload-fähig: keine Tokens, keine Schlüssel, keine echten Host- oder Produktions-IPs.
> Alle Beispiele sind Platzhalter aus Dokumentations-/Labornetzen (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.168.56.0/24`). Niemals echte Zugangsdaten, Private Keys oder Host-Adressen in Repo, Logs, Issues oder Berichte schreiben.

## 0. Zuerst lesen — Reihenfolge und Quellenwahrheit

1. `VERSION` und `control/main.go` (`const version = "6.4.5"`): Version **nicht** eigenmächtig erhöhen. Interne Test-Builds behalten `6.4.5` und werden über Build-Tag/Commit/SHA-256 gekennzeichnet.
2. `CHANGELOG.md` (Abschnitt 6.4.5 + 6.4.4), `README.de.md` (Status, Grenzen), `SECURITY.md`, `docs/SECURITY-MODEL.md`, `docs/security/THREAT-MODEL.md`.
3. `docs/INSTALLATION.md`, `docs/operations/ONECLICK-INSTALL.md`, `docs/operations/OPERATIONS.md`, `docs/CONFIGURATION.md`.
4. Für die Tiefe: `docs/L7-INLINE-PRODUCER.md`, `docs/POINT1-TITAN-EXEC-GATE.md`, `docs/POINT2-PARSER-CELLS.md`, `docs/POINT3-EGRESS-BEACON.md`, `docs/POINT4-WITNESS.md`, `docs/POINT5-LOCKDOWN.md`, `docs/ANTISPYWARE.md`, `docs/API-REFERENCE.md`.
5. Bei Widerspruch gilt: **aktueller Quellcode + Live-Status der Zielmaschine > Dokumentation**. Mehrere Alt-Dokumente tragen noch ältere Versionsüberschriften oder veraltete Request-Feldnamen. Vor jedem API-Aufruf die Handler-/Typdefinitionen prüfen.

Nie Sicherheitsprüfungen/TLS/Allowlist „nur zum Testen“ abschalten. Keine VM-/Produktivtests ohne ausdrückliche Freigabe. Keine Änderungen an `VERSION`, Release-Keys oder öffentlichen Mirror-Repos ohne Auftrag.

---

## 1. System- und Kernel-Voraussetzungen

### 1.1 Pflichtprofil

| Punkt | Anforderung |
|---|---|
| OS / Architektur | Linux **x86_64**, `systemd` als PID 1, root für Installation |
| Paketmanager | `apt`, `dnf`/`yum`, `pacman` oder `zypper` |
| Laufzeit | `libargon2.so.1` (für `gedefense-access`), `python3` für Installer/Tooling |
| Kernel | **≥ 6.18** (Laborstand 6.4.5: Ubuntu 24.04 HWE, Kernel 6.18/7.0), `x86_64` |
| Pflicht-Capabilities | eBPF/XDP, BTF (`/sys/kernel/btf/vmlinux`), BPF-LSM, Tracepoints/Kprobes, cgroup v2, RingBuf, pidfd |
| Aktives LSM | `bpf` in `/sys/kernel/security/lsm` **und** `lsm=…,bpf` in der Boot-Cmdline |

### 1.2 Warum Debian-12-Standardkernel (6.1 / 6.12) nicht taugen

In unseren Laborläufen sind Debian-12-Standardkernel **6.1** und **6.12** an der benötigten Kombination aus **BTF-Geometrie, eBPF-Helpern und aktivem BPF-LSM** gescheitert. Das ist eine Laborbeobachtung, kein allgemeiner Kernel-Bug: Ohne passende BTF-Offsets/Helper bleiben Gate-Funktionen (`exec_inode`, `persistence`, `titan_exec`) `inactive`/`degraded` oder verweigern den Attach. Ein älterer Kernel ist daher **nicht qualifiziert**, auch wenn `uname` „6.x“ zeigt. Für reproduzierbare Genesis-/HardRed-Läufe den HWE-/Labor-Kernel verwenden.

**BTF-Regel:** `/sys/kernel/btf/vmlinux` muss vorhanden und zum laufenden Kernel passend sein (`CONFIG_DEBUG_INFO_BTF=y`). Der Core validiert die Offsets beim Start. Fehlt BTF oder passen Offsets nicht, wird **nicht** „aktiv“ behauptet: das betroffene Gate meldet `inactive`/`degraded`, `exec_inode` fällt ggf. auf den schwächeren `comm-fallback` zurück (ehrlich geloggt, nicht gleichwertig).

**eBPF-Helper-Regel:** `CONFIG_BPF_SYSCALL`, `CONFIG_BPF_JIT`, `CONFIG_BPF_LSM=y`, `CONFIG_CGROUP_BPF`, `CONFIG_DEBUG_INFO_BTF=y`, XDP-Treiber (native) oder generischer XDP/TC-Fallback. Es gibt keinen Rust/eBPF-Build „auf Verdacht“ am Zielhost ohne passende Toolchain (`bpf-linker 0.10.3`, Rust nightly `2026-07-16`, Rust stable `1.97.1`) – die OneClick-/Release-Pakete bringen die geprüften Artefakte mit.

### 1.3 `lsm=…,bpf` ist Boot-Parameter, nicht Settings

BPF-LSM lässt sich **nicht** zur Laufzeit per Settings aktivieren. Der Boot-Parameter muss `bpf` enthalten; die vorhandene LSM-Liste erhalten (z. B. `lockdown,capability,landlock,yama,apparmor,ima,evm,bpf`). Nur `bpf` allein einzusetzen kann andere LSM-Schutzschichten verlieren – **nicht** tun. Nach Änderung neu booten und prüfen:

```bash
cat /sys/kernel/security/lsm          # muss "bpf" enthalten
test -s /sys/kernel/btf/vmlinux && echo "BTF vorhanden"
uname -r
```

Fehlt `bpf` in `/sys/kernel/security/lsm`: `titan_exec`, `CredentialGuard`, `BPF_GUARD` und Zell-LSM-Policies melden ehrlich `inactive`; das ist kein Produktfehler, sondern eine fehlende Host-Qualifikation. Erst Boot-Cmdline korrigieren, rebooten, dann erneut prüfen.

### 1.4 Ressourcen — 4 vCPU / 4 GB RAM sind die Labormindestgröße

Für den Komplett-Stack **plus WordPress** im Labor: **4 vCPU / 4 GB RAM**. Auf **2 vCPU / 2 GB** wurde in unserem Betrieb ein `gedefense-control`-**Soft-Lockup/Watchdog** beobachtet (CPU-Starvation unter Last; nicht als universeller Beweis für jede 2-vCPU-Maschine zu lesen, aber als belastbare Betriebsgrenze für Tests). Kleinere VMs sind kein gültiges Benchmark-Ziel; Last-/WAF-/L7-Messungen auf 2 vCPU/2 GB sind nicht vergleichbar. Ausreichend Disk für Releases, Evidence-Ledger, FIM, Quarantäne, Logs (mindestens 20 GB frei empfohlen).

---

## 2. Installation und Schnittstellenwahl

```bash
# Installer + Sidecar laden und prüfen (Platzhalter-URLs; Release-Dateien der 6.4.5 verwenden)
sha256sum --check VGT_GeDefense_V6_6.4.5_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.5_OneClick.run
sudo GEDEFENSE_INTERFACE=eth0 ./VGT_GeDefense_V6_6.4.5_OneClick.run
```

- **Interface explizit setzen:** `GEDEFENSE_INTERFACE=<echte Daten-NIC>` (NIC via `ip -br link` / `ip -o route get 1.1.1.1` ermitteln). Niemals auf ein hartcodiertes `enp0s8` verlassen. Der Installer ersetzt `--interface=auto` in `gedefense-core.service` durch `${INTERFACE}`; alternativ in `/etc/vgt/gedefense/gedefense.toml` `[network] interface` setzen und `gedefense-core` neu starten. Prüfen: `systemctl cat gedefense-core | grep ExecStart`.
- **Temporäre NAT-NIC:** Nur für die Paketinstallation nötig. **Nach** Abschluss der Paketinstallation entfernen und die endgültige Daten-NIC (Host-only/Produktion, stabile Namen/IPs) verwenden. Sonst landen XDP/Management-Allowlist/Interface-Erkennung auf der falschen NIC. Danach `systemctl restart gedefense-core` und Preflight erneut prüfen.
- **Kein direktes Editieren** von `/etc/vgt/gedefense/gedefense.toml` im laufenden Betrieb, wenn eine Runtime-Settings-API existiert (Settings werden authentifiziert persistiert; direktes Editieren erzeugt FIM-/Drift-Befunde).
- Dienststatus: `systemctl status gedefense-bpffs gedefense-core gedefense-control gedefense-access --no-pager`; Liveness/Readiness: `curl -sf http://127.0.0.1:9844/livez`, `curl -sf http://127.0.0.1:9844/readyz`.

---

## 3. Vollständige Aktivierungs-Checkliste — Reihenfolge einhalten

**API-Konventionen:** Control Plane loopback `http://127.0.0.1:9844` (oder Gateway `https://127.0.0.1:9843` mit Session/RBAC/Step-Up). Jeder `/api/v1/*`-Aufruf braucht `Authorization: Bearer <TOKEN>`. **Jede Mutation** (POST/PUT/DELETE) braucht eine **pro Request eindeutige** `X-VGT-Request-ID: <uuid>` – sonst `409` (Replay-Schutz); bei JSON-Body zusätzlich `Content-Type: application/json`. Der Operator-Token gehört in eine 0600-Datei/Umgebungsvariable, nie in dieses Dokument oder Shell-History.

```bash
export API=http://127.0.0.1:9844
read -rsp "Operator-Token (aus geschützter Quelle, nicht loggen): " TOKEN; echo
newid() { uuidgen; }
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/status" | jq '{enforcement,xdr:{mode:.xdr.mode,degraded:.xdr.degraded,sensor:.xdr.sensor},core_connected,release:.release.phase,kernel_policy_state:.release.kernel_policy_state,protection:.protection}'
```

Reihenfolge (jede Stufe erst nach erfolgreichem Vor-Check):

### 3.1 Beobachten und Baseline erfassen

- `GET /api/v1/status`, `GET /api/v1/release`, `GET /api/v1/release/readiness` abfragen. Erwartung nach Installation: `phase=observe`, signierte Observe-Policy, `core_connected=true`, `xdr.mode=observe`, `kernel_policy_state` noch nicht `verified-enforce`.
- Kernel-Gates prüfen: `GET /api/v1/antispyware/status`, `GET /api/v1/titan/exec/status` und `GET /api/v1/status` (Feld `protection`); auf `bpf-lsm inactive` achten (→ Abschnitt 1.3).
- `GET /api/v1/hardening/posture` und `GET /api/v1/feeds/status` als Ausgangsstand notieren.

### 3.2 Management-Allowlist zuerst (Aussperr-Schutz)

Die Allowlist ist **immun** gegen automatische Sperren. Eigene Operator-/Test-Zugänge (mindestens die steuernde Management-IP, z. B. Labornetz `192.168.56.1/32` oder eine RFC-5737-Adresse) **vor** jeder Promotion eintragen:

```bash
curl -sS -X POST "$API/api/v1/allowlist" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" \
  -H "Content-Type: application/json" -d '{"target":"192.0.2.10/32"}'
```

Enforce verweigert den Übergang bei leerer Allowlist. `GET /api/v1/settings/network` bzw. `GET /api/v1/status` (`settings.management_allowlist`) zeigt die aktuelle Liste. Keine `0.0.0.0/0`-Allowlist; nur exakte Operator-CIDRs.

### 3.3 Observe → Canary → Enforce (`verified-enforce`)

Nur über die Release-API, nie per Setting „mode=enforce“:

```bash
# 1) Canary
curl -sS -X POST "$API/api/v1/release/transition" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"target":"canary","confirmation":"PROMOTE:CANARY","reason":"controlled lab canary"}'
# 2) Enforce (erst wenn Readiness/Soak-Gates erfüllt; ggf. Mindestzeiten abwarten)
curl -sS -X POST "$API/api/v1/release/transition" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"target":"enforce","confirmation":"PROMOTE:ENFORCE","reason":"verified enforce qualification"}'
```

Erfolg prüfen: `GET /api/v1/status` → `release.phase="enforce"`, `release.ready=true`, `release.kernel_policy_state="verified-enforce"`, `release.emergency_stop=false`, `enforcement="enforce"`, `xdr.mode="enforce"`. `protection.gaps` muss leer sein (außer einem bewusst aktiven Test-Mode-Gap `test_mode_no_ip_ban`). Kein Gate umgehen (Soak, signierte Policy, Kernel-Policy-Verifikation, Allowlist-Sync). Bei Blockern: Ursache lesen, nicht „weiterklicken“.

### 3.4 L7 Inline-WAF (Nginx → Unix-Socket → Origin)

1. In Settings `l7.enabled=true`, `l7.mode="block"`, `l7.inline_enabled=true`, `l7.inline_upstream="http://127.0.0.1:8080"` (Origin Nginx/PHP-FPM auf Loopback). Module über `GET /api/v1/settings/l7` holen, gezielt ändern und mit `PUT /api/v1/settings/l7` **vollständigem** Settings-Objekt + `expected_revision` zurückschreiben:

```bash
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/settings/l7" > /tmp/l7.json
jq '{expected_revision:.revision, settings:(.settings | .enabled=true | .mode="block" | .inline_enabled=true | .inline_upstream="http://127.0.0.1:8080")}' /tmp/l7.json > /tmp/l7-put.json
curl -sS -X PUT "$API/api/v1/settings/l7" -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" --data-binary @/tmp/l7-put.json
```

2. Nginx-`location /` auf `http://unix:/run/vgt-gedefense-l7/edge.sock:/` proxies (siehe `docs/L7-INLINE-PRODUCER.md` §3.2); Header `X-Gedefense-Client-Ip` und `X-Gedefense-Original-Scheme` setzen. Webserver-User muss in `l7.socket_group` oder `l7.allowed_peer_gids` stehen. Socket ist **kein TLS-Endpunkt**.
3. **`l7.tls_enabled=false`** ist richtig, wenn Nginx TLS terminiert und danach HTTP über Loopback/Unix an die Edge geht (Standard-Setup; keine doppelte TLS-Terminierung, keine Zertifikatsverwaltung für die Edge nötig). `true` nur, wenn GeDefense selbst TLS-Terminierung/Sensor mit passenden `tls_allowed_domains`/Zertifikaten übernehmen soll.
4. Verifikation: `curl --unix-socket /run/vgt-gedefense-l7/edge.sock http://localhost/<pfad>`; `GET /api/v1/status` → `l7.mode=block`, `inline_healthy=true`, Request-Zähler steigen. Blocktest nur mit synthetischem Payload (z. B. `?id=1 UNION SELECT 1`), erwartet HTTP 403.

### 3.5 StyX: Per-Cell-Allowlist für die `nginx`-Cgroup

StyX ist standardmäßig aus (`enabled=false,mode=off`). Aktiviere zuerst `mode="monitor"` (Telemetrie), dann `mode="enforce"` und **erst dann** Per-Cell-Regeln. Cgroup-Pfad der Nginx-Worker ermitteln: `systemctl show -p ControlGroup nginx` → z. B. `/system.slice/nginx.service`. In `settings.styx`:

```json
{
  "enabled": true,
  "mode": "enforce",
  "log_flows": true,
  "per_cell": [{"cgroup_path": "/system.slice/nginx.service", "mode": "enforce", "dns_resolver": true, "allow_host_allowlist": false}],
  "allowlist": [
    {"cgroup_path": "/system.slice/nginx.service", "cidr": "127.0.0.1/32", "port_lo": 8080, "port_hi": 8080, "proto": "tcp"},
    {"cgroup_path": "/system.slice/nginx.service", "cidr": "127.0.0.53/32", "port_lo": 53, "port_hi": 53, "proto": "udp"}
  ],
  "dns_resolvers": ["127.0.0.53/32"]
}
```

**Allowlist-Formen:** Subnetz-CIDR nur als Wildcard (`proto:"any", port_lo:0, port_hi:0`); Proto-/Einzelport-Regeln nur auf einem IPv4-Host-CIDR `/32` (IPv6 `/128` ist in Phase 1 wildcard-only). Ungültige Kombinationen werden mit konkretem Korrekturhinweis abgelehnt, nicht erweitert; Details in `docs/CONFIGURATION.md` (Abschnitt „StyX allowlist“).

Das ist ein **Auszug** der Namespace-Felder; zum Setzen den vollständigen Namespace über `GET /api/v1/settings/styx` holen, die Felder ersetzen und mit `expected_revision` per `PUT` schreiben. Ohne Allowlist für den Nginx-Worker bricht Enforce dessen Upstream-/DNS-Traffic. Verifikation: `GET /api/v1/styx/status` (Kernel-Status, `attached`, Zellenzuordnung, keine `unresolved`-Identitäten); `GET /api/v1/styx/beacons`. Wenn Zellen nicht aufgelöst sind: Cgroup-ID/Pfad prüfen, nicht Allowlist erweitern.

### 3.6 LPE Guard: Worker-Cgroup-Klassifizierung **vor** Apply

1. `worker_guard` so konfigurieren, dass Nginx-/PHP-FPM-Worker erkannt werden (`comms`/`uids`; Standard-Namen je Distribution prüfen). LPE Guard verwendet denselben Worker-Scan für seine Socket-Policy.
2. `lpe_guard.enabled=true` im Namespace setzen (Modul-API mit vollständigem Settings-Objekt). `GET /api/v1/lpe-guard/status` muss `capability="active"` (nicht `inactive`), einen plausiblen `reason` und in `socket_policy[]` **Worker-Einträge mit `cgroup_id`, `comm`, `deny`** zeigen (nicht leer). Fehlt der Worker-Scan, ist der Socket-Plan leer → zuerst `worker_guard`/`comms`/`uids` korrigieren, nicht `apply` erzwingen.
3. Erst dann `POST /api/v1/lpe-guard/apply` (ohne Body, mit Auth + `X-VGT-Request-ID`). **200 nur wenn alle Pfade bestätigt** (Socket-Policy, StyX-Profil, ASLR). `409` = Teil-Apply: Antwortfelder `socket_error`/`styx_error`/`hardening_error` lesen, nicht als Erfolg werten; `503` = deaktiviert/kein Engine. Danach erneut Status prüfen (`mode` muss bei erfolgreichem Apply `enforce` werden; `socket_policy[].applied=true`).

### 3.7 FIM-Baseline und Rebaseline-Protokoll

- **Initiale Baseline** (vor dem Seal): `POST /api/v1/fim/baseline` **ohne Body** (mit Auth + Request-ID) → signierte/verschlüsselte FIM-Generation für die konfigurierten Schutzpfade. `GET /api/v1/fim` zeigt Generation, Baseline-Umfang, Abweichungen.
- **Release-Rebaseline nach Konfigänderung** (nur erlaubt in `enforce`, `fail_safe_verified=true`, `kernel_policy_state=verified-enforce`, kein Emergency Stop):

```bash
curl -sS -X POST "$API/api/v1/fim/baseline" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"scope":"release","reason":"authorized config change after verified change window","confirm":"REBASELINE RELEASE"}'
```

`confirm` muss exakt `REBASELINE RELEASE` sein, `reason` 8–240 Bytes. Der Scope umfasst Release-Artefakte plus die fest erlaubten Config-Pfade (`/etc/vgt/gedefense/gedefense.toml`, `xdr-baseline.json`, die gedefense-systemd-Units, tmpfiles). **Kein** Rebaseline auf bloßes „FIM meckert“ hin: Abweichung ist Evidenz. Nach Rebaseline `GET /api/v1/fim` (Abweichungen = 0) und `GET /api/v1/xdr/integrity` prüfen. Legacy-FIM ohne Release-Rebaseline bleibt rot; niemals Baseline-Dateien oder MACs von Hand editieren.

### 3.8 Hardening-Profil `astraeaos-cis-l1` per Transaktion

Nicht direkt `sysctl -w` für den ganzen Katalog. Transaktionen (compare-and-set, Auto-Rollback):

```bash
curl -sS -X POST "$API/api/v1/transactions/preview" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"type":"hardening.sysctl-profile","summary":"CIS L1 sysctl baseline","reason":"initial hardening","payload":{"profile":"astraeaos-cis-l1"}}'
# Antwort-ID als TX-ID einsetzen:
curl -sS -X POST "$API/api/v1/transactions/$TX_ID/apply" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d '{"confirmation":"APPLY <TX-ID>"}'
```

Apply bestätigt nur nach Verifikation aller Werte. `GET /api/v1/transactions` und `GET /api/v1/hardening/posture` danach prüfen; Reverse mit `{"confirmation":"REVERSE <TX-ID>"}`. **Umgebungsbedingte Punkte** (LUKS, TPM, Secure Boot, nicht vorhandene Hardware) getrennt bewerten: sie sind teils `org_required`/`unavailable`/Opt-in und kein „vergessener“ Produktfehler. Keine erfundenen Compliance-Aussagen aus Lynis-Score oder leerem `gaps[]` ableiten.

### 3.9 Parser Cells: Root-Profile + gepinnter Binary-Hash

Parser Cells starten mit **leerer Profilliste** (kein Fehler, sondern Fail-safe). Neue Parser nur bewusst hinzufügen:

1. Parser-Binary root-owned, nicht world-writable, kein Symlink; SHA-256 messen.
2. In `/etc/vgt/gedefense/parser-profiles.conf` (root:root, 0640, kein TOML; Format `[profile <id>]`, `key=value`) Block mit `binary`, `sha256`, `argv`, erlaubten `env`-Namen und Limits anlegen. Vorlage: `packaging/templates/parser-profiles.conf`. Niemals Pfade/Argumente aus API/Netz in Profile übernehmen.
3. `systemctl restart gedefense-cell-helper.service`; `GET /api/v1/parser-cells/status` muss Profil geladen und Helper healthy zeigen; `GET /api/v1/parser-cells` listet Zellen. Fehlender Hash/abweichendes Binary → Helper verweigert Profil (fail-closed). Erst danach Zellen öffnen (`POST /api/v1/parser-cells/open`, `inputs`, TTL beachten).

### 3.10 Threat Feeds: `NEVER_SYNCED` ist ehrlich, nicht kaputt

`GET /api/v1/feeds/status` liefert anfangs `NEVER_SYNCED` (kein Sync erfolgt). Für einen **bewusst offline** betriebenen Host ist das der korrekte Zustand; keine Feeddaten erfinden. Für Online-Betrieb: `feeds_enabled`/Threat-Intel-Namespace aktivieren, TUF-Vertrauen (gepinnte Root-/Signing-Keys) prüfen, dann `POST /api/v1/feeds/sync` (optional danach bewusst `POST /api/v1/feeds/apply`). **Feed Auto-Enforce bleibt standardmäßig aus** (opt-in, nur mit TUF). Niemals Feed-Inhalte oder TUF-State manuell schreiben.

### 3.11 `titan_exec:untrusted` (`lsm_link=pinned`) und Wartungsregel

- Voraussetzung: aktives BPF-LSM (Abschnitt 1.3), valide BTF-Offsets. Namespace `titan_exec`: `enabled=true`, `mode="untrusted"` (bzw. gewünschter dokumentierter Modus), `require_ctime=true`; Allowlist-Quellen (`exec_roots`, Paket-/FIM-Evidenz oder explizite `allow_paths`) kompilieren lassen.
- Prüfen: `GET /api/v1/titan/exec/status` (Modus, `lsm=active`, `offsets=valid`, attached/entries) und `GET /api/v1/status` (`xdr`/`core_mode`). Das gepinnte LSM-Link bleibt auch bei gestopptem `gedefense-core` aktiv (`lsm_link=pinned`, Link-Pin-Handoff).
- **Wartungsregel:** Bei aktivem `titan_exec` niemals Binaries aus `/tmp`, `/dev/shm` oder world-writable Pfaden starten – sie werden als `UNTRUSTED_PATH`/`TMPFS`/`MEMFD` abgelehnt (bis hin zu `SIGKILL`). Tarballs immer mit `tar --no-same-owner -xf …` entpacken und `chown -R root:root`; nie „nur kurz“ die Allowlist für `/tmp` öffnen.
- **Vor Upgrades** (insbesondere OneClick `≤6.4.3 → 6.4.5`, siehe CHANGELOG): `titan_exec` kurzfristig per Modul-API auf `mode:"observe"` setzen, Upgrade durchführen, dann `mode:"untrusted"` wiederherstellen und Status prüfen. Das ist die dokumentierte Ausnahme, kein Dauerzustand.

---

## 4. Test-Mode `block_without_ban` (TTL-begrenzt, opt-in)

**Zweck:** Erstinbetriebnahme, automatisierte Pentests und HardRed-/Genesis-Läufe, bei denen die Test-IP nicht dauerhaft durch Kinetic/XDR gesperrt werden soll, **ohne** irgendeinen Schutz abzuschalten. Alle Schilde bleiben scharf: `enforce`, L7-Block/HTTP 403, `titan_exec:untrusted`, `xdr=enforce`, `worker_guard=enforce`, `kinetic=block`-Erkennung, Incident, Evidence. Unterdrückt wird **nur** die persistente IP-Sperre (`state.AddBlock*` + `coreAddContainment`) für die **explizit gelisteten** Test-CIDRs. Es ist das Gegenteil einer Allowlist: Der Test-Traffic wird weiter erkannt/blockiert, aber nicht dauerhaft gebannt.

### 4.1 Aktivierungsbeispiel (CIDR + TTL Pflicht)

```bash
export EXPIRES="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"

# Status (jeder authentifizierte Operator/Observer)
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/test-mode" | jq .

# Aktivieren/aktualisieren — nur Operator, mit eindeutiger Request-ID
curl -sS -X POST "$API/api/v1/test-mode" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" -H "Content-Type: application/json" \
  -d "{\"enabled\":true,\"allowed_cidrs\":[\"192.168.56.101/32\"],\"suppress_kinetic_bans\":true,\"suppress_xdr_ip_bans\":true,\"expires_at\":\"$EXPIRES\",\"reason\":\"RedHard genesis baseline\"}" | jq .

# Sofort deaktivieren
curl -sS -X DELETE "$API/api/v1/test-mode" \
  -H "Authorization: Bearer $TOKEN" -H "X-VGT-Request-ID: $(newid)" | jq .
```

Alternativ zu `expires_at` akzeptiert `POST` `ttl_seconds` (1…86400) statt `expires_at` – **nicht beides**. `expires_at` ist RFC3339, muss in der Zukunft und **≤ 24 h** liegen. Erlaubte CIDRs: exakte Host-IPs oder IPv4 **/24 oder schmaler**, IPv6 **/64 oder schmaler**; `0.0.0.0/0`, `::/0`, breitere Netze und leere Listen werden mit **HTTP 400** abgelehnt. `suppress_kinetic_bans` und/oder `suppress_xdr_ip_bans` müssen mindestens eines `true` sein. Default ist `test_mode = nil`/`enabled=false` (kein Verhalten geändert).

### 4.2 Sichtbarkeit und was der Modus **nicht** tut

- `GET /api/v1/test-mode` und `/api/v1/status` → `test_mode: {active, enabled, allowed_cidrs, expires_at, suppressed_bans_total, last_suppressed_target, last_suppressed_rule_id, last_suppressed_at}`.
- Solange aktiv: `protection.gaps` enthält **`test_mode_no_ip_ban`**, `protection.summary` endet auf `(test-mode: no IP bans for <CIDRs> until <RFC3339>)`. Im Prometheus-Endpunkt: `gedefense_test_mode_suppressed_bans_total`; interner Zähler `bans_suppressed_test_mode_total`.
- Kinetic-Suppression: **kein** `state.AddBlockAt`, **kein** `coreAddContainment`; trotzdem Incident (`Action=block_without_ban`) + Evidence (`kind="MODE.TEST_MODE_SUPPRESSED_BAN"`, `action="block_without_ban"`, `test_mode=true`, `would_ttl_seconds=<n>`, `rule_id`). Sentinel `ErrSuppressedByTestMode` wird vom Aufrufer als erwartete Unterdrückung behandelt (kein Failure/Rollback).
- XDR-Suppression: **kein** `coreAddContainment`, **kein** `state.AddBlock`; Evidence `action="would_contain_ip_suppressed"`, `test_mode=true`; Incident wird weiter durch den XDR-Pfad geschrieben. **Manuelle Operator-Blocks** (`POST /api/v1/blocks`, Source `manual`) werden **nie** unterdrückt.
- Gates 0–4 (Emergency Stop, Allowlist, Broad-Sector, Subnet-Evidence, Live Release/Sensor/Policy) bleiben vor der Test-Mode-Pruefung aktiv; nicht gelistete Ziele werden normal gebannt. Nach `expires_at` greift automatisch wieder normales Banning (ohne Zutun; pruefen anhand `GET /api/v1/test-mode` → `active:false`).
- Audit/Evidence: `MODE.TEST_MODE_ENABLED`, `MODE.TEST_MODE_SUPPRESSED_BAN`, `MODE.TEST_MODE_EXPIRED` (einmal je Ablauf), `MODE.TEST_MODE_DISABLED`.

### 4.3 Sicherheitsregeln für den Test-Mode

1. **Niemals global:** keine `0.0.0.0/0`/`::/0`, kein breites Netz; nur exakte, zum Test gehörende Test-IP(s).
2. **Immer befristet:** kürzeste ausreichende TTL; Standard ≤ 1 h; Hard-Cap 24 h erzwingt die API.
3. **Nur Testzwecke:** kein Dauerzustand für Produktion; nach dem Lauf `DELETE /api/v1/test-mode`, `GET` bestätigen (`active:false`), dann **im Normalmodus gegenprüfen**, dass Kinetic echte Portscans wieder bannt (Test-IP nicht mehr gelistet; Block in `GET /api/v1/status` sichtbar; Zähler `suppressed_bans_total` bleibt unverändert).
4. Ein aktiver Test-Mode ist in jedem Bericht als **Testbedingung** zu kennzeichnen (`test_mode_no_ip_ban`), nicht als vollständige IP-Ban-Abdeckung zu verkaufen.

---

## 5. Zusammenspiel GeDefense Linux ↔ GeDefense WordPress

Die beiden Produkte sind **verschiedene Schichten**; ein Befund der einen Seite ist nicht automatisch ein Fehler der anderen.

| Schicht | GeDefense Linux (dieses Repo) | GeDefense WordPress (`gedefensewp`) |
|---|---|---|
| Perimeter | XDP/TC, Kinetic, Management-Allowlist, L7-Inline-WAF | ZEUS WAF / HTTP-Regeln, CSP-Header |
| Host | XDR, Anti-Spyware AP-0…AP-9, BPF-LSM (`titan_exec`, CredentialGuard, BPF_GUARD), FIM, Hardening, Quarantine | (kein Kernel-Zugriff) |
| Anwendung | L7-Inspect, Upload-/Raw-Body-Airlock, Web-Evidence (AlertOnly: Web-Event allein tötet keinen Prozess) | Login-Cloaking/HADES, Admin-Hardening, WP-spezifische Härtung, TRINITY/AEGIS sofern aktiviert |
| Vertrauensgrenze | Host/Sensor/Policy/Evidence | PHP-Prozess/WordPress-Instanz; Bridge ist **Alpha-Vorschau**, nicht für untrusted Mehr-Mandanten-Adminflächen freigeben |

Regeln gegen False Findings:
- CSP-Header oder fehlende WordPress-Härtung sind **kein** Linux-Befund; Linux-XDP/L7 blockiert ggf. vor WordPress – Testvektoren getrennt messen.
- Ein L7-`403` ist **kein** Host-Kill; die Web-Evidence-Isolationsbarriere (`AlertOnly: true`, `ResponseScore: 0`) verhindert eigenmächtige Prozess-Kills aus Web-Regeln. Erwarte keinen `SIGKILL` allein wegen eines WAF-Treffers.
- Doppelte WAF-Schichten (Nginx/ZEUS/L7) können sich gegenseitig die Sicht nehmen: pro Schicht eigene Logs/Status prüfen; Request erst klassifizieren, wenn Quelle (WP-Plugin vs. Linux-L7 vs. XDP) feststeht.
- WordPress-Bridge-Leases/Bridge-Keys sind nicht Teil dieses Repos; keine WordPress-Secrets in Linux-Logs/Reports.

---

## 6. Bekannte Labor-/Kernel-Eigenheiten und Diagnose

**Klassifizierungsregel (verbindlich):**
- **Bestätigter Produktbefund** = reproduzierbar auf qualifizierter Ziel-VM/Kernel, konkrete Evidenz (Log/API/Roh-Event), betroffene Schicht benannt, Schwere begründet. Nie aus einem einzelnen Zähler oder einer Doku-Abweichung ableiten.
- **Dokumentiertes Opt-in / Phase 2** = vom Produkt absichtlich standardmäßig aus/limitiert und in `docs/SECURITY-MODEL.md`, `SECURITY.md`, `README.de.md` benannt: z. B. Feed Auto-Enforce, Emergency Lockdown, Witness, Chameleon, gelockerte Parser-Cells-Profile, `AS-S16`/`AS-S17` standardmäßig `DETECTED_ONLY` (soweit noch so dokumentiert), WordPress-Bridge Alpha. Kein Defekt, sondern bekannte Grenze/Opt-in.
- **Labor-/Kernel-Artefakt** = Umgebung (2 vCPU/2 GB, fehlendes `lsm=…,bpf`, fehlendes BTF, Debian-Standardkernel 6.1/6.12, WSL, KVM-Clocksource/VirtIO-Timing). Als Umgebungsbefund dokumentieren, nicht als Produktfehler; nicht „wegdiskutieren“, aber auch nicht als Produktversagen verkaufen. Ein Artefakt darf nur dann als Produktbefund gelten, wenn es auf qualifizierter Zielumgebung reproduzierbar ist.

| Beobachtung | Wo | Bedeutung / Diagnose |
|---|---|---|
| `AP-6 dns` **`read_failures`** | Antispyware-/XDR-Status (DNS-Capture-Block) | Ring-/Drain-Lesefehler der Kernel-DNS-Telemetrie. Kleine, stabile Werte bei laufenden Events können Labor-/Timing-Artefakt sein; steigend oder `attached` trotz Fehlern prüfen: `journalctl -u gedefense-core -n 200`, `GET /api/v1/antispyware/status`; ohne BTF/passende Helper ist DNS-Capture nicht qualifiziert. |
| `persistence` **`readv_offsets_ok=false` / `writev_offsets_ok=false` / `identity_offsets_ok=false`** | `GET /api/v1/antispyware/status` (persistence-Report) | BTF-Offsets für die Prozess-/Datei-Identität nicht validiert → betroffene Persistence-Erkennung ist degradiert/inaktiv, **kein** Detection-Erfolg. Kernel/BTF-Version prüfen, Zielkernel qualifizieren. |
| `exec_inode` **`comm-fallback`** | Events/Gate-Report | BTF-Offsets oder Auth-Verifier nicht auflösbar: schwächere Comm-basierte Entscheidung, per Event `xdr.exec_inode_comm_fallback` sichtbar; nicht gleichwertig zu BTF-`exec_inode`-Gate. Kein stiller Fail-open-Erfolg. |
| **`bpf-guard` Event-Volumen** | `GET /api/v1/antispyware/status` / Events | Viele `events`/`loads`/`helper_risk` durch legitime Kernel-/Container-/Tool-Aktivität sind möglich; allein die Menge ist kein Rootkit-Beweis. Auf `denies`, konkrete Helper-Risiken, self-tamper und Wiederholbarkeit achten; `read_failures`/`drops` mit erfassen. |
| **`clocksource` / VirtIO-Hinweise** | `dmesg`/Journal der VM | KVM-/WSL-Clock-Wechsel, Virtualisierungs-Timing, `hrtimer`-Meldungen können TTFA/Latenz verfälschen. `dmesg | grep -iE 'clocksource|virtio|hrtimer'`, `cat /sys/devices/system/clocksource/clocksource0/current_clocksource`; als Labor-Artefakt dokumentieren, nicht als Schutzversagen. |

Diagnose-Befehle (nur lesend, mit Bedacht):

```bash
journalctl -u gedefense-core -u gedefense-control -u gedefense-access -u gedefense-cell-helper -u gedefense-capture-helper -n 250 --no-pager
systemctl is-active gedefense-{bpffs,core,control,access,cell-helper,capture-helper,updater.path}
systemctl show -p MainPID,ActiveState,Result gedefense-core gedefense-control
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/antispyware/status" | jq '{sensors, xdr: .dns?, bpf_guard: .bpf_guard?}'
dmesg | grep -iE 'bpf|lsm|btf|verifier|clocksource|virtio' | tail -40
```

`NOT_TESTED` ist ein gültiger Status. Keine Test-VM-/Live-Aussage erfinden; Versionsstände, Kernel, Architektur und tatsächlich ausgeführte Kommandos mit Exitcode im Bericht nennen.

---

## 7. Sichere Updates, Rollback und Zero-Secret-Regel

### 7.1 Updates

- **Bevorzugt:** signierter A/B-Offline-Bundle-Weg über das authentifizierte Update-UI/API (`/api/v1/updates/*`, `gedefense-updater`), inkl. Manifest-/Hybrid-Signaturprüfung, Preflight, Health-Gate, Auto-Rollback. Upload nur als Operator mit gültigem Step-Up/CSRF; niemals `/opt` oder `/etc/vgt` von Hand überschreiben.
- **Einmalige Migration ≤6.4.3 → 6.4.5:** laut CHANGELOG `VGT_GeDefense_V6_6.4.5_OneClick.run` nutzen (Toolchain-Floor-/Staging-/UI-Fixes sind erst ab 6.4.4/6.4.5 im A/B-Pfad). Vorher bei aktivem `titan_exec` auf `observe` schalten (Abschnitt 3.11), laufende FIM-/XDR-Evidenz sichern.
- **Keine Hot-Swaps von Einzelbinaries** in ein laufendes Enforce-System; für interne Test-Builds (gleiche Version) nur per explizit beauftragtem Binary-Swap im Wartungsfenster, mit vorherigem VM-Snapshot, Danach-Neustart der betroffenen Dienste und vollständiger `/api/v1/status`-/`/bootz`-Prüfung. Kennzeichnung: Commit + `vcs.modified` + SHA-256 + Build-Tag, Version bleibt `6.4.5`; nicht als offizielles Release ausgeben.
- Nach jedem Update: `version`, `release.phase`, `release.kernel_policy_state`, `core_connected`, `xdr.degraded`, `protection.gaps`, `evidence.healthy`, FIM-Generation, Link-Pin-/Titan-Status prüfen. `NOT_TESTED`-Punkte des Releases nicht als PASS verkaufen.

### 7.2 Rollback

- Vor jedem Eingriff: VM-Snapshot und Sicherung von `/etc/vgt/gedefense`, `/var/lib/vgt/gedefense` (inkl. Keys/State, Rechte 0600/0700), `/opt/vgt/gedefense/current`-Ziel, aktuellem `release …` Stand. Keine Keys in Tickets/Reports.
- Dokumentierter Rollback: `sudo /opt/vgt/gedefense/current/scripts/rollback-gedefense.sh --check-abi` und `--rollback` (bzw. automatisches A/B-Health-Gate-Rollback des Updaters). Danach Dienste/Status erneut prüfen; bei `protection.gaps` nicht „erledigt“ melden.
- Nach Rollback kann ein FIM-/XDR-Baseline-Mismatch bestehen (anderes Binary/Config) – nur über den dokumentierten Rebaseline-/Update-Weg bereinigen, nicht per Dateimanipulation.

### 7.3 Zero-Secret-Regel

Keine Tokens, API-Keys, Privatschlüssel, Zertifikats-Passwörter, `RELEASE_SIGNING_PUBLIC_KEY`-Werte, Session-Cookies, echten Host-/Produktions-IPs oder Kunden-/Angreiferdaten in `AGENTS.md`, Code, Commits, Issues, CI-Logs oder Screenshots. Beispiele nutzen ausschließlich Platzhalter/RFC-5737-Bereiche. Laufzeit-Secrets bleiben in `0600`-Dateien unter den vorgesehenen Pfaden (`/etc/vgt/gedefense`, `/var/lib/vgt/gedefense`), werden nie geloggt (auch nicht „nur der Prefix“) und bei versehentlicher Exposition sofort rotiert. Beim Bauen: `VERSION`/`const version` nicht eigenmächtig ändern; Build-Metadaten (Commit, `vcs.modified`, SHA-256) sind kein Secret.

---

## 8. Definition of Done für jede neue Session

- [ ] Version/Quelle/Commit und ob Test-Build geprüft; `VERSION`/`const version` unverändert (außer expliziter Release-Auftrag).
- [ ] Kernel/BTF/LSM-Status (`lsm` enthält `bpf`, BTF vorhanden) und Ressourcen (≥4 vCPU/4 GB) auf der Ziel-VM belegt; Abweichungen als Labor-/Kernel-Artefakt benannt.
- [ ] Aktivierung in der Reihenfolge aus Abschnitt 3 durchgeführt; jeder Schritt mit API-Antwort/Status belegt (nicht nur „sollte gehen“).
- [ ] Test-Mode nur bei Bedarf, mit TTL + explizitem CIDR, am Ende deaktiviert und Normalmodus-Ban gegengeprüft; `test_mode_no_ip_ban` im Bericht, solange aktiv.
- [ ] Tests: `cd control && go vet ./...`, `go build ./...`, `go test -race -count=1 ./...` tatsächlich ausgeführt (Exitcodes dokumentiert); bei WSL/Host-Toolchain die Toolchain-Floor-Tests nicht als Produktfehler interpretieren, sondern Ursache benennen.
- [ ] AGENTS.md bzw. Auftragsbericht aktuell; **keine** internen `Next.md`-/Agentennotizen ins öffentliche Repo; keine Secrets/privaten IPs; offene Punkte als `NOT_TESTED`/Artefakt/Opt-in sauber getrennt.
