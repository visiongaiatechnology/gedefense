# Operations Runbook — GeDefense Production Beta

## Betriebsgrundsatz

Ein Beta-Host startet immer in Observe. Keine gespeicherte Policy darf nach Reboot automatisch aktive Reaktion freigeben. Promotion erfolgt ausschließlich nach aktuellen Gesundheits- und Soak-Gates.

## Vor der Installation

- Out-of-Band-Konsole testen;
- reale Management-IP/CIDR bestimmen;
- Release-Public-Key root-eigen unter `/etc/vgt/gedefense/release.ed25519.pub` installieren;
- Manifest-SHA-256 über getrennten Kanal beziehen;
- Kernel-/NIC-Profil in der Supportmatrix bestätigen;
- Host als nichtkritischen Beta-Knoten klassifizieren.

## Installation

```bash
read -r -p "Veröffentlichter Manifest-SHA-256: " VGT_RELEASE_MANIFEST_SHA256
read -r -p "Management-IP oder CIDR: " VGT_MANAGEMENT_ALLOWLIST
export VGT_RELEASE_MANIFEST_SHA256 VGT_MANAGEMENT_ALLOWLIST
export VGT_RELEASE_PUBLIC_KEY="/etc/vgt/gedefense/release.ed25519.pub"
sudo -E ./scripts/install-beta.sh
```

Die Installation ist nur erfolgreich, wenn `/readyz` nach dem atomaren Wechsel grün wird. Andernfalls wird automatisch auf die vorherige Version zurückgeschaltet.

## Health Endpoints

```text
/livez   Prozess und HTTP-Loop leben
/readyz  aktuelle Beta-Phase erfüllt sämtliche Gates
/healthz Alias für Readiness
```

Ein Emergency Stop macht `/readyz` rot, lässt `/livez` aber grün.

## Basisdiagnose

```bash
systemctl status gedefense-bpffs gedefense-core gedefense-control
journalctl -u gedefense-core -u gedefense-control --since=-30min
curl --fail http://127.0.0.1:9843/livez
curl --fail http://127.0.0.1:9843/readyz
mountpoint /sys/fs/bpf
```

### Status-Hinweise (AP 4)

- `transaction.reconcile_deferred` (Warning) bzw. `reconcile_deferred=true` im
  Transaction-Status: Die Core-IPC-Verbindung antwortete beim Start noch nicht.
  Es wurde **nichts** als `recovery_required` reklassifiziert; der Abgleich wird
  automatisch alle paar Sekunden nachgeholt (`transaction.reconcile_completed`).
  `recovery_required` bedeutet weiterhin echte, fail-closed zu behandelnde
  Inkonsistenz.
- `styx.sync_state=applied` mit `paths_inactive>0` und
  `identities[].state=inactive`: konfigurierte `per_cell`-Units sind gestoppt
  (kein Cgroup im Unified-Tree). Das wird je Zelle gemeldet und degradiert das
  StyX-Subsystem **nicht** global. Nur `identities[].state=unresolved` (Pfad
  vorhanden, aber nicht inspizierbar) bleibt ein Defekt und setzt
  `degraded=true`.
- `core_mode` trägt den aktuellen `titan-exec:<mode>` aus dem Policy-Sync (nicht
  mehr den Boot-String): `off|observe|contain|untrusted|strict` sind bestätigte
  Modi, `inactive` = Kernel-Hook kann den konfigurierten Modus nicht durchsetzen,
  `unknown` = Sync pending/fehlgeschlagen. Der Detailblock `titan_exec` nennt
  zusätzlich Kernel-Pfad, LSM- und Offset-Fakten.

## Management-Allowlist

Konfiguration:

```toml
[defense]
allowlist = "198.51.100.42/32,2001:db8:42::/64"
```

Die Adressen oben sind Dokumentationsnetze. Auf einem Beta-Host müssen reale Operator-Quellen eingetragen werden. Nach Konfigurationsänderung Core und Control Plane kontrolliert neu starten. Das Dashboard muss `Allowlist SYNC` melden, bevor Enforce freigegeben werden kann.

## XDR-Prozess-Ausnahmen (`advanced.allow_processes`) — nur über die Settings-API

Einträge in `advanced.allow_processes` nehmen exakt benannte Programme von der
normalen XDR-Bewertung aus. Diese Liste gehört zur **laufenden, signierten
Runtime-Konfiguration** und wird ausschließlich über die Settings-API geändert:

```text
PUT /api/v1/settings/xdr      JSON: {"expected_revision": <N>, "settings": { ...vollständiges XDR-Modul... }}
```

Im Dashboard ist das derselbe Vorgang unter **XDR → Allowed Executables**; der
Browser spricht über das Gateway (`:9843`) mit derselben API.

### Warum nicht `/etc/vgt/gedefense/gedefense.toml` direkt editieren

Die TOML ist **Bootstrap/Default** und liefert nur den Startwert für die erste
Runtime-Revision. Danach ist das verschlüsselte, HMAC-authentisierte
Runtime-Settings-Dokument (Revision + Historie, `FabricVersion`) die Autorität.
Ein direkter Live-Edit der TOML:

- wird vom laufenden Dienst **nicht** übernommen und von der nächsten regulären
  Settings-Aktualisierung überschrieben; auch ein Neustart adoptiert ihn bei
  vorhandener Runtime-Revision nicht zuverlässig;
- umgeht Rollen-/RBAC-Prüfung, Revisionskonflikt (`expected_revision`),
  Preview-Diff, Revisionshistorie und Rollback;
- erzeugt **keinen** auditierbaren `operator.mutation.intent`-Evidence-Satz und
  kein `fabric.settings.updated`-Event (Änderung nicht attributierbar);
- wird von der Drift-Überwachung als `CONFIG_DRIFT` gemeldet
  (`GET /api/v1/settings/drift`) und ist damit ein Betriebsfehler, kein Fix;
- kann bei parallelen Änderungen unbemerkt Werte überschreiben (kein
  Optimistic-Locking).

Deshalb: **keine Live-Edits an `/etc/vgt/gedefense/gedefense.toml`** für
`allow_processes`. Den Settings-Store auch nicht löschen, um die TOML zu
„erzwingen“ — das zerstört Revisionshistorie, Rollback-Pfad und die Bindung an die
gespeicherten Schlüssel.

### Sicherheitswirkung der Liste

`advanced.allow_processes` erweitert bewusst einen Erkennungs-Blindfleck: die
gelisteten Programme werden von der normalen XDR-Evaluierung ausgenommen.
Deshalb gilt:

- nur exakte, absolute Pfade eintragen (`filepath.Clean`-Vergleich; ein
  `(deleted)`-Suffix des laufenden Prozesses wird ignoriert);
- **keine** Globs/Muster, keine Verzeichnisse, keine relativen Pfade;
- niemals generische Interpreter/Shells (`/bin/sh`, `/usr/bin/python3`,
  `/usr/bin/bash`) freistellen — das würde die Ausnahme faktisch auf beliebige
  Skripte ausdehnen;
- die Liste ersetzt das **vollständige** Feld (kein Append): immer den aktuellen
  Stand lesen, ändern, mit `expected_revision` zurückschreiben;
- maximal 512 Einträge.

### Live-Sync in das Exec-Inode-Gate (ab v6.4.0, FIND-NEW-02)

Früher wirkte `advanced.allow_processes` nur in der Go-Bewertung; der
privilegierte Core kannte die Liste nicht, sodass die dort genannten Programme
trotzdem vom Ransomware-Sensor (`XDR.RANSOM_RENAME_STORM`/`RANSOM_ENTROPY_BURST`)
beendet werden konnten. Seit v6.4.0 synchronisiert die Control Plane die Liste
**live** in die Exec-Inode-Trust-Map des Cores:

- **Start:** nach erfolgreichem Core-`PING` (Startup-Hook) sowie nach jedem
  erfolgreichen Settings-Apply (`PUT /api/v1/settings/xdr`, vollständiges Modul)
  und nach einem Settings-**Rollback** (die wiederhergestellte Revision wird
  erneut synchronisiert).
- **Identität:** Der Core löst `(s_dev, i_ino)` selbst auf; die Control Plane
  merkt sich die zuletzt aufgelöste Identität, um geänderte Binaries korrekt zu
  ersetzen (Delete der alten Identität, Add der neuen) und entfernte Einträge
  gezielt zu löschen.
- **Flags:** ausschließlich `EXEC_INODE_ALLOW_RANSOM_FULL` (Ransom-Ausnahme).
  Es wird **niemals** `ALLOW_CRED_READ` gesetzt: die Ausnahme kann keine
  PAM-/Credential-Reads freigeben.
- **Validierung (fail-closed pro Eintrag):** absolute, kanonische Pfade,
  ≤ PATH_MAX, keine `..`/NUL, `Lstat` (kein Symlink), reguläre Datei,
  uid 0, **nicht** group-/world-writable, ausführbar, `(dev,ino) != 0`.
  Ungültige Einträge werden gezählt und mit einem Grundcode verworfen; die
  übrigen Einträge werden weiter synchronisiert. Ein insgesamt fehlschlagender
  Core-Aufruf wird **maximal 3×** wiederholt und dann als `retry-exhausted`
  gemeldet; die Control Plane gerät dabei nicht in Panik und gibt keine Pfade
  in Events/Logs aus.
- **Status:** Das Journal/Event-Log zeigt
  `allow_processes.synchronized`, `allow_processes.sync_partial` (mindestens ein
  Fehler/Skip) bzw. `allow_processes.sync_deferred` (Core offline) mit den
  Zählern `synced/deleted/unchanged/failed/skipped/retries` und
  `Revision`. Interne Momentaufnahme: `XDREngine.AllowSyncSnapshot()` (für
  Support/Tests; eine eigene Dashboard-Kachel ist noch nicht Teil dieses
  Stands).

**Dovecot/mail_crypt:** Die system-eigenen Mail-Binaries
(`/usr/sbin/dovecot`, `/usr/lib/dovecot/{imap,lmtp,pop3,anvil,config}`) sind
bereits als FULL-Ransom-Ausnahme im Inode-Gate hinterlegt und über spezifische
Comm-Fallbacks abgesichert; Dovecot-Worker werden als Pool-Worker isoliert (der
Master-Baum bleibt geschützt). Sie müssen **nicht** zusätzlich in
`allow_processes` eingetragen werden. Auf Hosts mit `mail_crypt` sollte
`dovecot.service` nach dem Update einmal kontrolliert neu gestartet und
`journalctl -u dovecot` auf `RANSOM_*`/`FALLBACK_COMM` geprüft werden.

**aaPanel (`BT-Task`):** Beispiel für einen legitimen Panel-Daemon: Enthält
`advanced.allow_processes` den exakten root-eigenen, unveränderlichen
Interpreter-Pfad der Panel-Umgebung (z. B.
`/www/server/panel/pyenv/bin/python3.10`), wird dieser live als Ransom-FULL
freigegeben. **Nicht** `/usr/bin/python3` oder `/bin/sh` freistellen — das würde
die Ausnahme auf beliebige Skripte ausdehnen. Pfad mit `ls -l`/`namei -l`
prüfen: root-owned, keine Gruppen-/Welt-Schreibrechte, kein Symlink.

> **Sicherheitshinweis:** `allow_processes` ist eine starke
> Vertrauensentscheidung und erweitert bewusst einen Erkennungs-Blindfleck.
> Nur root-eigene, unveränderliche, exakt benannte Binaries aufnehmen. Auf
> Kerneln ohne verfügbares Inode-Gate (kein BTF/keine Offsets) greift die
> schwächere Comm-Allowlist; die Ausnahme ist dann weniger präzise (Comm-Spoofing
> möglich) und wird als `FALLBACK_COMM`-Evidence gemeldet. Kernel-/Netzwerk-
> durchsetzung, Titan-Exec-Gate, FIM und Evidence bleiben unabhängig aktiv.

Kernel-/Netzwerkdurchsetzung wird davon **nicht** abgeschaltet: XDP-/Blocklisten,
Titan-Exec-Gate (eigene Allowlist unter `titan_exec`, eigenes Modul) und
FIM-/Evidence-Pfade bleiben unabhängig aktiv. Die Ausnahme ist kein
Rechtegewinn und keine Freigabe für aktive Reaktionen.

### Vorgehen (CLI, Headless)

Der Control-Backend-Port lauscht per Default nur auf `127.0.0.1:9844`; das
Gateway terminiert TLS auf `:9843`. Das Operator-Token liegt in der im
`[dashboard] token_file` konfigurierten Datei (Paket-Default
`/var/lib/vgt/gedefense-access/dashboard.token`, nur für root/`gedefense`
lesbar).

```bash
TOKEN="$(sudo cat /var/lib/vgt/gedefense-access/dashboard.token)"
BASE="http://127.0.0.1:9844"

# 1) Aktuelles, vollständiges XDR-Modul inkl. revision lesen
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/settings/xdr" -o /tmp/xdr-module.json

# 2) Änderung als vollständiges Modul-Dokument bauen
python3 - <<'PY'
import json
with open('/tmp/xdr-module.json') as f:
    module = json.load(f)
settings = module['settings']
allow = settings['advanced']['allow_processes']
path = '/usr/sbin/php-fpm'          # Beispiel: exakt, absolut, keine Glob-Muster
if path not in allow:
    allow.append(path)
json.dump({'expected_revision': module['revision'], 'settings': settings},
          open('/tmp/xdr-put.json', 'w'))
PY

# 3) Vorschau: Diff, Risiko, Restart-Bedarf prüfen (ändert nichts)
curl -sS -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "X-VGT-Request-ID: $(cat /proc/sys/kernel/random/uuid)" \
  --data @/tmp/xdr-put.json "$BASE/api/v1/settings/xdr/preview"

# 4) Anwenden
curl -sS -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H "X-VGT-Request-ID: $(cat /proc/sys/kernel/random/uuid)" \
  --data @/tmp/xdr-put.json "$BASE/api/v1/settings/xdr"
```

Regeln und Verhalten:

- **RBAC:** ein mutierendes Kommando braucht den Operator-Bearer (Dashboard-Token;
  im Plan/UI als Owner-/Admin-Zugang bezeichnet). Der optionale Observer-Token
  (Berechtigungsdatei `<token_file>.observer`) darf nur lesen. Ein Step-Up ist für
  Settings-Mutationen **nicht** erforderlich; er gilt nur für die als kritisch
  klassifizierten, destruktiven Routen (`GET /api/v1/auth/roles` listet sie auf).
  Der Browser-Weg über das Gateway erfordert den Operator-Passwort-Login; das
  Gateway forwards eine MAC-gesicherte Rollen-/Step-Up-Claim und entfernt
  clientseitig gesetzte Claim-Header.
- Jede mutierende Anfrage (`POST`/`PUT`) benötigt einen **eindeutigen**
  `X-VGT-Request-ID`; ein Replay wird mit `409` verweigert.
- `expected_revision` muss der aktuellen Revision entsprechen, sonst `409`
  (kein stilles Überschreiben paralleler Änderungen).
- Das Modul-Dokument wird strikt validiert (unbekannte Felder werden abgelehnt);
  `advanced.allow_processes` ist Apply-Klasse **RELOAD**: **kein Neustart
  erforderlich**, die neue Bewertung gilt für nachfolgende XDR-Evaluierungen.
- Bei einem Apply-Fehler wird die Revision automatisch zurückgerollt und die API
  antwortet `503`; danach `GET /api/v1/settings/drift` und das Journal prüfen.
- Erfolgsnachweis: `GET /api/v1/settings/xdr` zeigt den neuen Eintrag,
  `GET /api/v1/settings/history` die neue Revision, im Event-Stream erscheint
  `fabric.settings.updated` (high); die Änderung ist als
  `operator.mutation.intent` in der Evidence-Kette erfasst.
- Rücknahme: `POST /api/v1/settings/rollback` mit
  `{"revision": <vorherige Revision>}` (ebenfalls mit `X-VGT-Request-ID`).

## Promotion

### Observe Review

Prüfen:

- keine ungeklärten kritischen Incidents;
- XDR Drop-Rate unter Gate;
- Policy-Signatur verifiziert;
- Forensikkette intakt;
- Core durchgehend authentifiziert;
- Management-Allowlist synchronisiert;
- Recovery-Konsole erreichbar.

### Canary

Nur XDR-Containment wird aktiviert. Netzwerkpolicy bleibt Observe.

### Enforce

Nur nach Canary-Soak und dokumentiertem Rollbackdrill. `ENFORCE` wird verweigert, wenn die Management-Allowlist leer oder nicht im Kernel bestätigt ist.

## Emergency Stop

Über Dashboard/API auslösen. Der Stop-Anker liegt unter:

```text
/var/lib/vgt/gedefense/EMERGENCY_STOP
```

Ein erfolgreicher API-Status setzt voraus, dass der Rust-Core seine autoritative Blockliste geleert, `VERIFY_EMPTY` authentifiziert bestätigt und die Control Plane eine signierte Observe-Policy persistiert hat. Bei `kernel_policy_state=unverified` bleibt der Stop-Anker aktiv; die Wiederholung erfolgt automatisch nach einem authentifizierten Core-Heartbeat. Bis `verified-empty` sichtbar ist, muss der Kernelzustand als potenziell aktiv behandelt und über die Out-of-Band-Konsole geprüft werden.

Vor manueller Entfernung:

1. Logs und signierten Forensikexport sichern;
2. Ursache bestimmen;
3. Kernelregeln und Prozessreaktionen prüfen;
4. gegebenenfalls expliziten Rollback ausführen;
5. erst danach den Anker entfernen und erneut mit Observe beginnen.

## Expliziter Rollback

```bash
sudo ./scripts/rollback-beta.sh
```

Der Scriptlauf prüft das vorherige Release erneut kryptografisch. Bei fehlgeschlagener Liveness wird das ursprüngliche `current`-Ziel wiederhergestellt.

## Forensikexport

Über das Command Center exportieren und offline gegen den Policy-Public-Key prüfen:

```bash
/opt/vgt/gedefense/current/bin/gedefense-control \
  --verify-forensics=/secure/evidence/gedefense-forensics.signed.json \
  --public-key=/var/lib/vgt/gedefense/policy.ed25519.pub
```

## Wartung

- keine Binärdatei unter `current` überschreiben;
- jedes Update als neues unveränderliches Release installieren;
- Policy- und Forensikschlüssel nicht zusammen mit Logs exportieren;
- Vendor-, Lock- und Release-Manifeste pro Version archivieren;
- Feed-Quellen bleiben ohne provisionierten Trust-Anchor `auto_apply=false`; `auto_apply=true` ist nur mit `require_signed_manifest=true`, gepinntem Key und (empfohlen) lokaler Signatur zulässig — siehe Abschnitt „Feed-Signatur lokal provisionieren";
- Enforce nach Kernel-, NIC- oder Distribution-Upgrade erneut über Observe und Canary qualifizieren.

## Feed-Signatur lokal provisionieren

Der Feed-Trust-Anker wird ausschließlich auf dem Host erzeugt. Private Schlüssel
verlassen den Host nicht, werden nie in ein Repository geschrieben und nie über
das Dashboard verwaltet (bootstrap-only Pin).

### 1. Operator-Key erzeugen

Der Dienst läuft als `User=gedefense` (`packaging/systemd/gedefense-control.service`),
`/etc/vgt/gedefense` ist für ihn read-only und `/var/lib/vgt/gedefense` ist
`1770 root:gedefense` und in `ReadWritePaths`. Der Key wird daher bevorzugt
**als Dienstkonto im Datenverzeichnis** erzeugt:

```bash
sudo -u gedefense /opt/vgt/gedefense/current/bin/gedefense-control \
  --init-feed-signing /var/lib/vgt/gedefense/feed-signing
```

Ausgabe (Beispiel):

```text
feed signing key pair created in /var/lib/vgt/gedefense/feed-signing
feeds.trusted_signing_keys = "Qm9...BASE64_PUBLIC_KEY..."
key fingerprint: ed25519:0123456789abcdef
```

Erzeugt werden:

| Datei | Inhalt | Rechte |
|---|---|---|
| `/var/lib/vgt/gedefense/feed-signing/feed-signing.ed25519` | 32-Byte-Ed25519-Seed (roh) | `0600` gedefense |
| `/var/lib/vgt/gedefense/feed-signing/feed-signing.ed25519.pub` | 32-Byte-Public-Key (roh) | `0644` |
| Verzeichnis | — | `0700` gedefense |

**Alternative (Key unter `/etc`):** Wenn der Key bewusst außerhalb des
Datenverzeichnisses liegen soll, als root erzeugen und die Rechte für das
Dienstkonto öffnen (Verzeichnis `0750 root:gedefense`, Private-Key
`0640 root:gedefense`):

```bash
sudo install -d -m 0750 -o root -g gedefense /etc/vgt/gedefense/feed-signing
sudo /opt/vgt/gedefense/current/bin/gedefense-control \
  --init-feed-signing /etc/vgt/gedefense/feed-signing
sudo chmod 0750 /etc/vgt/gedefense/feed-signing
sudo chgrp gedefense /etc/vgt/gedefense/feed-signing/feed-signing.ed25519
sudo chmod 0640 /etc/vgt/gedefense/feed-signing/feed-signing.ed25519
```

Der Loader akzeptiert `0600` (Eigentümer) und `0640` (Gruppe `gedefense`) und
verweigert welt-/gruppenbeschreibbare Keys. Ein erneuter Aufruf mit demselben
Verzeichnis wird verweigert (keine stille Rotation). Rotation ist ein expliziter
Vorgang mit neuem Verzeichnis, neuem Pin und Neustart des Dienstes.

### 2. Konfiguration setzen

In `/etc/vgt/gedefense/gedefense.toml`:

```toml
[feeds]
enabled = true
auto_apply = true
require_signed_manifest = true
manifest_path = "/var/lib/vgt/gedefense/threat-feed-manifest.json"
manifest_max_age_minutes = 1440
local_signing = true
signing_key_file = "/var/lib/vgt/gedefense/feed-signing/feed-signing.ed25519"
snapshot_dir = "/var/lib/vgt/gedefense/feed-snapshots"
trusted_signing_keys = "<BASE64_PUBLIC_KEY_AUS_SCHRITT_1>"
```

`snapshot_dir` und `manifest_path` müssen unter einem Verzeichnis liegen, das
die Unit schreiben darf (`ReadWritePaths=/var/lib/vgt/gedefense`); die Defaults
tun das. `feeds.auto_apply=true` wird bei fehlendem Trust-Anchor oder
deaktiviertem Signatur-Gate bereits bei der Konfigurationsprüfung abgelehnt.

### 3. Prüfen, starten, verifizieren

```bash
sudo /opt/vgt/gedefense/current/bin/gedefense-control -config /etc/vgt/gedefense/gedefense.toml --check-config
sudo systemctl restart gedefense-control
journalctl -u gedefense-control --since=-5min | grep -i 'feed signing'
curl --fail http://127.0.0.1:9843/api/threat-intel
```

Erwartetes Ergebnis:

- `overall_status = "OK"` bzw. `"PARTIAL"` nur bei echten Upstream-Ausfällen,
- alle Feed-Einträge mit `manifest_verified = true` und `manifest_authenticity = "SIGNED"`,
- `kernel_apply_status = "APPLIED"` (der gesunde Wert; das Legacy-„OK" aus 4.1
  wird beim Laden auf `APPLIED` normalisiert),
- `last_kernel_added` > 0 beim ersten Lauf, danach 0 bei unverändertem Content.

Snapshots liegen unter `snapshot_dir/raw/<feed-id>` (`0600`), das signierte
Manifest unter `manifest_path` (`0600`). Feed-Identität im Manifest bleibt die
konfigurierte HTTPS-URL; `file://` ist ausschließlich das interne Leseschema der
Snapshots und wird als konfigurierte Quelle abgelehnt.

### 4. Fehlerbilder

| Symptom | Ursache | Abhilfe |
|---|---|---|
| `local feed signing trust anchor unavailable` | Key-Datei fehlt, ist ein Symlink oder hat falsche Rechte | `--init-feed-signing` erneut in neuem Verzeichnis, Rechte `0600`/`0640` setzen |
| `... is not pinned in feeds.trusted_signing_keys` | Operator-Key und Pin passen nicht zusammen | Public-Key erneut ausgeben lassen (`--feed-public-key`), Pin korrigieren |
| `signed feed manifest is missing/expired` | LAPI-Neustart zwischen den Läufen oder Manifest abgelaufen | Control Plane neu starten; Sync erzeugt ein frisches Manifest |
| `local feed snapshot fetch failed; no signed manifest was produced` | Quelle down und noch kein Snapshot vorhanden | Upstream prüfen; nach erstem erfolgreichen Lauf überbrückt die Pipeline kurze Ausfälle über den letzten Snapshot |
| `kernel apply refused` | Kein verifiziertes/ungültiges Manifest oder `ManifestVerified=false` | `manifest_verified` je Feed prüfen, Key-Pin verifizieren |

## XDR Incident-Ledger Recovery

Ein kryptografischer Fehler der XDR-Incident-Kette ist ein Fail-Closed-Ereignis. GeDefense blockiert Canary/Enforce und lässt die Incident-Kette nicht automatisch reparieren oder abschneiden.

Der unterstützte Recovery-Pfad ist ausschließlich für den Fall vorgesehen, dass das Incident Ledger selbst die einzige XDR-Degradation ist. Er verlangt Observe-Enforcement, Operator-Authentifizierung, Replay-Schutz, einen expliziten Recovery-Dialog und eine Audit-Begründung.

Ablauf:

1. Forensik-Export erstellen.
2. Unter **GeDefense XDR** die Incident-Integrität erneut prüfen.
3. **XDR sicher wiederherstellen** auswählen.
4. GeDefense archiviert Incident Log und Head-Checkpoint unverändert unter dem privaten XDR-Recovery-Bereich, erstellt ein SHA-256-Manifest und verifiziert unmittelbar vor der Umschaltung nochmals, dass sich die Quelle nicht verändert hat.
5. Eine neue leere Incident-Kette wird crash-sicher initialisiert und direkt vom Datenträger verifiziert.
6. Die vorhandenen XDR-/Storage-Schlüssel bleiben unverändert.
7. Erst nach erfolgreichen Evidence-Ledger-Commits wird die Incident-Ledger-Degradation entfernt. Andere XDR-Degradationsursachen bleiben unangetastet.
8. Canary/Enforce werden niemals automatisch aktiviert; Promotion bleibt eine getrennte Operator-Entscheidung.

Unzulässig sind manuelles Editieren, Truncaten oder Löschen des aktiven Incident Logs sowie automatische Key-Rotation als Teil dieser Recovery.
