# GeDefense — Authentifizierter Offline-Update-Upload (AP 6c Backend)

**Stand:** 2026-12-03
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 6.1/AP 6c; baut auf `docs/UPDATER.md` (AP 6a/6b) auf.
**Umfang:** Backend-Endpunkte für den Upload signierter A/B-Offline-Bundles über Gateway und Control Plane, RBAC-/Step-Up-Gate, Streaming-/Größen-/Format-Limits, Staging + Worker-Job, Status/Reject, Tests. **Nicht** enthalten: UI/Frontend (separater Task), Gateway-RBAC-Rollenmodelländerungen, Paket-/tmpfiles-Anpassung, Worker-Ausführung.

---

## 1. Ziel und Trust-Boundary

1. Ein Operator lädt ein signiertes A/B-Bundle (`VGT_GeDefense_V6_<version>_AB-Update.tar.gz`) über das **öffentliche Gateway** hoch. Vor dem Upload muss er sich normal anmelden **und** einen frischen Argon2id-Schritt-up (`POST /gateway/step-up`) durchführen.
2. Das Gateway prüft Session, Origin, Body-Limit, Step-Up-Proof und Rate-Limit und leitet **einen** gestreamten Request an den festen Control-Pfad weiter. Den Beweis und alle clientseitigen Claim-Header entfernt der Proxy; der Control Plane sieht nur den Backend-Credential und den serverseitig MAC-verifizierten Claim.
3. Die **Control Plane** prüft Credential/Rolle/Step-Up erneut (Critical-Unlock, direkt oder als Gateway-Claim), streamt die Datei einmalig in eine **exklusive 0600-Tempdatei** in ihrem privaten `incoming`-Verzeichnis, verifiziert das Bundle mit `control/internal/updater` gegen einen **control-eigenen** Staging-Root und legt erst danach Bundle + Worker-Job atomar in die überwachte Queue. Die Pre-Verifikation wendet dieselbe Hybrid-PQC-Policy wie der Worker an (`updater.ConfigFromEnvironment`): gepinnte `GEDEFENSE_PQC_ROOT_KEYS`-Registry + Produktions-Verifier ⇒ `RequireHybrid=true`; ohne Registry nur Legacy solange `GEDEFENSE_PQC_LEGACY_VERIFY` offen ist; geschlossenes Fenster ohne Registry bzw. ungültige Registry ⇒ Upload wird fail-closed mit `422` abgelehnt.
4. Die Control Plane **committet nie** einen Release und **schreibt nie unter `/opt/vgt/gedefense`**. Das tut ausschließlich der privilegierte Worker aus AP 6b (`gedefense-updater.service`), der das Bundle **zero-trust erneut** vollständig verifiziert (Signatur, Checksums, Anti-Rollback, Preflight, Health-Gate). Ein kompromittiertes Control-Backend kann damit keinen unbemerkten Release-Wechsel erzwingen.
5. `GET /api/v1/updates/status` ist read-only. `POST /api/v1/updates/reject` isoliert einen Job nach `updates/rejected/` und wendet ihn nie an.

**Datenfluss:** Browser → Gateway (TLS, Session + Step-Up) → Control (Auth + Critical-Unlock, Staging+Verify) → `updates/staged/<bundle>` + `<bundle>.vgtupdate` (+ `.meta.json`) → Worker (Zweitprüfung, Slot-Swap, Health, ggf. Rollback).

---

## 2. Endpunkt-Verträge

Alle Antworten sind JSON (`Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`). Interne Fehlerdetails, Pfade, Token, MACs oder Release-Keys erscheinen nie in Antworten.

### 2.1 Gateway (öffentlich, TLS 9843)

| Methode/Pfad | Auth | Step-Up | Backend-Ziel |
|---|---|---|---|
| `POST /gateway/updates/upload` | gültige Server-Session (`__Host-vgt_gedefense_session`) | **ja** (frischer Proof, Header `X-VGT-Step-Up-Proof`) | `POST /api/v1/updates/upload` |
| `POST /gateway/updates/reject` | gültige Server-Session | **ja** | `POST /api/v1/updates/reject` |
| `GET /gateway/updates/status` | gültige Server-Session | nein | `GET /api/v1/updates/status` |

Zusätzlich gilt für POST: gleicher Origin wie die öffentliche Gateway-Origin (die bestehende Origin-/`Sec-Fetch-Site`-Prüfung); fehlende Session ⇒ `401`, fehlender/ungültiger/abgelaufener/wiederverwendeter Step-Up-Proof ⇒ `403`, falscher Origin ⇒ `403`, Grenzlimit überschritten ⇒ `413`, belegter Upload-Slot oder Ratelimit ⇒ `429`. Fehlertexte sind generisch.

Der Gateway-Proxy entfernt `Cookie`, `Origin`, `X-Forwarded-*`, `Authorization`, `X-VGT-Step-Up-Proof` und alle Claim-Header des Clients und setzt ausschließlich:
`Authorization: Bearer <backend-token>`, `X-VGT-Gateway: direct-access-v2`, `X-VGT-Session` (HMAC-gebunden), `X-VGT-Role: critical`, `X-VGT-Step-Up: password:<nonce>`, `X-VGT-Claim-Ts`, `X-VGT-Claim-MAC`.

### 2.2 Control Plane (nur Loopback 9844)

| Methode/Pfad | Auth | Critical-Unlock | Zweck |
|---|---|---|---|
| `POST /api/v1/updates/upload` | Standard-API-Credential (Operator, Audit-/Replay-Gates) | **ja**, im Handler erzwungen | Archiv streamen, verifizieren, stagen |
| `GET /api/v1/updates/status` | Standard-API-Credential (read-only) | nein | Queue/Slot-Status |
| `POST /api/v1/updates/reject` | Standard-API-Credential | **ja** | Job+Bundle nach `rejected/` verschieben |

Der Critical-Unlock ist der bestehende AP-9-Mechanismus: direkter Loopback-Proof (`critical|<expiry>|<nonce>|<HMAC>` über `<token_file>.critical`) **oder** der gateway-signierte Claim (MAC über den Backend-Token, ≤30 s, Nonce-Replay-Schutz). Upload und Reject sind bewusst **nicht** in `criticalManagementAction`/`gatewayCriticalRoute` eingetragen, weil die Handler den Critical-Gate explizit aufrufen — die Pfadklassifizierer bleiben unverändert; bei künftigen Refactorings muss der In-Handler-Aufruf erhalten bleiben.

### 2.3 Upload-Formate

- `multipart/form-data` mit **genau einem** Datei-Teil (`name` beliebig, `filename` = Bundle-Basename); zusätzliche Datei-Teile ⇒ `400`.
- **oder** Raw-Body mit `Content-Type: application/gzip`, `application/x-gzip` oder `application/octet-stream` und Pflicht-Header `X-VGT-Bundle-Name`.
- Erlaubte Namen: `*.tar.gz`, `*.tgz`, `*.vgtupdate`; **nur Basenames**, keine Pfadseparatoren/`..`/NUL, ≤180 Zeichen. Verzeichnis-Bundles sind nicht uploadbar.
- Gzip-Magic (`1F 8B`) wird geprüft. Kein Entpacken im Handler; die Verifikation übernimmt der Updater-Kern in einem separaten Staging-Root.

### 2.4 Antworten

Upload neu gestaged (`201 Created`):
```json
{"schema":"vgt.gedefense.updates.status.v1","job_id":"VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz.vgtupdate",
 "bundle":"VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz","version":"6.4.0","sha256":"<hex>","status":"staged","idempotent":false}
```
Identischer Re-Upload (`200 OK`, `idempotent: true`, kein neuer Job). Gleicher Name mit anderem Inhalt ⇒ `409`.

Status (`200 OK`):
```json
{"schema":"vgt.gedefense.updates.status.v1","generated_at":"...","current":"6.3.2","previous":"6.3.1",
 "slots":{"current":"6.3.2","previous":"6.3.1","source":"updater-slot"},
 "update_window":{"active":false},
 "jobs":[{"job_id":"...","bundle":"...","version":"6.4.0","sha256":"<hex>","size":12345,"uploaded_at":"...","status":"staged"}],
 "last_result": null,
 "last_update_result":{"status":"finalized","version":"6.4.0"}}
```
`last_result` bleibt als kompatibler Feldname erhalten; `last_update_result` ist die additive AP-6.4-Projektion des Finalize-Ergebnisses. `update_window` und `slots` sind additiv und ohne Secrets. Details zu `window/open`, `window/close` und `finalize` stehen in `docs/UPDATER-WINDOW.md`.
`last_result` ist optional und wird nur gelesen, wenn ein künftiger Worker eine `updates/last-result.json` schreibt; Abwesenheit ist kein Fehler.

Reject (`200 OK`):
```json
{"schema":"vgt.gedefense.updates.status.v1","job_id":"<job>","status":"rejected"}
```

### 2.5 Fehlercodes

| Code | Bedeutung |
|---|---|
| `400` | Format/Name/Content-Type ungültig, Verzeichnis-Bundle, multipart-Verstoß |
| `401` | keine gültige Session (Gateway) / Credential fehlt (Control) |
| `403` | Rolle zu niedrig, Origin falsch, Step-Up fehlt/ungültig/abgelaufen/verbraucht |
| `404` | Reject: Job nicht vorhanden |
| `409` | Name+Hash kollidieren mit bestehendem Job oder Job-Datei existiert bereits |
| `413` | Body/Archiv über dem 1-GiB-Bundle-Limit (plus 1 MiB Multipart-Overhead) |
| `415` | nicht akzeptierter Inhaltstyp (Control) |
| `422` | Signatur/Manifest/Checksum/Anti-Rollback- oder **Hybrid-PQC-Trust-Konfigurations**-Verifikation fehlgeschlagen (z. B. geschlossenes Legacy-Fenster ohne gepinnte Registry) |
| `429` | Ratelimit, Critical-Unlock-Lockout oder belegter Upload-Slot |
| `5xx` | Staging-Verzeichnis nicht verfügbar, interner Fehler (opak, mit `error_id`) |

---

## 3. Limits und DoS-Schutz

- **Größe:** maximal `updater.MaxBundleBytes` = 1 GiB Bundledaten; Content-Length **und** Stream-Cap werden geprüft, chunked Uploads laufen in denselben Cap.
- **Streaming:** Gateway puffert nicht (ReverseProxy streamt), Control schreibt einmal in eine exklusive Tempdatei (`os.CreateTemp`, `0600`, Incoming-Verzeichnis `0700`, kein `/opt`). Keine Doppel-Pufferung im Speicher.
- **Serialisierung:** Gateway erlaubt genau **einen** Upload gleichzeitig (Non-Blocking-Slot, sonst `429`); pro Quell-IP greift zusätzlich der bestehende Fehler-Limiter (max. 5 Fehlversuche/15 min).
- **Zeit:** Control setzt pro Upload ein Read-Deadline von 30 Minuten (äußere Grenze bleibt der HTTP-Server-Timeout); Gateway nutzt die bestehenden Server-Timeouts.
- **Format:** Gzip-Magic, exakte Allowlist, Namenssanitisierung; das Entpacken erfolgt im Updater-Kern mit dessen Entry-/Größen-/Pfad-/Allowlist-Grenzen und liefert bei Verstoß fail-closed `ErrBundleLimit`/`ErrUnsafeBundle`.
- **Dateisystem:** Queue-Ziel muss ein reales Verzeichnis ohne Symlink sein; finale Namen sind Basenames; `O_EXCL`-Semantik über conflict-Checks + atomare Renames; fsync auf Datei und Verzeichnis; Reject verschiebt nur Job/Meta/Bundle.
- **Persistenz/Idempotenz:** identischer Name+Hash ist idempotent; kein stilles Überschreiben; abgebrochener Upload hinterlässt nur eine Tempdatei, die gelöscht wird (kein akzeptierter Job).
- **Audit:** `update.upload.attempt/staged/rejected`, `update.job.rejected` gehen als Evidence-Records ins signierte Ledger (sofern verfügbar); Job-Datei, Bundle-Hash, Version und Request-ID werden referenziert, keine Secrets.

---

## 4. Job-Datei und Metadaten

Die überwachte Queue ist `/var/lib/vgt/gedefense/updates/staged/`. Nach erfolgreicher Verifikation:
- Bundle: `<bundle>` (z. B. `VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz`)
- Job: `<bundle>.vgtupdate` — **byte-kompatibel mit dem strikten Worker-Schema** (AP 6b), also nur:
```json
{"schema":"vgt.gedefense.update-job.v1","bundle":"<bundle>","requested_at":"2026-12-03T10:00:00Z"}
```
Der Worker akzeptiert keine unbekannten Felder (`DisallowUnknownFields`), daher liegen `sha256`, `actor`, `request_id`, `uploaded_at`, `version` in einem begrenzten Sidecar `<job>.meta.json` (0600, Schema `vgt.gedefense.update-job-meta.v1`). Der Status-Endpunkt projiziert beides; der Hash wird für die Anzeige immer aus den **tatsächlichen Dateibytes** neu berechnet, nicht aus dem Sidecar übernommen.

Reject verschiebt `<job>`, `<job>.meta.json` und `<bundle>` mit Zeitstempel-Suffix nach `updates/rejected/`. Es wird nie entpackt, committet oder ein Release-Slot verändert.

---

## 5. Deployment-/Betriebshinweise

- **Firewall:** Nur das Gateway ist öffentlich (TLS, konfigurierter Port, Default 9843). Die Control-Plane bleibt auf `127.0.0.1:9844` gebunden und darf nicht von außen erreichbar sein. Upload-Endpunkte des Gateway liegen im selben Ursprung wie das Dashboard; keine zusätzliche Firewall-Freigabe nötig, aber Proxies/WAF dürfen Request-Bodies nicht puffern oder das 1-GiB-Limit unterschreiten.
- **Berechtigungen (AP 6.4, korrigiert):** Der Control-Prozess läuft als `gedefense` ohne zusätzliche Capabilities; die Queue-Verzeichnisse müssen für diese Gruppe schreibbar sein und werden von Paket + Provisioner entsprechend angelegt:
  - `updates`: `root:gedefense 0750` (Traversierung),
  - `updates/staged` und `updates/rejected`: `root:gedefense 0770` (Control schreibt, Worker liest),
  - `updates/incoming` und `updates-control`: legt die Control Plane zur Laufzeit selbst als `0700` an (Eigentümer = laufender Control-Account) und prüft Modus/Owner fail-closed.
  Ein falsches Owner-/Modus-Layout verweigert den Upload weiterhin fail-closed mit `503`; die Ursache steht im Journal. `gedefense-provision --check` und `install-smoke.sh` prüfen die Ownership-/Modus-Kontrakte.
- **Kein `/opt`-Schreiben:** `ReadWritePaths` der Control-Unit erlaubt `/var/lib/vgt/gedefense`; `/opt/vgt/gedefense` bleibt read-only. Der Upload-Code verwendet ausschließlich den konfigurierten State-Pfad.
- **Optionale Pfad-Overrides (nur Deployment):** `GEDEFENSE_UPDATE_STATE_DIR`, `GEDEFENSE_UPDATE_STAGED_DIR`, `GEDEFENSE_UPDATE_REJECTED_DIR`, `GEDEFENSE_UPDATE_INCOMING_DIR`, `GEDEFENSE_UPDATE_STAGE_ROOT`. Der Release-Trust-Anchor und das 1-GiB-Limit sind **nicht** per Umgebung änderbar.
- **Ohne Gateway:** Ein direkter Loopback-Aufruf an die Control-Plane ist mit Operator-Token + direktem Critical-Step-Up-Proof möglich (Notfall-/Automatisierungsweg), aber nur von `127.0.0.1`/`::1`.

---

## 6. Slots-Status & Installer-Layout

### 6.1 Slot-Vertrag

`GET /api/v1/updates/status` projiziert `current`, `previous` und `slots` aus dem
unveränderlichen A/B-Layout unter `<root>` (= `updater.DefaultRootDir`,
`/opt/vgt/gedefense`):

- `<root>/releases/<version>/` ist das Release-Verzeichnis (echtes Verzeichnis,
  kein Symlink) mit `bin/`, `libexec/`, `lib/gedefense/`, `share/` (jeweils 0755
  root:root). Es enthält `VERSION` im Release-Root (0644, Release-Vertrag) und
  weiterhin `share/VERSION` (Legacy-Kompatibilität für
  `resolve_installed_version`); beide Dateien stehen in `share/SHA256SUMS`.
- `<root>/current` ist ein Symlink auf `releases/<version>`; absolute und
  kanonisch relative Form sind beide zulässig.
- `<root>/previous` ist optional und zeigt nur auf eine echte vorherige
  `releases/<version>` (nie auf ein `.preupgrade.*`-Archiv).

Statusfelder:

| Feld | Bedeutung |
|---|---|
| `slots.current` | Version des `current`-Ziels; leer, wenn kein lesbares/installiertes Release vorliegt |
| `slots.previous` | Version des gültigen `previous`-Ziels; leer, wenn kein gültiger Previous-Slot existiert |
| `slots.source` | `updater-slot`, wenn `current` lesbar ist; `unavailable`, wenn die Projektion leer bleibt (fehlender Root, unsichere Links, kein Release-Verzeichnis, archived previous) |

Die Härtung des Updater-Slot-Lesers bleibt unverändert: nur echte Verzeichnisse
unter `releases/`, keine Symlink-Slots, keine Pfad-Escapes; jeder ungültige,
dangling oder nicht-kanonische Link führt **fail-closed** zu leeren Strings –
die Statusprojektion rät keine Version und wirft keine Panik. Der Lesezugriff
erfolgt ohne Schreiboperationen als unprivilegierter Control-Account.

### 6.2 Live-Funde (OneClick 6.4.0 auf Ubuntu 24.04) und Fix

1. **`gedefense-updater.path` blieb inactive:** Der Installer machte nur
   `systemctl enable`, kein `systemctl start`; die Path-Unit wartete daher erst
   nach einem Reboot auf neue Update-Bundles. **Fix:** `activate_release()`
   startet die Unit nach `daemon-reload`/`enable` explizit, prüft
   `systemctl is-active --quiet gedefense-updater.path` mit bounded Retry
   (3×/1 s) und gibt bei Fehlschlag eine **non-fatale** Warnung inkl.
   `journalctl -u gedefense-updater.path -n 80 --no-pager` aus. Die
   Installation wird dafür nicht zurückgerollt.
2. **`slots` meldete `current="" previous="" source="unavailable"`:** Bei einer
   Re-Installation/Upgrade derselben Version archiviert `stage_release()` das
   vorhandene Release als `<version>.preupgrade.<stamp>` und der bisherige Flow
   setzte `previous` auf dieses Archiv; `updater.Current()` lehnt
   Nicht-Version-Slot-Ziele fail-closed ab, wodurch die **gesamte** Projektion
   leer blieb. Zusätzlich veröffentlichte der Installer `VERSION` nur unter
   `share/VERSION`. **Fix:** `stage_release()` schreibt zusätzlich
   `<release>/VERSION` (0644 root:root, **vor** `SHA256SUMS`);
   `activate_release()` setzt `previous` nur noch auf einen echten Release-Slot
   (`release_slot_path_is_linkable`) und nie auf ein `.preupgrade.*`-Archiv.
   Ist der Kandidat ungültig, bleibt `previous` leer (oder nutzt den letzten
   gültigen `OLD_PREVIOUS`) und der Installer loggt den Grund ehrlich.
   Statuscode: `readOnlySlotVersionsAt(root)` in
   `control/update_staging_jobs.go` (Produktion nutzt `updater.DefaultRootDir`);
   Tests: `control/update_staging_slots_test.go` baut exakt das Installer-Layout
   (absolute/relative `current`-Links, Release-Root- und Legacy-`VERSION`,
   Upgrade mit `previous`, dangling/escape/fehlendes Release sowie
   `.preupgrade`-Previous).

### 6.3 Operator-Check

```bash
systemctl status gedefense-updater.path            # erwartet: active (waiting)
systemctl is-enabled gedefense-updater.path
journalctl -u gedefense-updater.path -n 80 --no-pager
ls -l /opt/vgt/gedefense/current /opt/vgt/gedefense/previous
cat /opt/vgt/gedefense/current/VERSION /opt/vgt/gedefense/current/share/VERSION
```

Wenn `slots.source=unavailable` bleibt: `current`-Symlink und
`releases/<version>/` auf dangling/Archiv prüfen sowie
`journalctl -u gedefense-control.service`; die Statusprojektion zeigt bewusst
keine geratene Version.

Auf **bestehenden** 6.4.0-Hosts, die noch mit dem alten Installer aufgesetzt
wurden, kann `previous` auf ein `.preupgrade.*`-Archiv zeigen. Dann genügt
`rm -f /opt/vgt/gedefense/previous` (nur den ungültigen Rollback-Link entfernen;
`current` bleibt unberührt) oder ein erneuter Lauf des OneClick-Installers, der
`previous` jetzt ausschließlich auf gültige Release-Slots setzt. Die Path-Unit
lässt sich ohne Neuinstallation aktivieren:
`systemctl start gedefense-updater.path && systemctl is-active gedefense-updater.path`.

---

## 7. Tests und Nachweise

| Prüfung | Ort / Kommando | Status |
|---|---|---|
| Control-Handler & Staging (gültiger multipart- und Raw-Upload, Re-Upload-Idempotenz, Konflikt, Traversal, Oversize, fremde Signatur, Status, Reject, parallele Uploads) | `cd control && go test -run 'TestUpdateUpload|TestUpdateReject' .` | Exit 0 |
| Gateway (Session-Pflicht, Step-Up-Pflicht, Claim-Weiterleitung, Status/Reject, Body-Cap, Upload-Serialisierung, Origin) | `cd gateway && go test -run 'TestUpdateGateway' .` | Exit 0 |
| Build/Vet | `cd control && go build ./... && go vet ./...`; `cd gateway && go build . && go vet .` | Exit 0 |
| Slots-Status/Installer-Layout (absolute/relative `current`, Release-Root- und Legacy-`VERSION`, Upgrade-`previous`, dangling/escape/fehlendes Release, `.preupgrade`-Previous, `updater.Current()`-Vertrag) | `cd control && go test -run 'TestReadOnlySlot|TestInstallerSlot|TestUpdateStatus' .` | Exit 0 |
| Installer-Template-Gate (Path-Unit Start+is-active, Release-Root-`VERSION`, gültiger `previous`-Slot) | `bash scripts/tests/check_installer_templates.sh` | Exit 0 |
| **NOT_TESTED** | echte Browser-/UI-Interaktion, echte Gateway-Claim-Key-Provisionierung (`.gateway-claim`) über die volle Kette, 1-GiB-Realupload, Worker-Pickup/Commit aus dem Upload-Pfad auf einem echten Host, Packaging-Ownership-Fix, Multi-User-/Rollen über den reinen Operator hinaus | dokumentiert |

Automatisierte Negativfälle stellen sicher, dass ein abgelehnter Upload **keinen** Job hinterlässt (Queue bleibt leer), dass Symlink-/Traversal-Ziele abgelehnt werden und dass fremd signierte Bundles fail-closed `4xx` liefern.

---

## 8. Offene UI-Integration (separater Task)

Die UI (dashboard-seitig) soll folgen und darf sich auf folgende Verträge verlassen:

1. Anmeldung wie bisher; für Upload/Reject zuerst `POST /gateway/step-up` mit dem Operator-Passwort (bestehender Body `{"password":"..."}`), Antwort enthält u. a. `step_up_proof` und `ttl_seconds`.
2. Upload als `multipart/form-data` (`bundle`-Datei) mit Header `X-VGT-Step-Up-Proof: <proof>` an `POST /gateway/updates/upload`; Fortschrittsanzeige clientseitig (Streaming, kein Pre-Buffering). Alternativ Raw-Body + `X-VGT-Bundle-Name` für große Dateien.
3. `GET /gateway/updates/status` pollt `jobs`, `current`, `previous`, `last_result`; `job_id` für Reject verwenden.
4. Reject nur nach erneuter Step-up-Bestätigung (`POST /gateway/updates/reject`, Body `{"job_id":"...","reason":"..."}`).
5. Keine Anzeige von Backend-Token, Claim-MACs, Pfaden oder internen Fehlerdetails; `error_id` für Support-Korrelation anzeigen. CSRF-Header/Same-Site-Verhalten wie bei bestehenden kritischen Routen (Cookie `__Host-`, Origin wird serverseitig geprüft).
6. Upload-Status ist nicht mit „angewendet" gleichzusetzen: die tatsächliche Aktivierung erfolgt asynchron durch den Worker; die UI sollte `current`/`last_result` beobachten und niemals einen Commit behaupten.

---

## 9. Restpunkte

1. **Hybrid-PQC-Rollout:** Der Preverify-Pfad ist verdrahtet; damit hybride Bundles akzeptiert werden, muss der Control-Dienst `GEDEFENSE_PQC_ROOT_KEYS` und (für den Rollout) `GEDEFENSE_PQC_LEGACY_VERIFY` in seiner Umgebung sehen (Deployment-Konfiguration, nicht dieser Code). Ohne Registry bleibt der Legacy-Modus nur bei offenem Fenster möglich; danach `422` fail-closed.
2. **Live-Gates:** 1-GiB-Upload, Reverse-Proxy-Verhalten, reale Gateway-Session/Step-Up-Kette bleiben NOT_TESTED (Unit-/Race-Tests vorhanden).

1. **AP 6.4 abgeschlossen:** Paket und Provisioner legen `updates` (0750 root:gedefense) sowie `updates/staged`/`updates/rejected` (0770 root:gedefense) an; die Control Plane erzeugt `incoming`/`updates-control` zur Laufzeit als 0700 und validiert Owner/Modus fail-closed. Der frühere Real-Host-Blocker ist damit behoben; die Laufzeit-Abnahme auf einem echten Host (Upload → Worker → Window → Finalize/Rollback) bleibt als Restpunkt.
2. **UI/Frontend** (separater Task) inkl. Barrierefreiheit/Layout nach VGT-UI-Standard.
3. **Echte Ende-zu-Ende-Abnahme** auf Host: Gateway-Claim-Key provisionieren, Web-UI-Upload, Worker-Pickup, Update-Window/Finalize (`docs/UPDATER-WINDOW.md`), Health-/Rollback-Pfad; 1-GiB-Grenzfall und Proxies ohne Body-Buffering testen.
4. **Job-Metadaten:** Sobald der Worker ein erweitertes, aber strikt versioniertes Job-Schema unterstützt, können `sha256`/`actor`/`request_id` aus dem Sidecar in die Job-Datei wandern (Schema-Migration nötig, nicht stillschweigend).
5. **Rollenmodell:** Aktuell genügt Operator+Critical-Step-Up; eine spätere explizite Owner/Admin-Rollenstufe muss am Gateway und in der Control-Plane synchron eingeführt werden.
