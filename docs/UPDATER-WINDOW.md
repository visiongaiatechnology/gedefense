# GeDefense — Update-Window, Finalize und autorisierte Release-Rebaseline (AP 6.4)

**Stand:** 2026-12-03
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 6.4/6.5; baut auf `docs/UPDATER.md` (AP 6a/6b) und `docs/UPDATER-UPLOAD.md` (AP 6c) auf.
**Umfang:** Go-Koordination zwischen privilegiertem A/B-Updater-Worker und Control Plane (Update-Window öffnen/schließen/finalisieren, autorisierte FIM-/Titan-Release-Rebaseline, XDR-Selfguard-Abstimmung, Status-Projektion). **Nicht** enthalten: Rust-/XDP-Pin-Handoff (AP 6d-Rust, separater Task), UI.

---

## 1. Problem und Trust-Boundary

Ein Release-Update ersetzt die eigenen Binaries von GeDefense. Der XDR-Selfguard und die FIM-Baseline können einen genehmigten Update-Vorgang nicht von einer Manipulation unterscheiden — beide ändern Bytes. Deshalb gilt:

1. **Kein Window ohne verifiziertes, signiertes Manifest.** Der Worker öffnet das Window nur mit dem Manifest, das er im Preflight gegen den gepinnten Release-Anchor verifiziert hat; die Control Plane verifiziert es über die bestehende `BeginSignedUpdateWindow`-Logik erneut (Ed25519, optional hybrid, Artefakt-Digests).
2. **Window ist bounded und proof-gebunden.** TTL ≤ 60 min (Default 15 min), ein Einmal-Commit-Token wird beim Öffnen ausgegeben und beim Finalize verlangt; Crash ⇒ TTL-Ablauf, keine unbounded Öffnung.
3. **Scope = exakt die Manifest-Artefakte.** `xdrUpdateWindow.Expected` erlaubt nur die im Manifest genannten Digests; alles andere bleibt Self-Tamper. Nach Finalize/Close ist der Selfguard wieder scharf.
4. **Finalize re-baselined nur autorisiert.** `FIMEngine.RebaselineRelease` mit dem bestehenden Release-Gate (`enforce`, fail-safe verified, kernel-policy verified, kein Emergency-Stop) und dem bestehenden Scope (`releaseRoot` + feste Config-Allowlist gemäß `fimRebaselinePathInScope`). Titan akzeptiert nur FIM-belegte Pfade; COMPROMISED-Findings bleiben offen.
5. **Control Plane committet nie.** Slots/Releases werden ausschließlich vom Worker (root) verändert; Finalize prüft den aktiven Slot read-only über die `internal/updater`-Slot-API.

**Flow:** Worker `--apply` → Verify → Preflight → Control `window/open` (Manifest, TTL, Commit-Token) → Commit/Slot-Swap → Health-Gate grün → Control `finalize` (Version + Manifest-Hash + Commit-Token == Window, aktiver Slot == Version) → Window zu, FIM/Titan-Rebaseline → Worker entfernt Job. Health-Rollback ⇒ `window/close` mit abort; Crash ⇒ TTL.

---

## 2. Control-Endpunkte (Loopback, Operator-Token)

Alle Endpunkte sind nur über die direkte Loopback-Worker-Strecke erreichbar (`s.auth` + Operator-Rolle, Loopback-Peer, **nicht** Gateway-proxied), nutzen den Operator-Token aus der Dashboard-Token-Datei und sind audit-/replay-gated (`X-VGT-Request-ID`).

### 2.1 `POST /api/v1/updates/window/open`

Request (strict JSON, max. 8 KiB):
```json
{"manifest_path":"/opt/vgt/gedefense/releases/6.4.0.staging-x/release-manifest.signed.json",
 "artifact_dir":"/opt/vgt/gedefense/releases/6.4.0.staging-x",
 "version":"6.4.0","reason":"...","ttl_seconds":900,"opened_by":"gedefense-updater"}
```
- `manifest_path`: Basename `release-manifest.signed.json`, reguläre Datei, realer Pfad **innerhalb** der erlaubten Update-Roots (`/var/lib/vgt/gedefense/updates/staged`, `/opt/vgt/gedefense/releases`), keine Symlinks/Traversal.
- `artifact_dir`: reales Verzeichnis im selben Root (Manifest-Verifikation der Artefakte); `VERSION` wird bounded gelesen und muss zu `version` passen (falls angegeben).
- `reason`: 8–240 Zeichen; `ttl_seconds`: 60–3600 (0 ⇒ 900).
- Antwort 200: `{active, version, manifest_sha256, expires_at, commit_token, ttl_seconds, opened_by}`. Das Commit-Token ist der Finalize-Nachweis und wird nie geloggt.
- Fehler: 400 (Pfad/TTL/Version), 403 (Worker-Auth/Rolle), 409 (Window bereits offen oder Manifest-Verifikation fehlgeschlagen), 503 (Engine/Metadata fehlt).

### 2.2 `POST /api/v1/updates/window/close`

Body optional `{reason, abort}`. Schließt das aktive Window idempotent; ein zweiter Aufruf liefert `already_closed: true`. Wird vom Worker nach Rollback oder bei Fehlern aufgerufen; der Selfguard ist danach sofort wieder scharf. Kein Öffnen, kein Rebaseline.

### 2.3 `POST /api/v1/updates/finalize`

Request:
```json
{"version":"6.4.0","manifest_sha256":"<hex>","commit_token":"<token>","reason":"..."}
```
Prüfungen (fail-closed, in dieser Reihenfolge):
1. Idempotenz: identisches Commit-Token + Version + Hash bereits finalisiert ⇒ 200 `already_finalized` ohne erneute Rebaseline.
2. Aktives Window vorhanden; Commit-Token constant-time == Window-Token (sonst 403).
3. `version`/`manifest_sha256` == Window-Metadaten (sonst 409).
4. Aktiver Release-Slot (read-only `updater.Current()`) == `version` (sonst 409, Window bleibt offen).
5. `FIMEngine.RebaselineRelease` mit Release-Gate + Titan-Akzeptanz; Fehler ⇒ 409, Window bleibt bis TTL offen, kein Teil-Commit am Baseline-Status.
6. Erfolg: Window schließen, Idempotenz-Record (max. 8) schreiben, Evidence-Event, 200 `{status:"finalized", version, manifest_sha256, finalized_at, fim{scope,generation,accepted}, titan{approved_paths,closed_findings,fresh_observations}}`.

### 2.4 Status

`GET /api/v1/updates/status` additiv:
- `update_window`: `{active, expires_at, version, manifest_sha256, opened_by, reason}` (nie Commit-Token, nie erwartete Digests),
- `slots`: `{current, previous, source}` (read-only Slot-API),
- `last_update_result`: bounded Finalize-Resultat (oder `null`/Worker-Datei).
Bestehende Felder (`current`, `previous`, `jobs`, `last_result`) bleiben unverändert.

---

## 3. Worker-Verdrahtung (`cmd/gedefense-updater`)

- Neues Flag `--control-url` (Default `http://127.0.0.1:9844`); Token-Datei = bestehende Operator-Token-Datei (0600, kein Symlink). Client: Loopback-only (Literal `127.0.0.1`/`::1`, expliziter Port), 20 s Timeout, keine Redirects, bounded JSON (64 KiB).
- **Ablauf:** Preflight-Hook (nach bestehender Static-/Candidate-Prüfung) → `window/open` mit `verified.Staged.Path` + Manifest; bei Fehler **Exit 8**, kein Commit. Nach Commit + grünem Health → `finalize`; bei Fehler **Exit 8**, Release bleibt aktiv, FIM-Rebaseline offen (Operator-Fix nötig, Job wird als abgelehnt markiert). Bei Health-Rollback/Apply-Fehler → `window/close` mit `abort:true` (best effort; Crash ⇒ TTL), Exit 6 bzw. Fehlercode.
- `--status` projiziert zusätzlich `window` (best effort über den Control-Status); `--cleanup-staging` bleibt auf Staging beschränkt und schließt kein Window.
- Auditzeilen: `window.open`, `window.finalize`, `window.finalize.failed`, `window.closed`, `window.close.failed`; keine Tokens/Secrets.
- **Exitcodes:** 0 ok, 2 Usage, 3 Verify, 4 Preflight, 5 Apply, 6 Health-Rollback, 7 State/IO, **8 Window-/Finalize-Fehler**.

---

## 4. FIM-/Titan-Rebaseline-Scope

- Autorisiert über den bestehenden Release-Gate-Check (`FIMRebaselineAuthorization.validate()`), Release-Version aus dem aktiven Slot.
- Scope: `releaseRoot` (Default `/opt/vgt/gedefense/current`) plus die feste, kompilierte Config-Allowlist (`fimRebaselineConfigPaths`), geprüft mit `fimRebaselinePathInScope`; maximal 512 Pfade, Drop-Begrenzung ≤ 25 % des Baselines, danach voller Verify (Deviation außerhalb des Scopes bleibt TAMPERED).
- Titan: `AcceptRebaselinedPaths` schließt nur UNEXPECTED-Findings, deren Pfad die neue FIM-Baseline belegt; COMPROMISED bleibt offen; keine pauschale Freigabe.
- Evidence: `fim.rebaseline.release` + `update.finalize.completed` mit Generation/Anzahlen, keine Inhalte.

---

## 5. XDR-Selfguard-Abstimmung

- Während des Windows: Änderungen, deren Digest exakt dem signierten Manifest entspricht, sind attribuiert (`xdr.update_window_artifact_applied`); alles andere bleibt Self-Tamper mit Degradation.
- Nach `finalize`/`close`/TTL: Window wird entfernt, Änderungen werden wieder als Tampering bewertet. Der Test `TestUpdateWindowXDRSelfGuardCoordination` belegt: erwarteter Digest covered, fremder Digest nicht, nach Close nicht mehr covered.
- Es gibt **keine** generelle Abschwächung: Door/Scope/TTL/Token stammen aus dem signierten Manifest bzw. dem bounded Window.

---

## 6. Paket-/Provisioning-Kontrakt (Blocker-Fix aus AP 6c)

- `updates`: `root:gedefense 0750`; `updates/staged` + `updates/rejected`: `root:gedefense 0770` (PKGBUILD; Provisioner `ensure_dir`).
- `incoming`/`updates-control`: Laufzeit-Anlage durch die Control Plane als `0700`; Owner/Mode werden streng geprüft (falsches Layout ⇒ `503` fail-closed).
- `gedefense-provision --check` und `install-smoke.sh` prüfen die Kontrakte; `systemd`-Units bleiben unverändert (keine neuen Rechte nötig; Control schreibt nur unter `/var/lib/vgt/gedefense`).

---

## 7. Tests und Nachweise

| Prüfung | Kommando | Status |
|---|---|---|
| Window open/close (gültig, Pfade außerhalb Root, TTL-Bounds, Rolle/Auth, tampered Manifest, parallele Opens) | `cd control && go test -run 'TestUpdateWindow' .` | Exit 0 |
| Finalize (happy, idempotent, Hash/Version/Slot-Mismatch, kein Window, Rebaseline-Fehler, Worker-Auth, parallele Finalizes) | `cd control && go test -run 'TestUpdateFinalize' .` | Exit 0 |
| Status-Projektion (`update_window`, `slots`, `last_update_result`) | im selben Testlauf | Exit 0 |
| FIM-Scope | bestehende `TestFIMReleaseRebaseline*` + Finalize-Fail-closed-Tests | Exit 0 |
| Worker (httptest-Fake-Control: open→commit→finalize, Rollback→close, Finalize-Fehler→Exit 8, Open-Fehler kein Commit, Statusprojektion, Loopback-Client-Vertrag) | `go test ./cmd/gedefense-updater` | Exit 0 |
| Race | `go test -race -run 'TestUpdateWindowConcurrentOpen|TestUpdateFinalizeConcurrent' .`; Worker-Race-Lauf | Exit 0 |
| Paket/Smoke | `bash packaging/tests/install-smoke.sh --source-root "$PWD"` (Ownership-/Modus-Assertions, Units unverändert) | Exit 0 |
| **NOT_TESTED** | echter Host mit laufendem Control + FIM/Titan-Stack, echter XDR-Selfguard-Live-Lauf während eines echten Slot-Swaps, Worker-Crash mitten im Window (nur TTL-Logik), produktive Release-Keys | dokumentiert |

---

## 8. Restpunkte

1. **AP 6d-Rust:** XDP-/bpffs-Pin-Handoff beim Core-Neustart und vollständige Preflight-/eBPF-Verifier-Suite (separater Task; `rust/**` unberührt).
2. **Real-Host-Abnahme:** kompletter Pfad Upload → Worker → Window → Commit → Health → Finalize/Rebaseline inkl. Rollback-Rehearsal und Crash-TTL.
3. **Hybrid-Signierung (AP 5e):** `BeginSignedUpdateWindow` nutzt die bestehende Verifikation; sobald der Verifier produktiv hybrid prüft, gilt das auch für das Window ohne Änderung an diesem Task.
4. **Job-Retry:** Nach Exit 8 ist der Release gesund, aber die FIM-Baseline ggf. nicht re-baselined; der Worker markiert den Job als abgelehnt. Ein späterer, expliziter Operator-/Tooling-Lauf muss `finalize` nicht wiederholen können, wenn das Window per TTL abgelaufen ist — dann bleibt nur die bestehende Operator-Rebaseline (`/api/v1/fim/baseline` scope release). Dies ist dokumentiert und fail-closed, keine stille Freigabe.
