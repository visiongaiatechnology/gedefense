# Nativer A/B-Offline-Updater — Sicherheitskern (AP 6, Baustein A)

**Stand:** 2026-12-03  
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 6, GeDefense Linux `v6.4.0`  
**Umfang:** Baustein A (Sicherheitskern, `control/internal/updater`) plus **Baustein B2** (betriebsfähiger Worker, systemd-Trigger, Preflight-Suite, Health-Gate mit automatischem Rollback, Paket-/Installer-Integration, deterministisches A/B-Bundle-Tooling). **Nicht** enthalten: Gateway-Upload mit Step-Up/RBAC (Baustein C), XDP-Pin-Handoff und vollständige Preflight-/eBPF-Validator-Suite (AP 6d), hybride Post-Quantum-Signierung der Bundles (AP 5e).

> Dieses Dokument beschreibt den implementierten Kern und seine Grenzen. Es enthält keine Zertifizierungs- oder Vollständigkeitsbehauptungen; nicht getestete Pfade sind ausdrücklich markiert.

---

## 1. Architektur und Trust Boundaries

```
[Offline Release-Pipeline] --signiert--> [Bundle .tar.gz / Staging-Dir]
                                              |
                    (1) Stage: strikte, verlinkungsfreie Extraktion
                                              v
                     <Root>/releases/<version>.staging-<rand>/
                                              |
              (2) Verify: Ed25519 (gepinnt) + optional Hybrid-PQC
                    + SHA256SUMS + Manifest-Policy + Anti-Rollback
                                              v
                       <Root>/releases/<version>/   (unveränderlich)
                                              |
                (3) Commit: atomarer Symlink-Swap current/previous
                                              |
                (4) Health-Gate (45–60 s, fail-closed) -> Proceed | Rollback
```

Trust Boundaries:

1. **Bundle-Inhalt ist untrusted**, bis `Verify` erfolgreich war. `Stage` führt keinerlei Code aus und folgt keinen Links; es schreibt ausschließlich in ein frisches Staging-Verzeichnis unterhalb des verwalteten `releases`-Verzeichnisses.
2. **Signaturvertrauen** kommt ausschließlich aus dem gepinnten Release-Anker (`docs/security/RELEASE-KEYS.md`, `ed25519:e011a96c7c6ab4f6`). Der Updater nimmt niemals einen vom Bundle oder Aufrufer pro Verifikation gewählten Schlüssel an. Tests injizieren eigene Wegwerf-Schlüssel über `Config`.
3. **Root-Verzeichnis und Symlinks** werden als Vertrauensgrenze behandelt: `RootDir` und `releases/` müssen reale Verzeichnisse sein; Slot-Symlinks dürfen nicht aus dem `releases`-Verzeichnis ausbrechen.
4. **Kein Netzwerkzugriff** in diesem Paket. Upload, Authentifizierung und Berechtigungsprüfung (RBAC/Step-Up) sind Aufgabe der späteren Gateway-Schicht.

---

## 2. Bundle-Spezifikation v1

### 2.1 Layout

Ein Bundle ist entweder ein Verzeichnis oder ein `.tar.gz`/`.tgz`-Archiv mit genau diesen Dateien (Allowlist; alles andere wird abgelehnt):

| Datei | Pflicht | Zweck |
|---|---|---|
| `release-manifest.signed.json` | ja | signiertes Release-Manifest (Schema wie `control/release_manifest.go`) |
| `SHA256SUMS` | ja | sha256sum-Datei exakt für die 5 Payload-Artefakte |
| `VERSION` | ja | `X.Y.Z[-suffix]`, muss exakt der Manifest-Version entsprechen |
| `bin/gedefense-control` | ja | Payload, Modus 0755 |
| `bin/gedefense-access` | ja | Payload, Modus 0755 |
| `libexec/gedefense-core` | ja | Payload, Modus 0755 |
| `libexec/gedefense-cell-helper` | ja | Payload, Modus 0755 |
| `lib/gedefense/gedefense-ebpf` | ja | Payload, Modus 0644 |
| `release-manifest.pqc.bin` | optional | binärer Hybrid-Envelope (`pqc.HybridEnvelope`) |
| `release-manifest.pqc.json` | optional | JSON-Wrapper `{"envelope_base64":"…"}`; genau eine der beiden Hybrid-Varianten |

Wichtig: Das A/B-Manifest verwendet dieselbe **Dokument-/Signatursemantik** wie das bestehende Release-Manifest, aber die `artifacts`-Map ist mit **release-baum-relativen Pfaden** (z. B. `bin/gedefense-control`) verschlüsselt — nicht mit den flachen Staging-Namen (`gedefense-control`) des Legacy-Installers. Die Release-Tooling-Anpassung dafür ist Teil der Schicht B und in Abschnitt 9 als offener Punkt geführt.

### 2.2 Manifest-Policy (strikt, fail-closed)

- `schema == "vgt.gedefense.release.v1"`, `product == "VGT GeDefense"`.
- `version` muss exakt der Bundle-`VERSION` entsprechen; `channel` muss aus der Version abgeleitet sein (`stable` für `X.Y.Z`, `beta` bei Prerelease).
- `created_at` ist Pflicht und darf höchstens 24 h in der Zukunft liegen (Clock-Skew-Grenze).
- `toolchains` muss exakt der reviewten Release-Toolchain-Policy entsprechen (Go 1.27.4, Node v22.16.0, Rust 1.97.1, Rust-eBPF nightly-2026-07-16, bpf-linker 0.10.3). Änderungen benötigen einen Codewechsel, keinen Manifest-Feldwert.
- `artifacts` enthält **exakt** die fünf Payload-Pfade; unbekannte Pfade, fehlende Einträge, ungültige oder nicht-kleingeschriebene SHA-256-Werte und Größen außerhalb `1 … 256 MiB` werden abgelehnt.
- Signer-Feld: Format `ed25519:<16 hex>` und Bindung an den gepinnten Anker.

### 2.3 Harte Grenzen

| Grenze | Wert |
|---|---|
| Signiertes Manifest | 8 MiB |
| Einzel-Artefakt | 256 MiB |
| Gesamt-Bundle (unkomprimiert) | 1 GiB |
| Dateien pro Bundle | 64 |
| Kompressionsverhältnis tar.gz | 100× (+64 MiB absoluter Puffer) |
| Hybrid-Envelope binär | `pqc.MaxHybridEnvelopeSize` (≈34,9 KiB) |
| Hybrid-Envelope JSON | 128 KiB |
| `SHA256SUMS` | 64 KiB |
| `VERSION` | 128 Byte |

Versionsgrammatik: strikt `MAJOR.MINOR.PATCH` (keine führenden Nullen, kein `v`-Präfix, keine Leerzeichen) mit optionalem `-prerelease` aus punktgetrennten `[0-9A-Za-z-]`-Identifikatoren. Build-Metadaten (`+…`) sind verboten, damit zwei unterschiedliche Strings nie semantisch gleich werden.

---

## 3. Signatur- und Hybrid-Verifikation

1. **Legacy-Ed25519 (während des Dual-Verify-Fensters):** Signatur über `"VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n" || canonicalJSON(envelope)`; gepinnter Public Key; Signer-Fingerprint muss zu diesem Key passen; Signaturfeld ist base64url (Raw) mit exakt 64 Byte. Das JSON wird mit `DisallowUnknownFields` dekodiert und Trailing-Data wird abgelehnt.
2. **Post-Quantum-Hybrid (ML-DSA-87 + SLH-DSA-SHAKE-256s):** Der Envelope wird mit `pqc.ParseHybridEnvelope` strikt geparst und über `pqc.VerifyHybridEnvelope` mit `expectedDomain = VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n` verifiziert. Er trägt ML-DSA-87- und SLH-DSA-SHAKE-256s-Signatur über dieselben kanonischen Manifest-Bytes; **beide müssen gültig sein**. Ein vorhandener Envelope wird immer vollständig verifiziert oder abgelehnt; es gibt keinen stillen Ed25519-only-Fallback.
   - **Produktive Verdrahtung (6.4.0, FIND-001-Fix):** Worker **und** Control-Preverify rufen `updater.ConfigFromEnvironment(base)` auf. Diese Funktion lädt die gepinnte Root-Key-Registry aus `GEDEFENSE_PQC_ROOT_KEYS` (strikte Pfad-/Datei-/Rechte-/JSON-Prüfung wie `control/pqc_rootsign.go`), setzt den Produktions-Verifier `updater.NewProductionHybridVerifier()` (`control/pqc/slhdsa`, echte FIPS-205-Verifikation) und aktiviert `RequireHybrid`. Die Registry darf mehrere `active`/`overlap`-Keys enthalten (Rotation); eine Verifikation gelingt nur, wenn **beide** Signaturen unter **einem** gepinnten Key gültig sind. `retired`-Keys werden nie verwendet.
   - **Fenster-/Registry-Semantik (exakt, getestet):**

     | `GEDEFENSE_PQC_ROOT_KEYS` | `GEDEFENSE_PQC_LEGACY_VERIFY` | Ergebnis |
     |---|---|---|
     | gültig gesetzt | beliebig | `RequireHybrid=true`; nur Bundles mit gültigem Envelope werden akzeptiert, Legacy-Manifeste ⇒ `ErrHybridRequired` |
     | nicht gesetzt | offen (Default) | Legacy-Ed25519-Bundle zulässig; ein Bundle **mit** Envelope ist ohne Keys ein harter Fehler (kein Fallback) |
     | nicht gesetzt | `0`/`false`/`off` | fail-closed: `ErrHybridRegistryRequired`, kein Update |
     | gesetzt aber ungültig | beliebig | fail-closed: `ErrHybridInvalid`/Registry-Fehler, kein Legacy-Fallback |

   - **JSON-Envelope-Wrapper:** `release-manifest.pqc.json` trägt die gemeinsame Hülle `{"schema":"vgt-gedefense-pqc-root-envelope-v1","envelope_base64":"…"}` (Standard-Base64). Die frühere schema-lose Test-Hülle bleibt aus Kompatibilitätsgründen lesbar (nur Transport, die kryptografische Verifikation ist identisch); neue Bundles werden ausschließlich mit Schema geschrieben.
   - **Hybrid-Manifest im Bundle:** Der Builder signiert das Manifest hybrid über `updater.HybridReleaseSigner` (dieselbe deterministische Prozedur wie `control/cmd/vgt-release-sign`; ML-DSA-87 deterministisch, SLH-DSA über `CanonicalHybridMessage`). Details zu Envelope, Key-Registry und Dual-Verify-Fenster: `docs/security/CRYPTOGRAPHY.md` (Abschnitt „Root-/Offline-Artefakte") und `docs/PQC-MIGRATION.md` Abschnitt 4c.
3. **Hash-Bindung:** Jede Payload-Datei wird gegen das signierte Manifest **und** `SHA256SUMS` geprüft; Manifest-Digest, SHA256SUMS-Digest und tatsächliche Bytes müssen übereinstimmen, ebenso die im Manifest signierte Dateigröße. Abweichungen brechen mit `ErrArtifactHashMismatch` ab.
4. **Anti-Rollback:** Die installierte Version wird aus dem `current`-Slot gelesen. Es gilt strikt `new_version > installed_version` (semantische Präzedenz inkl. Prerelease). Gleiche Version, ältere Version und ein kaputter `current`-Link führen zum Fehler. Ein Host ohne `current` gilt als Neuinstallation.
   - Der explizite Recovery-Pfad benötigt `VerifyOptions{AllowDowngrade:true, AuditHook:…}`; ohne Hook oder bei Hook-Fehler wird abgelehnt. Der Hook erhält ein strukturiertes `AuditEvent` mit Version, installierter Version, Manifest-Digest und Zeitstempel.

---

## 4. Sicheres Entpacken

`Stage` akzeptiert Verzeichnis- oder tar.gz-Bundles und extrahiert ausschließlich die Allowlist in ein frisches Staging-Verzeichnis:

- **Keine Links/Spezialdateien:** Symlinks, Hardlinks, Char-/Block-Devices und FIFOs werden abgelehnt. tar-Directory-Header sind nur für die erlaubten Elternverzeichnisse (`bin`, `libexec`, `lib`, `lib/gedefense`) zulässig; reguläre Dateien mit abschließendem `/` werden verworfen.
- **Pfad-Jail:** Pfade werden normalisiert (absolute Pfade, `..`, Backslashes, NUL/Steuerzeichen, leere/`.`-Komponenten verboten); der finale Zielpfad wird per `filepath.Clean` + Prefix-/Rel-Prüfung gegen das Staging-Root geprüft.
- **Kein Überrennen/Überschreiben:** Ziel-Dateien werden mit `O_CREATE|O_EXCL` (0600) erzeugt, vorher per `Lstat` geprüft; Elternverzeichnisse werden als reale Verzeichnisse validiert. Doppelte Bundle-Einträge werden abgelehnt.
- **Explizite Modi:** `bin/`/`libexec/` → 0755, alles andere → 0644, unabhängig von tar-Headern/Source-Modi.
- **Bomben-Schutz (streaming):** Pro-Datei-/Gesamt-/Dateizahl-Grenzen vor dem Kopieren, `io.LimitReader` beim Schreiben, begrenztes Nach-Drainieren des gzip-Streams und ein Kompressionsverhältnis-Limit. Es wird nichts vollständig in den RAM geladen.
- **Dauerhaftigkeit/Atomarität:** Jede Datei wird fsynct, danach das Staging-Verzeichnis; der Commit erfolgt per `rename` des Staging-Verzeichnisses auf den finalen Slot, gefolgt von `fsync` des `releases`-Elternverzeichnisses.
- **Fehlerbereinigung:** Bei jedem Fehler wird das Staging-Verzeichnis vollständig entfernt; `CleanupStaging()` räumt verwaiste Staging-Verzeichnisse eines abgebrochenen Workers auf.

---

## 5. Slot- und Symlink-Verwaltung

Layout unter `RootDir` (Default `/opt/vgt/gedefense`):

```
releases/<version>/      unveränderlicher Release-Slot
current  -> releases/<version>
previous -> releases/<version>
```

- `New` legt `root`/`releases` bei Bedarf an und verlangt reale Verzeichnisse (keine Symlinks). `releases` wird als Sicherheitsanker verwendet.
- **Atomarer Swap:** Neuer Symlink wird als temporärer Link im Root erzeugt und per `os.Rename` über `current`/`previous` gelegt. `current` wird nie gelöscht, nur ersetzt; vorhandene Verzeichnisse/reguläre Dateien an den Link-Pfaden werden nicht überschrieben.
- **Reihenfolge beim Aktivieren:** erst `previous` auf das bisherige `current`-Ziel setzen, dann `current` auf die neue Version. Ein Crash dazwischen hinterlässt einen konsistenten Zustand (current alt / previous alt bzw. älter). **Crash-Fenster (FIND-002, dokumentiert/getestet):** Stirbt der Prozess exakt zwischen den beiden Renames, zeigt `previous` auf dasselbe Ziel wie `current`. Das ist **kein Schutzverlust** (die verifizierte alte Version bleibt aktiv, `current` wird nie gelöscht), aber der Rollback auf die ältere Generation ist bis zum nächsten erfolgreichen Update nicht automatisch referenziert; das nächste `Activate` überschreibt `previous` korrekt (`TestSlotActivateCrashConsistency`).
- **Validierung:** `current`/`previous` müssen Symlinks auf `releases/<gültige Version>` sein; Ziele müssen existieren, reale Verzeichnisse sein und dürfen das `releases`-Verzeichnis nicht verlassen (relative und absolute Targets werden geprüft).
- **Rollback:** atomarer Tausch von `current` und `previous`; verlangt einen gültigen `previous`-Slot und schlägt sonst fail-closed fehl. Wiederholtes Rollback tauscht symmetrisch zurück (dokumentiertes Verhalten).
- **Idempotenz:** `Activate` derselben bereits aktiven Version ändert nichts; `Commit` auf einen bestehenden Slot liefert `ErrSlotExists`.

---

## 6. Health-Gate und Dead-Man's-Switch

`EvaluateHealthGate(poller, options)` ist reine Logik ohne Seiteneffekte. Injizierbar sind ein `StatusPoller` und eine `Clock` (produktiv `RealClock`, in Tests eine synchron vorrückende Fake-Clock).

Statusfelder: `enforce`, `kernel_policy_verified`, `xdr.degraded`, `l7.healthy`. Erfolg nur, wenn `enforce && kernel_policy_verified && !xdr.degraded && l7.healthy` über **mindestens 2 aufeinanderfolgende Polls** gilt.

Vertrag:

- Fenster 45–60 s (Default 60 s), Poll-Intervall ≤ 5 s (Default 2 s), min. 2 grüne Polls in Folge.
- Jeder Poll-Fehler bricht die Grün-Serie.
- Ablauf des Fensters, anhaltend degradierter Status oder Poll-Fehler führen zu `HealthDecisionRollback` — **nie** zu einem impliziten Proceed.
- Rückgabe ist ein strukturierter `HealthReport` (Entscheidung, Begründung, Start/Deadline/Ende, Poll-Anzahl, maximale Grün-Serie, letzter Fehler, letzter Snapshot). Der Bericht enthält keine Secrets.
- Ein nicht vorrückender Clock-Adapter ist ein Konfigurationsfehler (`ErrHealthConfig`).

Die Entscheidung wird vom späteren Worker ausgewertet: `Proceed` = Commit bestätigen/Update-Window schließen; `Rollback` = `Updater.Rollback()` aufrufen und den Fehler auditieren. Der Kern startet selbst keine Health-Abfragen.

---

## 7. Update-Window für XDR.SELFGUARD/FIM

Während eines verifizierten Commits existiert ein strukturierter Marker, damit der Self-Guard/FIM die erwarteten Datei-/Unit-Änderungen einem autorisierten Update zuordnen kann:

- Datei: `<RunDir>/xdr_update_window.json` (Default `/run/vgt-gedefense`, konfigurierbar), Schema `vgt.gedefense.update-window.v1`, Inhalt: Version, Manifest-SHA-256, Startzeit. **Keine Secrets.**
- Verzeichnis muss ein reales, nicht gruppen-/welt-schreibbares Verzeichnis sein; Datei wird atomar (Temp-Datei + `rename`, `fsync`) mit Modus 0600 erzeugt.
- `Begin` ist für dieselbe Version+Manifest-Hash idempotent; ein aktives Fenster einer anderen Version blockiert fail-closed. `End` ist idempotent, entfernt aber nur ein Marker-Dokument mit passendem Schema — fremde Dateien werden nie gelöscht oder überschrieben.
- `Install` klammert den Commit mit `Begin`/`End`: Der Marker existiert nur während des Commits; bei jedem Fehler wird er best-effort entfernt, und ein Cleanup-Fehler wird als Betriebsfehler gemeldet (fail-closed).

---

## 8. Öffentliche Kern-API (für Schicht B/C)

| Element | Zweck |
|---|---|
| `New(Config)` | validiert Konfiguration, prüft/erzeugt Root-Layout |
| `(*Updater).Stage(BundleSource)` | sichere Extraktion in Staging |
| `(*Updater).Verify(*StagedRelease, VerifyOptions)` | Signatur/Hybrid/Checksum/Anti-Rollback |
| `(*Updater).Commit(*VerifiedRelease)` | atomarer Slot-Promote + Symlink-Swap |
| `(*Updater).Install(BundleSource, VerifyOptions)` | Stage→Verify→(Window)→Commit |
| `(*Updater).Rollback()` / `Current()` | Slot-Rollback / Zustand |
| `(*Updater).CleanupStaging()` | verwaiste Staging-Verzeichnisse entfernen |
| `EvaluateHealthGate(StatusPoller, HealthOptions)` | Dead-Man's-Switch (rein) |
| `NewUpdateWindow` / `Begin` / `End` / `Active` | Update-Window-Marker |
| `Config`, `VerifyOptions`, `AuditEvent`, `SlotState`, `HealthReport` | strukturierte Steuer-/Berichtsstrukturen |

Fehler sind sentinel-basiert (`errors.Is`) klassifiziert: u. a. `ErrUnsafeBundle`, `ErrBundleEntryRejected`, `ErrBundleLimit`, `ErrMissingBundleFile`, `ErrUnexpectedBundleFile`, `ErrManifestInvalid`, `ErrManifestVersion`, `ErrManifestChannel`, `ErrManifestToolchain`, `ErrManifestArtifact`, `ErrChecksumsInvalid`, `ErrArtifactHashMismatch`, `ErrSignatureInvalid`, `ErrDowngradeRejected`, `ErrHybridRequired`, `ErrHybridVerifierMissing`, `ErrHybridInvalid`, `ErrSlot*`, `ErrUnsafeSlotPath`, `ErrUpdateWindow*`, `ErrHealthConfig`.

---

## 9. Bedrohungsmodell und Grenzen

| Bedrohung | Gegenmaßnahme | Restrisiko |
|---|---|---|
| Manipuliertes Bundle (Path-Traversal, Symlink, Device, Duplikate) | Allowlist, Pfad-Jail, Typ-Ablehnung, `O_EXCL`/`Lstat` | — (getestet) |
| Ressourcen-Erschöpfung (Zip-Bombe, Riesendateien, Dateiflut) | Streaming, Byte-/Datei-/Ratio-Grenzen, Drain-Budget | CPU/IO bis zu den Grenzen (1 GiB) möglich |
| Gefälschte Signatur / fremder Key | gepinnter Ed25519-Anker, Fingerprint-Bindung, keine Caller-Keys | Kompromittierung des Offline-Release-Keys |
| Krypto-Bruch von Ed25519 | optionaler Hybrid-Envelope (ML-DSA-87 + SLH-DSA) | echte SLH-DSA-Verifikation ist Schicht B1a/B2, hier injiziert |
| Downgrade-/Rollback-Angriff | strikte Versionsmonotonie, explizites Flag + Audit-Hook | Root-Person mit vollem Dateisystemzugriff (annehmbar: Root = Trusted Computing Base) |
| Symlink-/TOCTOU auf Root-/Slot-Ebene | reale Verzeichnisse, Target-Validierung, atomare Renames | Root kann Layout bewusst ändern (außerhalb des Modells) |
| Update-Window-Fälschung durch Fremddatei | Schema-/Modus-/Symlink-Prüfung, keine Fremdlöschung | — (getestet) |
| Netzwerk-/Supply-Chain-Angriff | kein Netzwerk in diesem Paket; signierte Bundles | Upload-Authentifizierung/Step-Up folgt in Schicht C |
| Health-Gate-Fail-open | Fail-closed bei Fehlern/Timeout; kein Proceed ohne 2 grüne Polls | Statusdaten kommen aus der Control-Plane (Schicht B) |

**Vertrauensannahme:** Der Worker läuft als root; die im Paket konfigurierten Pfade (`/opt/vgt/gedefense`, `/run/vgt-gedefense`) sind root-eigene Verzeichnisse. Ein Angreifer mit Root-Rechten liegt außerhalb des hier modellierten Schutzes.

---

## 10. Testmatrix (lokal ausgeführt)

| Bereich | Abgedeckt |
|---|---|
| Version | strikte Grammatik, Semver-Präzedenz (inkl. Prerelease), Channel-Ableitung |
| Bundle | gültiges Dir-/tar.gz-Bundle, unbekannte Dateien/Verzeichnisse, Symlinks, Duplikate, Traversal, absolute Pfade, Überschreitung von Datei-/Bundle-Grenzen, Gzip-Bombe, Staging-Cleanup |
| Manifest | Schema/Produkt/Version/Channel/Toolchains/Timestamp, Artefakt-Allowlist, Digest-/Größen-/Pfadfehler, unbekannte JSON-Felder, Trailing-Data |
| Signatur | korrekter/falscher Anker, manipulierte Signatur, Hash-Mismatch, SHA256SUMS-Formate |
| Hybrid | optional/erforderlich, Validierung beider Teile, fehlender Verifier (kein Fallback), ungültige SLH-/ML-Teile, JSON-Wrapper, widersprüchliche Varianten, fehlende Keys |
| Anti-Rollback | Downgrade verboten, gleiche Version verboten, Fresh-Host, expliziter Pfad mit Audit-Hook, fehlender/failing Hook |
| Slots | Aktivierung, Upgrade, Idempotenz, Rollback, fehlender Slot, Symlink-Escape, Symlink-Wurzel, keine Temp-Links |
| Health | 2 grüne Polls, Erholung nach transientem Fehler, persistierend degradiert, Poll-Fehler, ungültige Konfiguration, stehende Clock, Rollback |
| Update-Window | Roundtrip, 0600, Idempotenz, Konflikt, Fremdmarker, unsichere Rechte/Symlinks, unsichere Verzeichnisse, Aufräumen |

Nachweis-Kommandos (WSL/Go 1.27.4):

```bash
cd control
go build ./...
go vet ./...
go test ./internal/updater/... -count=1
gofmt -l internal/updater/
```

**NOT_TESTED:** echte systemd-Unit-/Worker-Ausführung, Gateway-Upload mit Step-Up/RBAC, XDP-Pin-Handoff beim Swap, `--preflight`/eBPF-Verifier-Läufe, realer Host-Upgrade/Rollback, Performance-Benchmarks, Cross-Language-Neu-Signierung der A/B-Manifeste.

---

## 11. Offene Punkte für Schicht B/C

1. **Release-Tooling:** A/B-Bundles müssen mit release-baum-relativen Artefaktpfaden signiert werden (Abschnitt 2.1). `scripts/package-artifacts.sh`/`release-tool.py` entsprechend erweitern; Legacy-Installer-Manifest bleibt unverändert.
2. **systemd:** dedizierte, netzfreie `gedefense-updater.service` (oneshot, sandboxed) + `systemd.path`-Trigger für `/var/lib/vgt/gedefense/updates/staged/`; Health-Gate-Auswertung und `Rollback`-Verdrahtung im Worker.
3. **Gateway-Upload:** RBAC (`owner`/`admin`) + Argon2id-Step-Up, Streaming-/Größen-/Archivgrenzen, getrennte Ablage; Control Plane schreibt nie selbst nach `/opt/vgt/gedefense/`.
4. **XDP-/bpffs-Pin-Handoff:** REPLACE-Attach/Pinned-Map-Reuse während des kurzen Core-Neustarts, damit Kernel-Schutz nicht offen zurückfällt.
5. **Preflight-Suite:** `ldd`-/ABI-Checks, `gedefense-control --preflight` gegen Slot B, eBPF-Verifier-Probe — bei Fehler Slot B verwerfen, Slot A bleibt aktiv.
6. **Audit-/Evidence-Anbindung:** `AuditEvent`-Hook an das Control-Plane-Audit/Evidence-Ledger anschließen; Update-Window-Zustand im Status/Journal sichtbar machen.
7. **Reale Abnahme:** Tests auf einem Zielhost mit realem Bundle, systemd, XDP und Rollback-Szenario; Performance- und Crash-Recovery-Messungen.

---

## 12. Betriebsfähiger Updater-Worker (B2)

### 12.1 Binary und Aufruf

`/usr/libexec/gedefense/gedefense-updater` (Go, statisch, Stdlib + `control/internal/updater`; kein Netz außer Loopback, keine Shell-Ausführung, kein Daemon):

| Aufruf | Wirkung |
|---|---|
| `--apply [bundle-or-job]` | genau einen Job/ein Bundle anwenden; ohne Argument genau eine gestagte `*.vgtupdate`-Datei aus `/var/lib/vgt/gedefense/updates/staged/` |
| `--status` | JSON: aktueller/vorheriger Slot, aktives Update-Window, gestagte Jobs |
| `--rollback` | atomarer Rücksprung auf `previous` (separater Operator-Pfad) |
| `--cleanup-staging` | nur verwaiste Staging-Verzeichnisse entfernen; Releases/Slots bleiben unangetastet |
| `--version` | Worker-Version |

Wichtige Flags (Default = Produktion): `--root /opt/vgt/gedefense`, `--staged-dir /var/lib/vgt/gedefense/updates/staged`, `--rejected-dir /var/lib/vgt/gedefense/updates/rejected`, `--run-dir /run/vgt-gedefense`, `--status-url http://127.0.0.1:9844/api/v1/status`, `--token-file /var/lib/vgt/gedefense-access/dashboard.token`, `--control-config /etc/vgt/gedefense/gedefense.toml`, `--health-window 60s`, `--health-poll-interval 2s`, `--allow-downgrade` (nur Recovery, mit Audit-Hook), `--ebpf-live-probe` (opt-in).

**Exitcodes:** `0` Erfolg, `2` Usage/kein oder mehrdeutiger Job, `3` Bundle abgelehnt (Struktur/Signatur/Checksum/Anti-Rollback), `4` Preflight kritisch fehlgeschlagen (Slot B verworfen, Slot A unberührt), `5` Commit/Apply fehlgeschlagen, `6` Health-Gate-Timeout/degraded ⇒ automatischer Rollback, `7` Zustands-/IO-Fehler.

### 12.2 Job-Datei (`*.vgtupdate`)

```json
{
  "schema": "vgt.gedefense.update-job.v1",
  "bundle": "VGT_GeDefense_V6_6.4.0_AB-Update",
  "requested_at": "2026-12-03T10:00:00Z"
}
```

`bundle` ist ein relativer Pfad **unterhalb** des Staged-Verzeichnisses (Verzeichnis- oder `.tar.gz`-Bundle). Absolutpfade, `..`, Symlinks, unbekannte Felder, Trailing-Data und mehr als 4 KiB werden abgelehnt. Ein erfolgreicher Lauf entfernt die Job-Datei; ein abgelehnter Lauf verschiebt sie in `updates/rejected/` (das Bundle bleibt zur Analyse erhalten).

### 12.3 Loopback-Health-Vertrag

Der Worker pollt ausschließlich `http://127.0.0.1:<port>/api/v1/status` (Literal-Loopback, kein Redirect, 3 s Timeout, 64 KiB-Body-Grenze) mit dem lokalen Operator-Token (`Authorization: Bearer`, Token-Datei muss regulär, nicht-symlink und nicht gruppen-/weltlesbar sein). Erwartete strikte JSON-Projektion:

```json
{"enforce":true,"kernel_policy_verified":true,"xdr":{"degraded":false},"l7":{"healthy":true}}
```

Unbekannte Felder, fehlende Pflichtstrukturen, HTTP != 200 oder Redirects gelten als nicht gesund. Die Auswertung erfolgt über `EvaluateHealthGate` (Fenster 45–60 s, ≥2 aufeinanderfolgende grüne Polls). Timeout, Fehler oder degraded ⇒ **automatischer Rollback** auf `previous`; existiert kein `previous`-Slot (Erstinstallation), wird der fehlgeschlagene Health-Zustand explizit gemeldet (Exit 6) und ein Operator muss eingreifen.

### 12.4 Preflight-Politik (vor Commit)

1. **Kritisch:** statische ELF-/ABI-Prüfung der fünf Payload-Artefakte in Slot B (ELF64/x86_64, alle `NEEDED`-Bibliotheken in Standardpfaden auflösbar, statischer musl-Core erlaubt), statischer eBPF-Objektvertrag (`.text`, `classifier`, `lsm/socket_create`), `bin/gedefense-control --preflight --config <cfg>` des Kandidaten (bounded 30 s, keine Shell).
2. **SKIP-fähig (nicht commit-blockierend, solange statisch geprüft):** Live-eBPF-Load-Probe (`--ebpf-live-probe`). Sie ist nur bei expliziter Anforderung und vorhandenen Rechten (root, bpffs, bpftool) kritisch; ohne Rechte/bpffs/bpftool wird explizit `SKIP (no CAP_BPF)` berichtet. Die statischen eBPF-Sektionsprüfungen bleiben in jedem Fall kritisch.
3. Fehlschlag ⇒ Slot B wird vollständig verworfen; `current`/`previous` und alle Release-Slots bleiben unverändert.

## 13. systemd-Integration und Härtung

- `gedefense-updater.path`: `PathExistsGlob=/var/lib/vgt/gedefense/updates/staged/*.vgtupdate`, `Unit=gedefense-updater.service`, enabled über `paths.target`.
- `gedefense-updater.service`: `Type=oneshot`, `User=root`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`/`PrivateDevices`, `ProtectKernel*`/`Clock`/`Hostname`/`ControlGroups`, `RestrictNamespaces`, `RestrictSUIDSGID`, `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`, `SystemCallArchitectures=native`, `SystemCallFilter=@system-service bpf perf_event_open`, `MemoryMax=768M`, `TimeoutStartSec=420s`.
- Netzwerk: **kein** `PrivateNetwork` (der Loopback-Statuspoll muss den Host-Namespace erreichen), stattdessen `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6` plus `IPAddressDeny=any` und `IPAddressAllow=127.0.0.0/8` / `::1/128`.
- Schreibrechte ausschließlich `/opt/vgt/gedefense`, `/var/lib/vgt/gedefense`, `/run/vgt-gedefense`; `/etc` und der Gateway-Tokenpfad bleiben read-only.
- `gedefense-control.service` bleibt unverändert; das Update-Window ist für XDR.SELFGUARD/FIM nur lesbar.

### 13.1 Update-Trust-Umgebung (Worker + Control)

Damit Hybrid-PQC produktiv greift, müssen **beide** Updater-Prozesse dieselbe Umgebung sehen:

- `gedefense-updater.service` (privilegierter Worker) und der Control-Plane-Dienst (Preverify) benötigen `GEDEFENSE_PQC_ROOT_KEYS=<absoluter Pfad zur gepinnten Registry>`.
- `GEDEFENSE_PQC_LEGACY_VERIFY` (Default an) steuert das Dual-Verify-Fenster. Nach vollständigem Rollout auf `0` setzen; ohne Registry wird dann jedes Bundle fail-closed abgelehnt.
- Empfohlene, risikofreie Aktivierung per systemd-Drop-in (keine Unit-Änderung nötig):

  ```ini
  # /etc/systemd/system/gedefense-updater.service.d/pqc.conf
  [Service]
  Environment=GEDEFENSE_PQC_ROOT_KEYS=/etc/vgt/gedefense/pqc-root-keys.json
  ```
  Analog für den Control-Dienst bzw. dessen Environment-Konfiguration.
- **Design-Grenze (FIND-003):** Die Worker-Unit hält `CAP_SYS_ADMIN`, `CAP_BPF` und `CAP_PERFMON` dauerhaft im Bounding Set, weil der optionale eBPF-Live-Load-Probe diese Rechte benötigt. Der Regelbetrieb braucht sie nicht (Probe ist opt-in, ohne Rechte ehrlicher SKIP). Empfehlung: für Umgebungen ohne Live-Probe ein Drop-in mit reduziertem `CapabilityBoundingSet` (nur `CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID`) bzw. eine separate Probe-Unit. Kein Release-Blocker; das Restrisiko ist eine Erweiterung der Wirkung bei Worker-Kompromittierung.

## 14. Paket-/Installer-Integration

- PKGBUILD: Worker nach `/usr/libexec/gedefense/gedefense-updater`, beide Units, `/usr/share/gedefense/UPDATER.md`, Queue-Verzeichnisse `updates/{staged,rejected}` (`0750 root:root`); `pre_upgrade` stoppt Path/Service, `post_upgrade` lädt Units neu und aktiviert den Trigger erneut, `pre_remove` deaktiviert den Trigger und entfernt die AIDE-Regel — **nie** `releases/`, `current` oder `previous`.
- One-Click-/Source-Installer: Worker + Units sind Pflichtbestandteil des signierten Payloads (fail-closed Required-Checks); der Installer installiert sie zusammen mit den übrigen Units, legt die Queue-Verzeichnisse an und aktiviert `gedefense-updater.path`. Die Bundle-Signaturprüfung bleibt unverändert beim Worker/Updater-Kern; die Signatur-Trust-Policy wird nicht angefasst.
- `install-smoke.sh` prüft Unit-Sandbox-Needles, `systemd-analyze verify` beider Units, PKGBUILD-Integrationspunkte und (bei gebautem Worker) `--status` gegen einen gestagten Root.

## 15. A/B-Bundle bauen, einspielen, Rollback-Rehearsal

```bash
# 1) Release-Tree bereitstellen (bin/, libexec/, lib/, share/VERSION) und
#    Offline-Release-Keys per docs/security/RELEASE-KEYS.md verwenden.
RELEASE_SIGNING_PRIVATE_KEY=/offline/release-private.key \
RELEASE_SIGNING_PUBLIC_KEY=/offline/release-public.key \
SOURCE_DATE_EPOCH=1785110400 \
  scripts/build-offline-update-bundle.sh --release-dir /opt/vgt/gedefense/releases/6.4.0

# 2) Bundle + Job in die Staging-Queue legen:
sudo install -d -m 0750 /var/lib/vgt/gedefense/updates/staged
sudo cp dist/offline-update/VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz \
  /var/lib/vgt/gedefense/updates/staged/
printf '{"schema":"vgt.gedefense.update-job.v1","bundle":"VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz"}\n' |
  sudo tee /var/lib/vgt/gedefense/updates/staged/release.vgtupdate >/dev/null

# 3) Anwenden (path-Unit triggert automatisch; manuell:)
sudo systemctl start gedefense-updater.service
sudo /usr/libexec/gedefense/gedefense-updater --status

# 4) Rollback-Rehearsal (nur bei gültigem previous-Slot):
sudo /usr/libexec/gedefense/gedefense-updater --rollback
sudo /usr/libexec/gedefense/gedefense-updater --status
```

Determinismus: `SOURCE_DATE_EPOCH` ist Pflicht; der Bundletool-Aufruf erzeugt sortierte tar-Einträge, feste Owner (0/0), feste Modi und einen fixierten gzip-Header. `scripts/tests/test_offline_update_bundle.sh` beweist Byte-Identität zweier Builds, die exakte Bundle-Allowlist, die SHA-256-Sidecar-Prüfung und Fail-closed-Fälle (fehlender Epoch, fehlendes Artefakt).

**Hybrid-PQC-Bundle bauen (6.4.0):** Sind `GEDEFENSE_PQC_ROOT_KEYS`, `GEDEFENSE_PQC_RELEASE_MLDSA87_SEED` (32 Byte, 0600) und `GEDEFENSE_PQC_RELEASE_SLH_KEY` (128 Byte, 0600) **vollständig** gesetzt, signiert der Builder zusätzlich `release-manifest.pqc.json` (Hybrid-Envelope) und bricht bei **teilweiser** PQC-Konfiguration fail-closed ab (kein halb-hybrides Bundle); ohne PQC-Variablen bleibt der Legacy-Modus byte-kompatibel. Der Registry-Pfad wird vom Builder nur geprüft, die kryptografische Verifikation übernimmt Worker/Preverify.

```bash
GEDEFENSE_PQC_ROOT_KEYS=/etc/vgt/gedefense/pqc-root-keys.json \
GEDEFENSE_PQC_RELEASE_MLDSA87_SEED=/offline/release.mldsa87.seed \
GEDEFENSE_PQC_RELEASE_SLH_KEY=/offline/release.slhdsa.sk \
RELEASE_SIGNING_PRIVATE_KEY=/offline/release-private.key \
RELEASE_SIGNING_PUBLIC_KEY=/offline/release-public.key \
SOURCE_DATE_EPOCH=1785110400 \
scripts/build-offline-update-bundle.sh --release-dir /opt/vgt/gedefense/current
```

Nachweise: `go test ./internal/updater/... ./cmd/...` (Hybrid-Accept/Reject-Matrix, Registry-Strictness, Builder-Hybridbuild, JSON-Wrapper-Schema) und `bash scripts/tests/test_offline_update_bundle.sh` (Legacy-Determinismus/Allowlist).

## 16. Zusätzliche Testnachweise (B2)

| Prüfung | Nachweis |
|---|---|
| Worker-Unit-Tests | `go test ./internal/updater/... ./cmd/... -count=1` (Argumente, Job-Datei, Health-Client via `httptest`, Exitcodes, Rollback-Entscheidung, Preflight-Policy, Update-Window) |
| Bundle-Tool + Determinismus | `go test ./internal/updater/...` (Bundletool-Roundtrip + Updater-Verify) und `bash scripts/tests/test_offline_update_bundle.sh` |
| Hybrid-PQC-Produktionspfad | `go test ./internal/updater/... ./cmd/... -count=1` (Registry-Strictness, Fenster-/RequireHybrid-Matrix, Hybrid-Accept/Reject, JSON-Wrapper-Schema, Builder-Hybridbuild, Worker-Config-Policy) |
| systemd | `systemd-analyze verify` beider Units über `packaging/tests/install-smoke.sh` (staged root) |
| Shell/Syntax | `bash -n` auf allen geänderten Shell-Skripten; `scripts/tests/check_installer_templates.sh` |
| **NOT_TESTED** | echter systemd-Boot + Live-`systemctl start` des Workers, echte Loopback-Statusantwort der Control Plane, realer eBPF-Live-Load (kein CAP_BPF/BPF-FS in der Testumgebung), Gateway-Upload/Step-Up (Baustein C), XDP-Pin-Handoff (AP 6d), Real-Host-Upgrade/Rollback, Performance-Messung |

## 17. Restpunkte

1. **AP 6d:** XDP-/bpffs-Pin-Handoff beim Core-Neustart, vollständige Preflight-/eBPF-Verifier-Suite, `--preflight`-Erweiterung um Slot-B-spezifische Pfade.
2. **Baustein C:** authentifizierter Gateway-Upload (RBAC `owner`/`admin`, Argon2id-Step-Up, Streaming-/Größenlimits), getrennte Upload-Ablage; Control Plane schreibt nie selbst nach `/opt/vgt/gedefense/`.
3. **Hybrid-PQC-Betriebsrollout:** Codepfad ist verdrahtet und getestet (Registry/Verifier/Fenster, Builder-Hybridsignierung). Verbleibend ist die operative Flottenausrollung: Registry + Schlüssel auf Worker/Control verteilen, Bundles hybrid neu bauen/einspielen, danach `GEDEFENSE_PQC_LEGACY_VERIFY=0`. Vor diesem Rollout bleiben Ed25519-only-Bundles innerhalb des offenen Fensters zulässig (dokumentiert; kein stiller Modus).
4. **Statusprojektion:** Die Control Plane muss die vier Health-Felder (`enforce`, `kernel_policy_verified`, `xdr.degraded`, `l7.healthy`) am `/api/v1/status`-Endpunkt bereitstellen; bis dahin ist der Health-Gate-Lauf gegen eine echte Instanz NOT_TESTED.
5. **Real-Host-Abnahme** inkl. Crash-Recovery mitten im Swap, Health-Rollback und Rehearsal der Paket-/Installer-Pfade (Live-Kernel/TPM/1-GiB-Upload bleiben NOT_TESTED).
6. **Slot-Crash (FIND-002):** Zustand `previous == current` nach einem Crash ist dokumentiert und getestet; keine order-Änderung (Risiko größer als Nutzen), nächste Aktivierung repariert.
7. **Worker-Capabilities (FIND-003):** dauerhaftes `CAP_SYS_ADMIN`/`CAP_BPF`/`CAP_PERFMON` ist bewusste Design-Grenze für den opt-in eBPF-Probe; Split-/Drop-in-Empfehlung siehe 13.1, keine Unit-Änderung in 6.4.0.
8. **Build-/Rust-Evidenz:** `cargo test -p gedefense-core` lokal mit der gepinnten `nightly-2026-07-16`-Toolchain ausführen (System-Cargo 1.75 kann Lockfile v4 nicht lesen) — Lead bestätigt 289 passed / 0 failed / 5 ignored; im Verification-Dossier belegen.

---

## 18. Build-time Trust Pinning & Key-Rotation (6.4.0)

### 18.1 Vertrauensmodell (invariant)

Der privilegierte Updater akzeptiert **niemals** einen Ed25519-Release-Key aus
einem Bundle, einer API-Anfrage oder einer Laufzeit-Umgebungsvariable. Vertrauen
existiert ausschließlich **compile-time** in beiden Release-Binaries
(`gedefense-control`, `gedefense-updater`) über zwei ldflags-gepinnte Variablen:

- `updater.PinnedReleasePublicKeyHex` — aktiver Anchor (64 lowercase hex = 32 Rohbytes);
- `updater.PinnedReleaseOverlapPublicKeyHex` — optionaler Rotations-Überlappungsanker
  (leer oder 64 lowercase hex, **ungleich** dem aktiven Key).

Beide Werte werden beim Build normalisiert und synchron in **beide** Binaries
injiziert. Ein ungültiger Pin (falsches Hex, falsche Länge, Overlap == Active)
ist ein harter Build-/Konfigurationsfehler (`ErrConfig`): kein Build, kein Start
mit stiller Fallback-Annahme. Die Runtime-`GEDEFENSE_PQC_ROOT_KEYS`-Registry ist
davon getrennt (Hybrid-PQC-Root-of-Trust, siehe Abschnitt 3).

### 18.2 Env-Formate und Build-Wiring

`scripts/release-public-key-hex.sh active|overlap` normalisiert fail-closed:

- 64 Hex-Zeichen (case-insensitiv) → lowercase hex;
- kanonisches Base64 (Standard/URL, gepadded/raw) eines 32-Byte-Keys → hex;
- Pfad zu einer regulären Nicht-Symlink-Datei mit 32 Rohbytes oder einem der
  Textformate.

Unset/leer ⇒ kein `-X` (Repository-Standardanker bleibt). Ein gesetzter
Overlap-Pin ohne aktiven Pin bricht den Build ab. `Makefile`-Ziele:

```bash
# ohne Env: Standardanker
make go updater

# mit explizitem Pin (beide Binaries identisch)
RELEASE_SIGNING_PUBLIC_KEY=/offline/release-public.key \
RELEASE_SIGNING_OVERLAP_PUBLIC_KEY=<overlap-hex-oder-pfad> \
make go updater
```

Die Rezepte bauen `-ldflags "-s -w -buildid= -X ...PinnedReleasePublicKeyHex=<hex>
[-X ...PinnedReleaseOverlapPublicKeyHex=<hex>]"`; `scripts/package-artifacts.sh`
verlangt zusätzlich, dass die Fingerprints beider Binaries übereinstimmen und
zum Env-Pin passen (fail-closed vor jeder Signatur).

### 18.3 Diagnose und dist-Gate

```bash
dist/gedefense-control --release-key-fingerprint
dist/gedefense-updater --release-key-fingerprint
# release-key-pinned active=<sha256> overlap=<sha256|none> fingerprint=<sha256(active||overlap)>
```

Nur SHA-256-Fingerprints, niemals Key-Bodies oder Secrets. Das Pflicht-Gate
`scripts/verify-dist-consistency.sh` (auch via `scripts/tests/run_release_tests.sh`)
vergleicht beide Ausgaben byte-exakt; ist `RELEASE_SIGNING_PUBLIC_KEY` gesetzt,
muss der active-Fingerprint exakt daraus abgeleitet sein, sonst **FAIL**.
`--verify-make-updater` prüft nach dem Rebuild zusätzlich, dass der Updater-Pin
unverändert bleibt. Read-only-Diagnose eines Bundles:

```bash
dist/gedefense-updater --verify-bundle /path/VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz
# JSON: {"status":"verified","version":"6.4.0","manifest_sha256":"...","hybrid_verified":true,...}
```

Exitcodes: `0` verifiziert, `3` Bundle/Vertrauens-/Signatur-Ablehnung,
`7` IO-/State-Fehler, `2` Usage. Es werden weder Slots noch Window/Marker oder
die Staging-Queue verändert (temporäres Verify-Root wird entfernt).

### 18.4 Overlap-Rotation (prozedural)

1. Neues Ed25519-Release-Schlüsselpaar offline erzeugen und publik dokumentieren.
2. Release mit **neuem Key als active** und **altem Key als overlap** bauen und
   signieren (`RELEASE_SIGNING_PUBLIC_KEY=<neu>`,
   `RELEASE_SIGNING_OVERLAP_PUBLIC_KEY=<alt>`); Fingerprint-Gate muss grün sein.
3. Hosts mit diesem Release aktualisieren; danach können Bundles von alt **und**
   neu verifiziert werden (Rollback-Sicherheit während der Rotation).
4. Nach vollständigem Flotten-Rollout: Overlap-Pin leeren und mit aktivem
   Neu-Key neu bauen; nur noch der neue Key wird akzeptiert.
5. Alten Key als retired markieren (außerhalb dieses Mechanismus; PQC-Registry
   bleibt separat). Fail-closed: ein Bundle, das weder active noch overlap
   korrekt signiert, wird nie akzeptiert; ein fehlendes/ungültiges Build-Pin
   verhindert den Build bzw. den Start.

### 18.5 Grenzen

- Compile-time-Pinning schützt gegen Bundle-/API-Key-Übernahme, **nicht** gegen
  eine kompromittierte Build-Umgebung (der Build kann jeden Pin injizieren).
  Reproducible-Build-Provenance und die signierte Release-Kette bleiben die
  Gegenkontrolle.
- Ed25519 ist der Legacy-Trust-Pfad; die Post-Quantum-Hybrid-/Registry-Kette
  (Abschnitt 3) läuft unabhängig und bleibt für Hybride verpflichtend, sobald
  `GEDEFENSE_PQC_ROOT_KEYS` gesetzt ist.
- Kein HSM: der Offline-Release-Key liegt im Operator-Custody-Modell; Pin-Rotation
  ist ein Build-/Release-Schritt, kein Host-Kommando.
