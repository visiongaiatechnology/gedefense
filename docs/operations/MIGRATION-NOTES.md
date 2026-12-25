# Migration Notes — GeDefense RC/Beta 4 to 1.0.0-beta.5

The one-click installer preserves structurally valid password records, TLS material, dashboard token, IPC key, policy state, incidents, behavior profiles and runtime settings.

During the first successful Beta 5 startup:

- a new storage master key is created under `/etc/vgt/gedefense/secrets/storage-master.key`;
- supported plaintext operational state is authenticated, encrypted with AES-256-GCM and atomically replaced;
- a valid legacy PBKDF2 password record remains usable and is migrated to Argon2id after the next successful login;
- existing TLS, public policy key and service identity material remain permission-protected and are not needlessly regenerated.

The new release is installed under:

```text
/opt/vgt/gedefense/releases/1.0.0-beta.5
```

The previous release and service definitions are retained until the new Rust core, target-kernel XDP path, control plane and HTTPS gateway pass activation checks. Any failure triggers rollback, including restoration of pre-migration state and secret files from the installer transaction backup.

The old `/opt/vgt/gedefense-observe` tree is not deleted automatically.

## Core-IPC VGT4 (GeDefense v6.4.0, AP 5 B1c)

Der authentifizierte Unix-Socket-Kanal zwischen `gedefense-control` und
`gedefense-core` spricht ab dieser Version **VGT4** mit HMAC-SHA-512 und der
Key-Domäne `VGT-GEDEFENSE-IPC-V2`. Betroffen ist ausschließlich das
Wire-Protokoll; der 32-Byte-Core-IPC-Key
(`/etc/vgt/gedefense/secrets/core-ipc.key`) bleibt unverändert und muss nicht
rotiert werden. Persistente Artefakte (Ledger, Policy, Settings) sind nicht
betroffen.

Regeln für das Upgrade:

- **Core und Control Plane immer gemeinsam aktualisieren und neu starten.**
  Gemischte Versionen werden nicht unterstützt.
- Ein **alter Core** (VGT3) weist VGT4-Anfragen ab und schließt die Verbindung
  ohne Antwort; die Control Plane meldet
  `core IPC protocol mismatch: core speaks VGT3, control requires VGT4; upgrade
  core+control together`. Es gibt keinen automatischen SHA-256-Fallback.
- Eine **alte Control Plane** (VGT3) wird vom neuen Core mit dem Journal-Hinweis
  `rejected IPC protocol mismatch: client speaks VGT3, core requires VGT4;
  upgrade core and control together` abgewiesen — ohne Kommandoausführung und
  ohne Antwort (fail-closed).
- Bis beide Dienste die neue Version sprechen, bleibt das Dashboard im
  Safe-Mode (`core_connected=false`, kein Enforce). Das ist erwartetes,
  fail-closed Verhalten und kein Datenverlust.
- Ablauf: Release auf beide Slots einspielen, dann Core und Control gemeinsam
  neu starten (`systemctl restart gedefense-core gedefense-control`) oder den
  dokumentierten Update-/Rollback-Pfad der Distribution verwenden.

Rollback auf 6.3.x:

- **Core und Control Plane wieder gemeinsam** auf die alten Binaries
  zurückschalten; eine gemischte Kombination funktioniert nicht.
- Kein Schlüssel-, Ledger- oder Settings-Rollback nötig: Die VGT4-Änderung ist
  nicht persistiert (MAC nur pro Request). Nach dem gemeinsamen Neustart
  authentifiziert wieder VGT3.
- Ein Wiederanlauf mit gemischten Versionen erzeugt nur die obigen
  Mismatch-Meldungen; er öffnet keine Verbindung und führt keine Kommandos aus.

## Root-of-Trust-Hybrid (AP 5 / B2b, v6.4.0)

Release-/Installer-Manifeste, TUF-Envelopes und GeoIP-Integritäts-Sidecars können
ab dieser Version zusätzlich hybrid signiert werden: ML-DSA-87 (FIPS 204) **und**
SLH-DSA-SHAKE-256s (FIPS 205) über dieselben kanonischen Bytes. Die Legacy-
Ed25519-Signatur bleibt während des Dual-Verify-Fensters parallel erhalten.

Voraussetzungen für den Hybrid-Betrieb (alle optional; ohne sie bleibt der
bisherige Ed25519-Pfad byte-identisch):

1. Offline-Root-Keypair erzeugen:
   `vgt-release-sign keygen --out-dir /pfad/root-keys --name gedefense-root`.
   Ergebnis: 32-Byte-ML-DSA-87-Seed (0600), 128-Byte-SLH-DSA-Key (0600), beide
   Public Keys (0644) und die Public-Key-Registry (`*.root-keys.json`, 0644).
   Die Registry ist **öffentlich** und wird auf die Zielhosts verteilt; die
   privaten Dateien bleiben offline.
2. Release-Manifest hybrid signieren (z. B. über `scripts/package-artifacts.sh`):
   - `GEDEFENSE_PQC_SIGN_TOOL=/opt/vgt/gedefense/bin/vgt-release-sign`
   - `GEDEFENSE_PQC_RELEASE_MLDSA87_SEED=/offline/gedefense-root.mldsa87.seed`
   - `GEDEFENSE_PQC_RELEASE_SLH_KEY=/offline/gedefense-root.slhdsa.sk`
   - `GEDEFENSE_PQC_ROOT_KEYS=/pfad/gedefense-root.root-keys.json`
   Die Python-Release-Toolchain ruft das Go-Werkzeug für Signatur/Verifikation
   per Subprocess auf; das Manifest trägt danach das Feld `pqc`, die Envelope-
   Schema-Version ist `vgt.gedefense.release.v2`.
3. Zielhosts (Control Plane) verifizieren ausschließlich gegen
   `GEDEFENSE_PQC_ROOT_KEYS`; fehlt die Registry, wird ein hybrid signiertes
   Artefakt **abgelehnt** (fail-closed), nie auf Ed25519 zurückgefallen.
4. TUF-Envelopes können optional ein `pqc`-Feld (Hybrid-Signatur über die
   kanonischen Signed-Bytes, `VGT-GEDEFENSE-TUF-ROOT-V2\n`) tragen; die
   2-von-3-Ed25519-Rollenschwelle bleibt unverändert.
   GeoIP: `<geoip.csv>.sig.pqc` mit dem Hybrid-Envelope über die Bytes des
   Integritäts-Sidecars (`VGT-GEDEFENSE-GEOIP-V2\n`).
5. Gültige Altartefakte bleiben über Ed25519 prüfbar, solange
   `GEDEFENSE_PQC_LEGACY_VERIFY` (Default **an**) nicht geschlossen wurde.
   Schließen: alle Hosts auf die hybride Version heben, Registry verteilen, dann
   `GEDEFENSE_PQC_LEGACY_VERIFY=0` setzen — ab dann werden V1-Artefakte ohne
   Hybrid-Envelope abgelehnt.
6. Rollback innerhalb des Fensters: alte Binaries **gemeinsam** starten und
   `GEDEFENSE_PQC_LEGACY_VERIFY` wieder öffnen; die Registry-Datei bleibt liegen.
   Bereits hybrid signierte Manifeste bleiben unabhängig davon gültig.
7. Kein Python-Eigenkrypto für ML-DSA/SLH-DSA: ohne das Go-Werkzeug bzw. die
   Schlüssel bricht die Hybrid-Signierung bewusst mit klarer Fehlermeldung ab;
   der Legacy-Pfad funktioniert unverändert.
8. Noch Legacy (dokumentiert in `docs/PQC-MIGRATION.md`): Feed-Einzelmanifeste
   und der signierte Release-Index (Installer-Index) sind in diesem Stand noch
   nicht hybrid; die hybride Manifest-Signatur und TUF/GeoIP-Verifikation sind
   die Root-of-Trust-Grenze.

## Laufzeit-PQC: Policy, Evidence, Forensics, PermitV1 (v6.4.0, AP 5 B2a–B2d)

Ab v6.4.0 schreibt die Control Plane **Policy-Snapshots, Evidence-Ledger-Records,
Forensics-Exporte und PermitV1** mit **ML-DSA-87** (V2-Format, eigene Domänen).
V1-Artefakte (Ed25519) bleiben nur im offenen Dual-Verify-Fenster
(`GEDEFENSE_PQC_LEGACY_VERIFY`, Default **an**) lesbar und werden beim nächsten
legitimen Schreiben/Flush migriert (kein Batch-Rewrite). PermitV1 trägt ein
signiertes `signature_scheme`; ein V1-Permit kann nicht zu V2 umetikettiert
werden.

Vor dem Upgrade:

1. Backup der verschlüsselten Stores (Policy/Ledger/Evidence/Cases/Permits) und
   des Storage-Master-Keys sowie der neuen Anchors `*.mldsa87`,
   `*.pub.mldsa87`, `*.permit.mldsa87`, `*.forensics.mldsa87`.
2. **Kein gemischter Betrieb:** ältere Binaries können V2-Artefakte nicht lesen
   (strikte Schema-/Versions-Parser) ⇒ Core und Control gemeinsam aktualisieren
   und neu starten.
3. Rollback auf 6.3.x nur mit den Pre-Upgrade-Backups der Stores/Anchors; V2-
   Evidence-Segmente sind für alte Binaries unlesbar (fail-closed), es gibt
   keinen Auto-Downgrade.
4. Dual-Verify-Fenster erst schließen, nachdem alle Stores einmal mit dem neuen
   Stand geschrieben wurden (sonst fail-closed). Evidence: vorher ein neues
   V2-Segment rotieren; V1-Historie bleibt unverändert und muss bis zum Ende
   der Aufbewahrung mit offenem Fenster prüfbar bleiben.

**Witness-Checkpoint und Boot-Baseline bleiben Ed25519**; V2-Formate und
exakte Folgeschritte sind in `docs/PQC-MIGRATION.md` /
`docs/PQC-MIGRATION-AP5D3.md` dokumentiert. TPM-Attestierung ist unverändert.

## MAC-/KDF-Migration (v6.4.0, AP 5 B2c)

- **Storage:** neue Envelopes `vgt-gedefense-aes256gcm-v2` mit KMAC256-KDF;
  v1-Envelopes bleiben im Fenster `GEDEFENSE_MAC_LEGACY_VERIFY` (Default **an**)
  lesbar und werden beim nächsten regulären Persist ersetzt (kein Batch-Rewrite).
- **Lokale MACs:** Behavior-Profil, Permit-Store, Review-Queue, Mitigation-State
  und Settings-Import-Preview schreiben HMAC-SHA-512-V2-Schemata; V1-SHA-256
  bleibt read-only im Fenster. Parser-Cells-MAC und Incident-Log-Hashkette sind
  noch SHA-256 (dokumentiert offen).
- **Fenster schließen:** erst nachdem alle Stores einmal geschrieben wurden;
  `GEDEFENSE_MAC_LEGACY_VERIFY=0` ⇒ V1 fail-closed. Kein Rollback auf 6.3.x
  ohne Store-Backups (V2-Schemata sind für alte Decoder unbekannt).
- **Incident-Log:** neue Records `mac_version=2` (HMAC-SHA-512), V1-Records bleiben
  bis zum Fensterschluss prüfbar (Mixed-Chain). Fenster erst schließen, wenn die
  V1-Historie nicht mehr benötigt wird bzw. archiviert ist — danach lehnt der
  Loader V1-Records fail-closed ab.
- **Parser-Cells (Go ↔ Rust):** Wire-Protokoll ist auf `VGT5`/`VGT5R` + HMAC-SHA-512
  umgestellt. **Control Plane und `gedefense-cell-helper` müssen gemeinsam
  aktualisiert werden**; gemischte Versionen werden fail-closed abgewiesen (kein
  Dual-Accept). Die exakten, byte-identischen Go↔Rust-Testvektoren stehen in
  `docs/MAC-MIGRATION-GO-RUST.md`.
- Details/Matrix: `docs/MAC-AND-KDF-MIGRATION.md`.

## Anwendungsdaten & Update-Pfad (v6.4.0, AP 6)

- **Updater-Bundles** sind separat versioniert und enthalten eigene signierte
  Release-Manifeste. Einspielen nur über den verifizierten A/B-Pfad
  (`docs/UPDATER.md`, `docs/UPDATER-UPLOAD.md`, `docs/UPDATER-WINDOW.md`).
- **Rollback:** `gedefense-updater --rollback` tauscht `current`/`previous`
  atomar; Kernel-Schutz bleibt über Link-Pins aktiv (`docs/LINK-PIN-HANDOFF.md`).
- **Kein gemischter Betrieb** zwischen VGT4-Core/Control (siehe oben); der
  Updater erzwingt die Manifest-/Slot-Prüfung, bevor ein Slot aktiv wird.
- **Update-Window:** nur mit verifiziertem, signiertem Manifest öffnen; nach
  grünem Health-Gate `finalize` (autorisiertes FIM-/Titan-Rebaseline), bei
  Rollback `window/close`. Das Fenster ist TTL-begrenzt und kann nicht dauerhaft
  offen bleiben.
