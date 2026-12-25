# GeDefense Cryptography and Trust Anchors

## Übersicht

| Zweck | Verfahren | Schlüsselmaterial |
|---|---|---|
| Operator-Passwort | Argon2id, `m=65536 KiB`, `t=3`, `p=1` | zufälliger 128-Bit-Salt, 256-Bit-Ausgabe |
| Control → Rust-Core IPC | HMAC-SHA-512 (VGT4, Domäne `VGT-GEDEFENSE-IPC-V2`) | 32-Byte Core-IPC-Key |
| Persistente Betriebsdaten | AES-256-GCM + AAD; Unterkey-Ableitung **KMAC256** (v2-Envelope, SP 800-185), v1-HMAC nur Dual-Read im Fenster | 32-Byte Storage-Master-Key |
| Incident-Innenintegrität | **HMAC-SHA-512** (V2, Domäne `VGT-GEDEFENSE-INCIDENT-V2\0`, KMAC256-Subkey), V1-SHA-256 Dual-Read | XDR-Master-Key |
| Behavior-Innenintegrität | **HMAC-SHA-512** (V2, `VGT-GEDEFENSE-BEHAVIOR-V2`), V1-SHA-256 Dual-Read | aus XDR-Master-Key abgeleitet |
| Parser-Cells Wire-MAC | **VGT5 / HMAC-SHA-512** (Domäne `VGT-GEDEFENSE-CELL-MAC-V2\0`), Go↔Rust cross-language-vektorisiert | Zellen-Helper-Key |
| PermitV1-Signatur | **ML-DSA-87** (V2, Context `VGT-GEDEFENSE-PERMIT-V2`, signiertes `signature_scheme`) ; V1 Ed25519 Dual-Verify | lokales Permit-Schlüsselpaar (`*.permit.mldsa87`) |
| Permit-Store-HMAC | **HMAC-SHA-512** (`vgt-gedefense-permit-store-hmac-v2`) ; V1 SHA-256 Dual-Read | Permit-Store-Key |
| Review-Queue-HMAC | **HMAC-SHA-512** (`vgt-gedefense-review-queue-hmac-v2`) ; V1 SHA-256 Dual-Read | aus XDR-Master-Key/Store-Key |
| Settings-Import-Preview | **HMAC-SHA-512**-Token (`v2:`-Präfix, in-memory/single-use) | Preview-Key |
| Mitigation-State | **HMAC-SHA-512** (`signature_version` im signierten Record) ; V1 SHA-256 Dual-Read | State-Key/Subkey |
| Policy Snapshots | **ML-DSA-87** (V2, `VGT-GEDEFENSE-POLICY-SNAPSHOT-V2`) ; V1 Ed25519 Dual-Verify | lokales Policy-Schlüsselpaar (`*.mldsa87`) |
| Evidence-Ledger-Records | **ML-DSA-87** (V2, `VGT-GEDEFENSE-EVIDENCE-LEDGER-V2`) ; V1 Ed25519 Dual-Verify; Hashkette bleibt SHA-256 | Evidence-Key (`*.mldsa87`) |
| Forensics Exports | **ML-DSA-87** (V2, `VGT-GEDEFENSE-FORENSICS-V2`) ; V1 Ed25519 Dual-Verify | Forensics-Key (`*.forensics.mldsa87`) |
| Release-/Root-/Offline-Artefakte | Hybrid ML-DSA-87 + SLH-DSA-SHAKE-256s (V2-Domänen); Legacy Ed25519 nur im Dual-Verify-Fenster | 32-Byte ML-DSA-87-Seed + 128-Byte SLH-DSA-Key (offline, 0600) + gepinnte Public-Key-Registry |
| Witness-Checkpoint | Ed25519 (V1) — V2-Roadmap dokumentiert | Witness-Key |
| Boot-Baseline (local/TPM) | Ed25519 (V1) — V2-Roadmap dokumentiert; TPM-Attestierung unverändert | Policy-Key |
| Digests/Manifeste | SHA-256 (nicht schlüsselgebunden) | kein Schlüssel |

## Passwortspeicherung

Neue Installationen verwenden einen kanonischen Datensatz:

```text
v2$argon2id$v=19$m=65536,t=3,p=1$<salt>$<digest>
```

Das Klartextpasswort wird nicht gespeichert. Bestehende gültige PBKDF2-HMAC-SHA-256-Datensätze bleiben für die Migration lesbar und werden nach einer erfolgreichen Anmeldung atomar durch Argon2id ersetzt. Passwortdateien müssen reguläre Nicht-Symlink-Dateien mit Modus `0600` sein.

## AES-256-GCM für Betriebsdaten

Der Installer erzeugt einmalig:

```text
/etc/vgt/gedefense/secrets/storage-master.key
root:gedefense 0640, exakt 32 Zufallsbytes
```

Aus dem Master-Key wird für jeden Speicherzweck ein eigener 256-Bit-Schlüssel
abgeleitet. Neu ist die **KMAC256**-Ableitung (NIST SP 800-185) mit der Domäne
`VGT-GEDEFENSE-KDF-V2` und dem Envelope-Schema
`vgt-gedefense-aes256gcm-v2`; der Master-Key wird weiterhin nicht direkt als
GCM-Schlüssel für mehrere Domänen wiederverwendet. Bestehende v1-Envelopes
(HMAC-SHA-256-KDF) bleiben während des Migrationsfensters
(`GEDEFENSE_MAC_LEGACY_VERIFY`, Default an) lesbar; neu geschrieben wird
ausschließlich v2, und `Decrypt` dispatcht strikt nach Envelope-Schema
(kein Cross-Schema-Fallback). Der nächste reguläre Schreibvorgang migriert
einen Store, es gibt keinen Batch-Rewrite.

Die Additional Authenticated Data bindet jeden Datensatz an:

```text
Schema + Node-Name + Zweck + kanonischer Dateipfad + Sequenz
```

Ein Kopieren eines gültigen Ciphertexts in eine andere Datei, auf einen anderen Knoten, in eine andere Datendomäne oder auf eine andere Sequenz führt damit zu einem Authentifizierungsfehler. Jeder Schreibvorgang verwendet einen neuen kryptografischen Zufallsnonce.

Verschlüsselt werden insbesondere:

- Runtime-Einstellungen;
- signierte Policy-Snapshots;
- der lokale private Ed25519-Policy-Key;
- adaptive Behavior-Profile;
- Incident-Datensätze und Chain-Checkpoint.

Signaturen und HMAC-Ketten bleiben innerhalb der verschlüsselten Inhalte bestehen. Verschlüsselung schützt Vertraulichkeit und äußere Authentizität; Signaturen/MACs schützen zusätzlich die fachliche Vertrauenskette.

## Laufzeit-Signaturen (ML-DSA-87, V2, Dual-Verify)

Laufzeit-/High-Frequency-Artefakte werden seit v6.4.0 mit **ML-DSA-87**
(FIPS 204, Security Level 5) aus der Go-1.27-Stdlib signiert
(`control/pqc`, `control/pqc_signer.go`, `control/pqc_<site>.go`). Pro
Artefaktklasse ist eine eigene, versionierte Domäne als FIPS-204-Context
gepinnt; ein Artefakt einer Klasse verifiziert in keiner anderen:

| Artefakt | V2-Domäne/Context | Legacy (V1) |
|---|---|---|
| Policy-Snapshots | `VGT-GEDEFENSE-POLICY-SNAPSHOT-V2` | Ed25519, Dual-Verify |
| Evidence-Ledger-Records | `VGT-GEDEFENSE-EVIDENCE-LEDGER-V2` | Ed25519, Dual-Verify |
| Forensics-Exporte | `VGT-GEDEFENSE-FORENSICS-V2` | Ed25519, Dual-Verify |
| PermitV1 | `VGT-GEDEFENSE-PERMIT-V2` (signiertes `signature_scheme`) | Ed25519 (`scheme 0/1`), Dual-Verify |
| Witness-Checkpoint | — (Roadmap) | Ed25519 |
| Boot-Baseline (local/TPM) | — (Roadmap) | Ed25519 |

- **Key-Material:** pro Site ein 32-Byte-ML-DSA-87-Seed in einem
  `StorageCipher`-Envelope (Purpose `…-pqc-signing-key`, 0600) plus ein
  separater 2592-Byte-Public-Anchor (0644, regular, kein Symlink, gegen den Seed
  gepinnt). Dateien: `*.mldsa87` / `*.pub.mldsa87` bzw. `*.permit.mldsa87` /
  `*.forensics.mldsa87`. **Backups müssen die Anchors mitführen**, sonst sind
  V2-Artefakte nach einem Restore unverifizierbar (fail-closed).
- **Dual-Verify-Fenster:** `GEDEFENSE_PQC_LEGACY_VERIFY` (Default **an**).
  V2-Artefakt wird nie per Ed25519 akzeptiert; V1 nur im offenen Fenster; nach
  `=0` ist V1 fail-closed. Neue Artefakte werden ausschließlich V2 geschrieben,
  die Migration erfolgt beim nächsten legitimen Persist (kein Historie-Rewrite;
  Evidence rotiert in ein neues V2-Segment).
- **Invarianten unverändert:** Evidence-Hashkette, Head-Checkpoint (AEAD),
  Rotation/Crash-Recovery, Permit-„nie AUTHORIZED unsigniert“, Forensics-
  Anchor-Bindung, Fail-closed bei Korruption.

## MAC/KDF-Migration (KMAC256 / HMAC-SHA-512)

- **Storage-KDF:** KMAC256 (SP 800-185) wie oben, Envelope `…-aes256gcm-v2`.
- **Lokale MACs:** Behavior-Profil-MAC, Permit-Store-HMAC, Review-Queue-HMAC,
  Mitigation-State und Settings-Import-Preview sind auf **HMAC-SHA-512** mit
  versionierten V2-Domänen/Schemata und V1-Dual-Verify migriert
  (`GEDEFENSE_MAC_LEGACY_VERIFY`, Default an). Details:
  `docs/MAC-AND-KDF-MIGRATION.md`.
- **Deception-Canary:** HMAC-SHA-256 über einen KMAC256-abgeleiteten Master-Key mit
  V2-Domänen (`VGT-CANARY-CONTENT-V2`/`VGT-CANARY-TOKEN-V2`); die MACs sind
  ephemer, es gibt keinen persistierten Legacy-Prüfpfad — bewusst nicht migriert.
- **Cross-Language-Pfad:** Der Parser-Cells-Wire-MAC (Go-Control ↔
  `rust/gedefense-cell-helper`) läuft seit v6.4.0 unter `VGT5`/`VGT5R` mit
  HMAC-SHA-512 und der Domäne `VGT-GEDEFENSE-CELL-MAC-V2\0`; identische
  Testvektoren sind in beiden Implementierungen gepinnt
  (`docs/MAC-MIGRATION-GO-RUST.md`). Beide Seiten müssen gemeinsam ausgerollt
  werden (kein Dual-Accept, Mismatch fail-closed).
- **Incident-Log:** Records mit `mac_version=2` sind HMAC-SHA-512-verkettet
  (`VGT-GEDEFENSE-INCIDENT-V2\0`, KMAC256-Subkey `incident-v2`); V1-SHA-256-
  Records bleiben read-only im Fenster prüfbar (Mixed-Chain-Dispatch), neue
  Records sind strikt V2. **Offen (dokumentiert):** verbleibende SHA-256-Nutzung
  ist ausschließlich nicht schlüsselgebunden (Content-/Chain-/Manifest-Digests,
  Case-Fingerprints, Boot-Baseline-Digests).

## Core IPC (VGT4)

Request und Response verwenden getrennte Protokolltags (`VGT4`, `VGT4R`) und
einen vollständigen **HMAC-SHA-512**-Tag (64 Byte, 128 Hex-Zeichen). Die
MAC-Eingabe ist kanonisch und in beiden Implementierungen byte-identisch
(`control/coreipc_auth.go` mit Parser in `control/coreipc.go`,
`rust/gedefense-core/src/ipc/mac.rs`):

```text
MAC_input = "VGT-GEDEFENSE-IPC-V2\n" ||
            field[0] || 0x1f || field[1] || 0x1f || ... || field[n-1]
MAC       = HMAC-SHA-512(key, MAC_input)        (64 Byte, lowercase hex)

Request-Felder:  VGT4  | Unix-Zeitstempel | 128-Bit-Nonce | Kommando | Argumente…
Response-Felder: VGT4R | Nonce | Status ("OK"|"ERR") | base64url(Payload)
```

Die Domänen-Trennung bindet den IPC-Key an genau diesen Zweck: Ein mit demselben
Key berechneter VGT3-MAC (HMAC-SHA-256 ohne Domäne) kann eine VGT4-Antwort nie
authentifizieren. Der Parser prüft Reihenfolge, Tag, Nonce und MAC-Länge, bevor
er vergleicht, und vergleicht konstantzeitig (`hmac.Equal` /
`Mac::verify_slice`); es gibt **keinen SHA-256-Fallback**. Ein VGT3-Tag, eine
32-Byte-MAC oder eine falsche Hex-Länge werden verworfen. Gegenüber einem alten
Core meldet die Control Plane
`core IPC protocol mismatch: core speaks VGT3, control requires VGT4; upgrade
core+control together`; der neue Core protokolliert den umgekehrten Fall
(VGT3-Client) und schließt die Verbindung ohne Antwort (fail-closed).

Zeitfenster (max. 30 s alt, 5 s Vorlauf), 128-Bit-Nonce, begrenzter
Replay-Cache, `SO_PEERCRED`-Peerprüfung und PID-Startidentität sind gegenüber
VGT3 unverändert. Der 32-Byte-IPC-Key bleibt unverändert; nur Verfahren und
Domäne sind neu.

**Warum HMAC-SHA-512 und nicht KMAC256:** Der Rust-Core hat nur `hmac` und
`sha2` als gepinnte, auditierte Abhängigkeiten; eine SHA3/Keccak-Implementierung
müsste neu aufgenommen oder gevendort werden (Supply-Chain-Änderung). Der
Plan nennt HMAC-SHA-512 ausdrücklich als dependency-freie Hot-Path-Option. Auf
64-Bit-Hosts ist HMAC-SHA-512 zudem mindestens so schnell wie HMAC-SHA-256 und
liefert ein volles 512-Bit-Digest. Die Key-Domänen-Trennung über
`VGT-GEDEFENSE-IPC-V2\n` verhindert die Wiederverwendung des IPC-Keys in anderen
Protokollen.

## Root-/Offline-Artefakte (Hybrid-Dual-Signatur, V2)

Release-/Installer-Manifeste, TUF-Root-/Feed-Envelopes und GeoIP-Integritäts-
Sidecars werden zusätzlich zur Legacy-Ed25519-Signatur hybrid signiert:
**ML-DSA-87 (FIPS 204) UND SLH-DSA-SHAKE-256s (FIPS 205)** über dieselben
kanonischen Bytes. Beide Signaturen müssen gültig sein; es gibt keinen
„eines-von-zwei"-Erfolg und keinen stillen Algorithmus-Fallback.

- **Envelope:** `control/pqc.HybridEnvelope` (Version 1, Algorithmus 1), strikt
  geparst (feste Signaturlängen: ML-DSA-87 4627 Byte, SLH-DSA-256s 29792 Byte;
  unbekannte Version/Flags/Domäne, Reserved-Bytes, Trailing-Data und falsche
  Längen werden verworfen). Einbettung in JSON-Artefakten als kanonischer
  Wrapper `{"schema":"vgt-gedefense-pqc-root-envelope-v1","envelope_base64":"…"}`.
- **Domänen (gepinnt je Artefaktklasse):** `VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n`,
  `VGT-GEDEFENSE-TUF-ROOT-V2\n`, `VGT-GEDEFENSE-TUF-FEED-V2\n`,
  `VGT-GEDEFENSE-GEOIP-V2\n`. Die Domäne steht im Envelope und wird gegen den
  erwarteten Wert geprüft; ein Release-Envelope kann nie als TUF- oder
  GeoIP-Signatur wiederverwendet werden.
- **Schlüssel & Pinning:** Offline-Keypair = ML-DSA-87-Seed (32 Byte) +
  SLH-DSA-Public/Private (64/128 Byte). Die Control Plane verifiziert nur gegen
  eine gepinnte Public-Key-Registry (`GEDEFENSE_PQC_ROOT_KEYS`): strikte
  JSON-Datei, regulär, nicht gruppen-/welt-schreibbar, Key-ID = SHA-256 über
  Domänenlabel + ML-Public + SLH-Public, Zustände `active`/`overlap`/`retired`.
  `retired` wird nie akzeptiert; während einer Rotation sind `active`+`overlap`
  gleichzeitig gültig.
- **Legacy-Fenster:** `GEDEFENSE_PQC_LEGACY_VERIFY` (Default **an**) hält alte
  V1-Ed25519-Artefakte verifizierbar. Nach dem Schließen bleibt nur der
  Hybrid-Pfad; ein V2-Artefakt ohne Envelope wird immer verworfen (kein
  Ed25519-only-Downgrade). Ein vorhandener, aber ungültiger Envelope ist ein
  harter Fehler — niemals ein Grund, die Legacy-Prüfung zu versuchen.
- **Tooling:** `control/cmd/vgt-release-sign` (Go, Stdlib + `control/pqc`) für
  `keygen`/`sign`/`verify`; `scripts/release-tool.py` und
  `scripts/vgt_release_security.py` rufen dieses Werkzeug für hybride
  Signaturen per Subprocess-Argumentliste auf (keine Python-Eigenkrypto). Die
  Legacy-Ed25519-Pfade der Python-Tools bleiben byte-identisch, solange keine
  PQC-Schlüssel konfiguriert sind.
- **Grenzen:** SLH-DSA-Signierung ist offline (Sekundenbereich) und nicht für
  Hot-Path gedacht; HSM/TPM-Sealing der Offline-Keys ist nicht Teil dieses
  Stands. Feed-Einzelmanifest und Release-Index bleiben vorerst Ed25519 (siehe
  `docs/PQC-MIGRATION.md`).

## Domain Separation

Beispiele (V2 = aktueller Stand, V1 = Legacy-Dual-Verify):

```text
VGT-GEDEFENSE-IPC-V2\n
VGT-GEDEFENSE-KDF-V2\n
VGT-GEDEFENSE-AES256GCM-KEY-V1\0                (v1-Envelope, read-only)
VGT-GEDEFENSE-BEHAVIOR-V2\0
VGT-GEDEFENSE-PERMIT-STORE-HMAC-V2
VGT-GEDEFENSE-REVIEW-QUEUE-HMAC-V2
VGT-GEDEFENSE-SETTINGS-IMPORT-NONCE-V2
VGT-GEDEFENSE-MITIGATION-STATE-V2
VGT-GEDEFENSE-POLICY-SNAPSHOT-V2
VGT-GEDEFENSE-EVIDENCE-LEDGER-V2
VGT-GEDEFENSE-FORENSICS-V2
VGT-GEDEFENSE-PERMIT-V2
VGT-GEDEFENSE-WITNESS-CHECKPOINT-V2             (Roadmap)
VGT-GEDEFENSE-BOOT-BASELINE-V2                  (Roadmap)
VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n
VGT-GEDEFENSE-TUF-ROOT-V2\n
VGT-GEDEFENSE-TUF-FEED-V2\n
VGT-GEDEFENSE-GEOIP-V2\n
VGT-CANARY-CONTENT-V2 |
VGT-CANARY-TOKEN-V2 |
```

## Grenzen

Der Storage-Master-Key, TLS-Private-Key, Session-Key, Backend-Token und Core-IPC-Key müssen für unbeaufsichtigte Dienststarts lokal verfügbar sein. Sie werden daher durch Eigentümer-, Gruppen-, Modus-, Nicht-Symlink- und systemd-Sandboxregeln geschützt, nicht durch sich selbst verschlüsselt. Eine vollständige Kompromittierung des Host-Root-Kontexts kann diese Schlüssel und entschlüsselte Laufzeitdaten auslesen. Eine spätere stabile Version kann TPM-Sealing und einen externen monotonen Rollback-Anker ergänzen.

GeDefense verwendet für ML-DSA-87 (FIPS 204), KMAC256 (SP 800-185) und Argon2id
Standard-/Stdlib-Primitive beziehungsweise etablierte Implementierungen. Für
**SLH-DSA (FIPS 205)** existiert keine Go-Stdlib-Implementierung; deshalb wird
eine eigene, kompakte, ausschließlich auf `crypto/sha3` basierende
Referenzimplementierung verwendet, die **byte-exakt gegen NIST-ACVP-KAT-Vektoren**
getestet ist (KeyGen/SigGen/SigVer). Sie ist für seltene Offline-/Root-
Signaturen ausgelegt; Konstantzeit-/Zeroization-Härtung und Prehash-Nutzung sind
dokumentierte Grenzen (`control/pqc/slhdsa/doc.go`). AES-256-GCM, HMAC-SHA-512,
SHA-256 (nicht schlüsselgebundene Digests), Ed25519 (Legacy-Fenster) und
Argon2id bleiben mit domänenspezifischen Protokollbindungen im Einsatz.
