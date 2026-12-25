# PQC- und Hash-Migration (AP 5) — Architektur, Dual-Verify-Fenster, Rollback

**Stand:** 2026-12-03 (Nachtrag B2b)  
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` Abschnitt AP 5 (Track B), GeDefense Linux `6.3.2` / `v6.4.0`  
**Status:** B1b (PQC-Fundament `control/pqc`) und B1a (SLH-DSA-SHAKE-256s, `control/pqc/slhdsa`, NIST-ACVP-KAT) implementiert und getestet; **B2a** verdrahtet Policy-Snapshots, **B2b** verdrahtet **Evidence-Ledger** und **Forensics-Exporte** auf ML-DSA-87 mit Dual-Verify-Fenster. **B2b-Root** (Nachtrag) migriert die Root-/Offline-Artefakte: Release-/Installer-Manifest, TUF-Root/Feed-Envelope und GeoIP-Sidecar sind hybrid (ML-DSA-87 + SLH-DSA) signierbar/verifizierbar, inklusive Offline-Go-Werkzeug und Python-Subprocess-Anbindung (Abschnitt 4c). PermitV1, Witness-Checkpoints und Boot-Baseline bleiben technisch begründet zurückgestellt (Abschnitt 4b.5); Feed-Einzelmanifest und Release-Index bleiben Legacy (4c.4).

> Dieses Dokument trennt strikt zwischen **implementiert und getestet** (Abschnitte 4, 4a, 4b) sowie **geplant/offen** (Abschnitte 5–9). Es behauptet keine Produktions- oder FIPS-Zertifizierungsergebnisse, die nicht belegt sind.

---

## 1. Ziel und Scope

GeDefense verwendet heute zur Authentisierung von Artefakten, Ledger-Inhalten und IPC-Nachrichten `Ed25519` und `HMAC-SHA-256`. Beide Verfahren sind gegen einen kryptografisch relevanten Quantencomputer (Shor auf Signaturverfahren, Grover-reduzierte Sicherheitsmarge bei MACs) nicht zukunftssicher. AP 5 ersetzt sie durch eine zweistufige Hybrid-Architektur:

1. **Laufzeit/Hot-Path:** ML-DSA-87 (FIPS 204, Security Level 5) ersetzt Ed25519.
2. **Root-of-Trust/Offline-Artefakte:** Hybride Dual-Signatur aus ML-DSA-87 **und** SLH-DSA-SHAKE-256s (FIPS 205, Security Level 5). Beide Signaturen müssen gültig sein.
3. **MAC/KDF:** KMAC256 (NIST SP 800-185) ersetzt HMAC-SHA-256 für In-Process-KDF/MAC-Pfade.
4. **Cross-Language-IPC:** VGT3→VGT4-Protokollübergang mit HMAC-SHA-512 als pragmatischem Zwischenschritt (in Rust/Go ohne neue Abhängigkeiten verfügbar) bzw. KMAC256, sobald eine gepinnte SHA3-Implementierung im Rust-Core verfügbar ist.

**Scope dieses Stands (B1b):** neues, isoliertes Paket `control/pqc` mit Domänen, ML-DSA-87-Wrapper, KMAC256 und Hybrid-Envelope sowie `control/go.mod`-Bump auf `go 1.27`. Keine bestehende Produktionsdatei wird importiert oder verändert; die Verdrahtung erfolgt in B2.

---

## 2. Ist-Inventar (verifiziert am 2026-12-03)

### 2.1 Ed25519-Signaturen (nicht-test Produktionsdateien)

| Bereich | Dateien | Anmerkung |
|---|---|---|
| Release-/Installer-Manifeste | `control/release_manifest.go`, `scripts/vgt_release_security.py`, `scripts/release-tool.py`, `scripts/render-installer-header.py` | Python-Release-Toolchain ist stdlib-only (pure Python Ed25519); Domain: `VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n` |
| TUF-Root/Feed | `control/tuf_manifest.go`, `control/tuf_manifest_verify.go`, `control/feed_signing_verify.go`, `control/feeds.go`, `control/feeds_manifest.go`, `control/feeds_store.go`, `control/feed_tuf_manifest.go` | Ed25519 über kanonische TUF-/Feed-Bytes; TUF-Rollen-Signaturen in `tuf_manifest_verify.go` |
| GeoIP-Sidecars | `control/geoip.go`, `scripts/update-geoip-db.py` | Base64-Ed25519 über kanonische GeoIP-Manifestbytes (`geoip.csv.sig`) |
| Policy-Snapshots | `control/policy.go` | Ed25519-Policy-Signatur; privater Key AES-256-GCM-verschlüsselt |
| Evidence/Forensics | `control/evidence_ledger.go`, `control/evidence_ledger_crypto.go`, `control/evidence_ledger_query.go`, `control/forensics.go` | Ed25519-Ledger-/Export-Signaturen |
| Permits | `control/permit_types.go`, `control/permit_broker.go`, `control/permit_eval.go`, `control/permit_store_lifecycle.go` | Ed25519-Permit-/Evidence-Bindung |
| Witness-Checkpoints | `control/witness_checkpoint.go`, `control/witness_client.go`, `control/witness_export.go` | Domain: `VGT-GEDEFENSE-WITNESS-CHECKPOINT-V1\x00` |
| Boot-Trust | `control/boot_trust_local.go`, `control/boot_trust_tpm.go` | Ed25519-Operator-Key über lokale Boot-Baseline (TPM-Pfad zusätzlich) |
| Fabric/Konfiguration | `control/fabric_surface.go`, `control/config_validate.go`, `control/xdr.go` | Ed25519-Key-Material in Settings-/Fabric-Bündeln bzw. Validierung |

Hinweis: `gateway/` nutzt kein Ed25519 für Vertrauensanker; die dortige `HMAC-SHA-256`-Verwendung gehört zur Legacy-PBKDF2-Passwortmigration (`gateway/auth_kdf.go`, primär ist Argon2id) und zur Session-/Claim-Bindung (`gateway/sessions.go`). Sie ist **nicht** Teil der Signaturmigration, wird aber im HMAC-Inventar geführt.

### 2.2 HMAC-SHA-256 (nicht-test Produktionsdateien)

`control/behavior.go`, `control/coreipc.go`, `control/deception.go`, `control/fabric_surface.go`, `control/mitigation_restore.go`, `control/internal/parsercells/`, `control/permit_store_validate.go`, `control/rbac_auth.go`, `control/review_queue_store.go`, `control/runtime_settings_store.go`, `control/server_handlers_middleware.go`, `control/storage_crypto.go`, `control/tuf_epoch.go`, `control/xdr_log.go`; Rust-Core: `rust/gedefense-core/src/main.rs` u. a. (VGT3-IPC-MAC). Domänen: u. a. `VGT-GEDEFENSE-KDF-V1\x00`, `VGT-GEDEFENSE-AES256GCM-KEY-V1\x00`, `VGT-GEDEFENSE-INCIDENT-V2\x00`.

### 2.3 IPC-Protokoll

`control/coreipc.go` (Tags `VGT3`/`VGT3R`, HMAC-SHA-256, 32-Byte Core-IPC-Key) und die Verifikation im Rust-Core (`rust/gedefense-core/src/main.rs`). Ziel: `VGT4` mit ML-DSA-87- bzw. HMAC-SHA-512-Übergang.

### 2.4 Doku-/Tooling-Referenzen

`docs/security/CRYPTOGRAPHY.md` (Verfahrensübersicht, Domänenbeispiele), `docs/security/RELEASE-KEYS.md`, `scripts/release-tool.py`, `scripts/vgt_release_security.py`, `scripts/package-artifacts.sh`.

---

## 3. Zielarchitektur

### 3.1 Verfahren und Einsatzorte

| Einsatzort | Häufigkeit/Vertrauen | Zielverfahren | Begründung |
|---|---|---|---|
| Evidence-Ledger, Incident-Chain, Policy-Snapshots, Permits, Witness | hoch (Laufzeit) | ML-DSA-87 | FIPS 204, Security Level 5, ~4,6 KB Signatur, µs–ms |
| Forensics-Exporte | mittel | ML-DSA-87 | Laufzeitpfad, Ed25519-kompatibel ablösbar |
| Release-/Installer-Manifeste, TUF-Root/Feed, GeoIP-Sidecars | selten, Offline/Root-of-Trust | **ML-DSA-87 + SLH-DSA-SHAKE-256s** | unterschiedliche Härteannahmen; Dual-Verifikation |
| KDF/MAC (Subkeys, Incident-MAC, AES-GCM-Unterkeys) | hoch | KMAC256 | SP 800-185, Domain-Separation (`S`), kein Length-Extension |
| Core-IPC (`VGT4`) | sehr hoch (Hot Path) | HMAC-SHA-512 (Brücke) bzw. KMAC256 | HMAC-SHA-512 in Go/Rust ohne neue Deps; KMAC bei gepinnter SHA3-Implementierung |
| Operator-Passwort | Login | Argon2id (unverändert) | kein PQC-Bedarf |

Grundsatz: **keine Eigenimplementierung kryptografischer Primitive.** ML-DSA-87 und cSHAKE256 stammen aus der Go-Standardbibliothek (`crypto/mldsa`, `crypto/sha3`); SLH-DSA wird als separates, geprüftes Paket ergänzt (`control/pqc/slhdsa`, B1a) und über eine kleine Verifier-Schnittstelle in den Hybrid-Envelope injiziert.

### 3.2 Versionierte V2-Domänen (`control/pqc/domains.go`)

Alle Domänen sind öffentliche Protokoll-Metadaten (keine Secrets), enden auf genau ein `\n` und bleiben unter dem FIPS-204-Context-Limit von 255 Byte:

| Konstante | V2-Kontext | Legacy-V1-Gegenstück |
|---|---|---|
| `DomainReleaseManifest` | `VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n` | `VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n` (Ed25519) |
| `DomainTUFRoot` | `VGT-GEDEFENSE-TUF-ROOT-V2\n` | Ed25519-TUF-Root-Rollen (kein eigener V1-String) |
| `DomainTUFFeed` | `VGT-GEDEFENSE-TUF-FEED-V2\n` | Ed25519-Feed-Signierung (`feed_signing_verify.go`, `tuf_manifest_verify.go`) |
| `DomainGeoIP` | `VGT-GEDEFENSE-GEOIP-V2\n` | Ed25519 über kanonische GeoIP-Bytes |
| `DomainPolicySnapshot` | `VGT-GEDEFENSE-POLICY-SNAPSHOT-V2\n` | Ed25519-Policy-Signatur |
| `DomainEvidenceLedger` | `VGT-GEDEFENSE-EVIDENCE-LEDGER-V2\n` | `VGT-GEDEFENSE-EVIDENCE-V1` |
| `DomainForensics` | `VGT-GEDEFENSE-FORENSICS-V2\n` | `VGT-GEDEFENSE-FORENSICS-V1` |
| `DomainPermitLedger` | `VGT-GEDEFENSE-PERMIT-LEDGER-V2\n` | `VGT-GEDEFENSE-PERMIT-V1`, `...-PERMIT-STORE-HMAC-V1` |
| `DomainWitnessCheckpoint` | `VGT-GEDEFENSE-WITNESS-CHECKPOINT-V2\n` | `VGT-GEDEFENSE-WITNESS-CHECKPOINT-V1\x00` |
| `DomainBootBaseline` | `VGT-GEDEFENSE-BOOT-BASELINE-V2\n` | Schema `vgt-gedefense-boot-baseline-v1` (Ed25519) |
| `DomainIncidentChain` | `VGT-GEDEFENSE-INCIDENT-CHAIN-V2\n` | `VGT-GEDEFENSE-INCIDENT-V2\x00` (HMAC-Kette) |
| `DomainKDF` | `VGT-GEDEFENSE-KDF-V2\n` | `VGT-GEDEFENSE-KDF-V1\x00` |
| `DomainIPC` | `VGT-GEDEFENSE-IPC-VGT4\n` | Wire-Tags `VGT3`/`VGT3R` |

Regeln: `ValidateDomain` erzwingt Syntax (nichtleer, ≤255 Byte, druckbares ASCII, genau ein abschließendes `\n`); `IsV2Domain`/`V2Domains` sind eine **geschlossene, reviewte Menge**. Neue Zwecke benötigen bewusst einen Codewechsel (kein stilles Erzeugen neuer Vertrauensdomänen). V1-Kontexte werden von den V2-Funktionen nicht akzeptiert.

### 3.3 Schlüsseldomänen und Rotation

- **Root-/Offline-Schlüssel** (Release, TUF, Feed, GeoIP): je Zweck ein eigenes ML-DSA-87-Schlüsselpaar (Seed 32 Byte, Public Key 2592 Byte) und ein SLH-DSA-SHAKE-256s-Schlüsselpaar (Public Key 64 Byte, Signatur 29.792 Byte). Private Schlüssel nur offline; Envelope trägt optionale, opake Key-IDs (≤64 Byte) für Rotation und Audit.
- **Runtime-Schlüssel** (Evidence, Forensics, Policy, Permits, Witness, Boot-Baseline, Incident): ML-DSA-87, per Zweck getrennt; privater Schlüssel wie bisher AES-256-GCM-verschlüsselt (StorageCipher) bzw. dateibasiert mit Root-Only-Rechten.
- **KDF-Schlüssel:** Storage-Master-Key bleibt 32 Byte; Unterkeys künftig `KMAC256(master, custom=DomainKDF, data=Zweck-Label, L=32)` statt HMAC-SHA-256.
- **Rotation:** Key-IDs im Envelope; öffentliche Schlüssellisten mit Gültigkeitsfenster; alte Public Keys bleiben bis Ende des Dual-Verify-Fensters verifizierbar. Keine stille Vertrauensfortschreibung unbekannter Key-IDs.

### 3.4 Hybrid-Dual-Signatur-Envelope (`control/pqc/hybrid.go`)

Kanonisches Binärformat (Version 1, alle Längen big-endian, keine Polsterung):

```text
magic 8 Byte "VGTPQCHB" | version u16 (1) | algorithm u16 (1 = ML-DSA-87 + SLH-DSA-SHAKE-256s)
| flags u8 (Bit 0: beide Key-IDs vorhanden) | reserved u8 (0)
| domainLen u16 | mlKeyIDLen u16 | slhKeyIDLen u16 | mlSigLen u16 | slhSigLen u16
| domain (1..255) | ML-Key-ID (0 oder 1..64) | SLH-Key-ID (0 oder 1..64)
| ML-DSA-87-Signatur (fix 4.627) | SLH-DSA-Signatur (fix 29.792)
```

- **Strikt:** unbekannte Version/Algorithmus/Flags, Reserved ≠ 0, falsche/abgeschnittene Längen, überlange Eingaben (> `MaxHybridEnvelopeSize`), nicht-reviewte Domänen und Trailing-Bytes werden **vor** jeder Kryptoprüfung abgelehnt.
- **Beide Pflicht:** Verifikation prüft ML-DSA-87 (nativ, FIPS-204-Context = Envelope-Domäne) **und** SLH-DSA (injizierte `SLHDSAVerifier`-Schnittstelle: `Verify(publicKey, message, signature []byte) bool; PublicKeySize() int`). Keine Teil-Erfolge, kein „eine von zwei"-Pfad.
- **Kanonische Nachricht:** Die SLH-DSA-Seite signiert `CanonicalHybridMessage(domain, message)` = Domänenbytes + Artefaktbytes. Der Verifier erhält exakt diese Bytes. Sobald das echte SLH-DSA-Paket den FIPS-205-Context-Parameter anbietet, kann eine Envelope-Version 2 die Domäne in den Context verschieben (Version ist im Format gebunden).
- **Trust-Pinning:** `VerifyHybridEnvelope` verlangt die erwartete Domäne vom Aufrufer; ein Envelope für einen anderen Zweck wird abgelehnt (kein Replay über Zweckgrenzen).
- **Nicht-Test-Charakter:** Die SLH-DSA-Verifikation ist in diesem Stand über eine Fake-Injektion getestet; die echte FIPS-205-Implementierung liefert B1a (`control/pqc/slhdsa`) und wird in B2 verdrahtet.

### 3.5 KMAC256 (`control/pqc/kmac.go`)

Implementiert exakt NIST SP 800-185 Abschnitt 4:

```text
KMAC256(K, X, L, S)     = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)
KMAC256XOF(K, X, L, S)  = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(0), L, "KMAC", S)
```

- cSHAKE256 aus `crypto/sha3.NewCSHAKE256`, Rate 136 Byte; `encode_string`, `bytepad`, `left_encode`, `right_encode` sind als interne, getestete Hilfsfunktionen umgesetzt.
- Harte Bounds: Ausgabe 1…64 KiB, Key ≤1 KiB (leerer Key nur für SP-800-185-Edge-Case-Tests, **nicht** für Produktion), Customization ≤1 KiB.
- `DeriveKey(masterKey, domain, label, outLen)` als sichere KDF-Fassade: nur reviewte V2-Domänen, Master-Key ≥32 Byte.
- Temporäre Key-Buffer (`bytepad(encode_string(K))`) werden nach dem Absorbieren genullt.

---

## 4. Bereits implementiert und getestet (B1b)

| Datei | Inhalt |
|---|---|
| `control/pqc/domains.go` | 13 V2-Domänenkonstanten, `DomainMaxLen`, `ValidateDomain`, `IsV2Domain`, `V2Domains` |
| `control/pqc/mldsa87.go` | ML-DSA-87-Wrapper: `GenerateKey`, `Sign`/`SignDeterministic`, `Verify`, Seed-only-`PrivateKey`, strikte Encode/Decode-Längen (32/2592/4627), `Zeroize`, Thread-Safety |
| `control/pqc/kmac.go` | `KMAC256`, `KMAC256XOF`, `DeriveKey`, SP-800-185-Encoder, Bounds |
| `control/pqc/hybrid.go` | strikter Dual-Signatur-Envelope (Version/Algorithmus/Flags/Key-IDs), `SLHDSAVerifier`, `VerifyHybridEnvelope`/`VerifyHybrid`, `CanonicalHybridMessage` |
| `control/pqc/*_test.go` | KATs, Domain-Trennung, Tamper, strikte Längen, Zeroize, Hybrid-Reject-Matrix |
| `control/go.mod` | `go 1.24` → `go 1.27` (Toolchain bleibt `go1.27.4`) |

Test-Nachweise (lokal, WSL Ubuntu 24.04, Go-Toolchain 1.27.4):

- `go build ./...` im Modul `control`: **Exit 0** (Stand der B1b-Prüfung; parallele Agenten ändern zeitgleich andere Dateien, siehe Hinweis unten)
- `go vet ./...`: **Exit 0**
- `go test ./pqc/...`: Paket `control/pqc` **Exit 0**. Das Unterpaket `control/pqc/slhdsa` (B1a) wird parallel von einem anderen Agenten entwickelt; sein Teststatus ist nicht Teil des B1b-Nachweises und kann sich unabhängig ändern.
- KMAC-KATs: drei offizielle NIST-SP-800-185-KMAC256-Beispiele (L=512) plus drei offizielle KMACXOF256-Beispiele (L=512) exakt reproduziert; 32-Byte-Tag- und Empty-Key-Werte zusätzlich gegen eine unabhängige Python-Referenz (Keccak-f[1600] validiert gegen FIPS-202-SHA3/SHAKE-KATs) geprüft. Quellen und Einschränkungen sind im Testkopf von `control/pqc/kmac_test.go` dokumentiert.
- ML-DSA-87: Größen gegen `crypto/mldsa` gepinnt, Sign/Verify-Roundtrip, Domain-Trennung, 1-Bit-Tamper auf Message/Signatur/Public Key, strikte Seed-/Public-Key-Längen, Zeroize-Semantik, deterministische Signatur reproduzierbar.
- Hybrid: `marshal(parse(x)) == x`, beide Signaturen Pflicht (je eine ungültig ⇒ Fehler), Manipulation von Version/Algorithmus/Flags/Reserved/Längen/Trailing/unknown Domain ⇒ Fehler, Key-ID-Konsistenz, öffentliche Schlüsselgröße aus der Verifier-Schnittstelle.

> **Nicht** getestet (bewusst, da B2 nicht Teil dieses Stands): Einbindung in Produktionspfade, Cross-Language-Interoperabilität Go↔Python↔Rust, echte SLH-DSA-Verifikation, FIPS-140-3-Modulbetrieb, ACVP-Zertifizierungsvektoren, Performance auf Zielhardware, Real-Host-Rollout.

---

## 4a. B2a — Runtime-Verdrahtung (Policy-Snapshot, ML-DSA-87)

Stand 2026-12-03. Scope dieses Schritts: gemeinsame Laufzeit-Signatur-Fassade,
Dual-Verify-Fenster und die erste Runtime-Site (Policy-Snapshots). Weitere Sites
wurden bewusst nicht halb verdrahtet (Abschnitt 4a.5).

### 4a.1 Neue/geänderte Dateien

| Datei | Inhalt |
|---|---|
| `control/pqc_signer.go` | `runtimePQCSigner`: lädt/erzeugt das ML-DSA-87-Schlüsselmaterial (32-Byte-Seed) im bestehenden `StorageCipher`-Envelope, hält den 2592-Byte-Public-Key als separates Anchor-File (0644, regular, kein Symlink, gegen den Seed geprüft), `sign`/`verify` mit gepinnter V2-Domäne, `key_id` = gekürzter SHA-256 des Public Keys, `pqcLegacyVerifyEnabled()` für das Fenster (`GEDEFENSE_PQC_LEGACY_VERIFY`, Default aktiv). |
| `control/pqc_policy.go` | Dual-Verify-Dispatch und V2-Writer für Policy-Dokumente (`signPolicyDocument`, `verifyPolicyDocument`). |
| `control/policy.go` | `PolicyDocument` trägt die V2-Felder `schema`, `algorithm`, `key_id`, `created_at` (omitempty, V1-JSON bleibt byteidentisch); `PolicyStore` erhält den ML-DSA-87-Signer; `Load`/`loadLastKnownGoodLocked` dispatchen nach Schema; `Persist` schreibt ausschließlich V2. |
| `control/pqc_policy_test.go` | Tests für Fassade, Dual-Verify, Downgrade-Matrix, Cross-Domain-Reject, verschlüsselte Key-Persistenz. |

### 4a.2 Wire-Format des Policy-Dokuments

```text
V1 (Legacy, verify-only):  {"envelope":{…}, "signature":"<base64url Ed25519>"}
V2 (neu, default):         {"envelope":{…}, "signature":"<base64url ML-DSA-87>",
                            "schema":2, "algorithm":"ml-dsa-87",
                            "key_id":"<16 hex>", "created_at":"<RFC3339>"}
```

Die signierten Bytes bleiben exakt `canonicalPolicy(envelope)`. Der
Anti-Rollback-Generation-Floor, `last-known-good`, Verschlüsselungs-AAD und alle
bestehenden Envelope-Regeln sind unverändert; nur das Signaturverfahren (FIPS-204-
Context `VGT-GEDEFENSE-POLICY-SNAPSHOT-V2`) ist neu. `Load` schreibt ein
verifiziertes V1-Dokument **nicht** in V2 um (kein Read-Rewrite des Trust
Anchors); die Re-Signierung erfolgt ausschließlich beim nächsten legitimen
`Persist`.

### 4a.3 Dual-Verify-, Downgrade- und Fail-closed-Regeln

- V1 (Schema 0/1) wird nur bei aktivem Fenster akzeptiert; nach
  `GEDEFENSE_PQC_LEGACY_VERIFY=0` wird es fail-closed abgelehnt (`Verified=false`,
  `Load`-Fehler bei `RequireSigned`).
- V2 verlangt `algorithm == "ml-dsa-87"`, den **aktiven** `key_id`, einen
  nicht-leeren `created_at` und eine exakt 4627 Byte lange, base64url-kodierte
  ML-DSA-87-Signatur über den kanonischen Payload mit gepinnter Domäne.
- Unbekanntes Schema, fremder Algorithmus, fremde Key-ID, Cross-Domain-Signatur,
  manipulierte Envelope oder abgeschnittene Signatur ⇒ Fehler, kein Fallback auf
  Ed25519 und kein „eine von zwei“-Erfolg.
- Die Legacy-Verifikation wird durch das Env-Flag gesteuert, nicht durch das
  Artefakt: ein V2-Artefakt kann sich nicht selbst in den Legacy-Pfad
  herabstufen.

### 4a.4 Tests (lokal, WSL Ubuntu 24.04, Go 1.27.4)

| Testgruppe | Nachweis |
|---|---|
| `TestPQCRuntimeSignerLifecycle` | Seed wird nie im Klartext persistiert (Storage-Envelope), Public-Key-Anchor wird gepinnt, Reload liefert identische Key-ID und akzeptiert alte Signatur, andere FIPS-204-Domäne lehnt ab |
| `TestPQCRuntimeSignerFailsClosed` | getauschter Public-Key-Anchor und korruptes Seed-Chiffrat ⇒ Fehler, kein Auto-Neuerzeugen |
| `TestPolicyV2WriteAndReload` | neuer `Persist` erzeugt striktes V2-Dokument; neustartender Store verifiziert es ohne Legacy-Pfad; Status-Signer `ml-dsa-87:<key id>` |
| `TestPolicyLegacyV1DualVerify` | V1-Dokument im Fenster akzeptiert (`ed25519:`-Label), nach Fensterschluss fail-closed abgelehnt, V2 bleibt bei geschlossenem Fenster gültig |
| `TestPolicyDowngradeIsRejected` | 9-Fälle-Matrix (unknown schema, mixed/missing algorithm, fremde Key-ID, fehlende Zeit, abgeschnittene Signatur, PQ-Signatur unter Legacy-Schema, manipulierte Envelope …) |
| `TestPolicyCrossDomainSignatureIsRejected` | gültige ML-DSA-87-Signatur der Forensics-Domäne wird als Policy-Signatur abgelehnt; dieselbe Payload mit Policy-Domäne wird akzeptiert |
| `TestPolicyKeyStorePathsAreEncrypted` | `.mldsa87`-Seed-Datei enthält kein Klartext-Seed und ist ein Storage-Envelope; Public-Key-Datei ist der 2592-Byte-Anchor |

Ausgeführte Nachweise: `go build ./...` Exit 0; `go vet .` Exit 0;
`go test -run 'TestPQC|TestPolicyV2|TestPolicyLegacy|TestPolicyDowngrade|TestPolicyCrossDomain|TestPolicyKeyStore' .` Exit 0;
bestehende Regressionstests `-run 'Policy'`, `-run 'Forensics'`,
`-run 'ReleaseController|StartupWithTampered|QuarantinedPolicy|OperatorRecovery|EmergencyStop'`
Exit 0 (kein Regressionsbruch durch die Schema-Umstellung). Ein vollständiges
`go test ./...` bleibt Lead-Gate.

### 4a.5 Site-Status (ehrlich)

| Site | Status B2a | Begründung / nächster Schritt |
|---|---|---|
| Policy-Snapshots (`control/policy.go`) | **implementiert + getestet** | V2-Write, V1-Dual-Verify, Downgrade-Reject |
| Evidence-Ledger (`evidence_ledger_crypto.go`) | **zurückgestellt** | Die Signatur-/Key-Felder des Ledgers (`publicKey`, `privateKey`, `publicPath`) liegen in `control/evidence_ledger.go`, das in diesem Task nicht im Write-Scope ist; ein Eingriff nur in der Crypto-Datei wäre halb verdrahtet. Nächster Schritt: Ledger-Struct + Constructor im selben Change erweitern, V2-Record-Schema mit `prev_hash`-Kette, keine Umschreibung der Alt-Historie. |
| Forensics-Exporte (`forensics.go`) | **zurückgestellt** | Die vorhandenen Integrationstests (`forensics_test.go`, nicht im Scope) verifizieren Exporte zwingend mit dem Ed25519-Policy-Key; eine V2-only-Ausgabe würde sie brechen, ein Hybrid-Doc widerspräche „neue Artefakte strikt ML-DSA-87“. Nächster Schritt: Test-/CLI-Vertrag gemeinsam mit der Site umstellen (ML-DSA-`--public-key` 2592 Byte). |
| PermitV1-Ledger / Broker | **zurückgestellt** | Signaturen werden u. a. in `permit_eval.go` (nicht im Scope) konsumiert; Key-Plumbing über mehrere Dateien. |
| Witness-Checkpoints | **zurückgestellt** | Public-Key-Plumbing in `witness_client.go`/`witness_export.go`/`witness_settings.go` (nicht im Scope); Checkpoint-Format wird extern exportiert. |
| Boot-Baseline local/TPM | **zurückgestellt** | Aufrufer/Provisionierung in `main_wire.go`/Startup-Modulen (nicht im Scope); TPM-Pfad braucht separate Attestierungs-Review. |
| Release/TUF/Feed/GeoIP (Root/Offline) | **zurückgestellt** | B2b: Hybrid-Dual-Signatur (ML-DSA-87 + SLH-DSA) plus Python-Release-Toolchain-Strategie (Abschnitt 8.2); SLH-DSA-Paket ist ab B1a verfügbar. |
| Settings-Export (`SignBytes`/`TrustedPublicKey`) | **unverändert Ed25519** | Consumer (`fabric_surface.go`/`fabric_surface_api.go`) sind nicht im Scope; eine Umstellung ohne die dortige Verify-Seite wäre ein Bruch. Bleibt im Dual-Verify-Fenster V1. |

### 4a.6 Schlüsselmaterial, Rotation, Grenzen

- Policy-PQC-Key: `control/pqc/DomainPolicySnapshot`; Dateien
  `<SigningKeyFile>.mldsa87` (Seed, Storage-Envelope, 0600) und
  `<PublicKeyFile>.mldsa87` (Anchor, 0644). Im explizit konfigurierten
  No-Storage-Modus (kein `StorageKeyFile`) wird der Seed wie der bisherige
  Ed25519-Key als 0600-Datei im Klartext gehalten — gleiche Schutzklasse wie der
  Bestand, kein neues Klartext-Risiko.
- **Rotation in B2a nicht automatisiert:** Der Verifier pinnt die aktive Key-ID;
  ein manueller Schlüsseltausch macht alte V2-Dokumente unverifizierbar und
  erzwingt eine explizite Neusignierung (fail-closed statt stillem Vertrauen).
  Eine Key-Registry mit Gültigkeitsfenstern (mehrere Public Keys für die Dauer des
  Fensters) bleibt B2b.
- **Keine automatische Historie-Re-Signierung** (Evidence) und kein Read-Rewrite
  von V1-Policy-Dokumenten.

---

## 4b. B2b — Evidence-Ledger und Forensics auf ML-DSA-87

Stand 2026-12-03. Scope: Evidence-Ledger-Records und Forensics-Exporte,
Dual-Verify/Downgrade-Reject, keine Verhaltensänderung an Kette, Rotation,
Crash-Recovery oder Fail-closed-Semantik. PermitV1, Witness und Boot-Baseline
wurden nach Prüfung ihres Key-/Callback-Plumbings zurückgestellt (Abschnitt 4b.5).

### 4b.1 Evidence-Ledger (implementiert + getestet)

- **Kette unverändert:** Record-Hash bleibt `SHA-256(evidenceDomain || kanonischer
  Payload)`, `prev_hash` verlinkt unverändert, `.head`-Checkpoint behält sein
  AEAD-Format (er trug nie eine Signatur — es gibt dort nichts zu migrieren).
- **Record-Signatur:**
  - V1 (Legacy, read-only): `version = 1`, `signature = base64url Ed25519(record digest)`.
  - V2 (neu, default): `version = 2`, `signature = base64url ML-DSA-87(record digest)`
    mit FIPS-204-Context `VGT-GEDEFENSE-EVIDENCE-LEDGER-V2`.
- **Kein Auto-Rewrite:** Alte V1-Zeilen bleiben byteidentisch; die nächste
  Rotation startet eine frische V2-Kette. Ein gemischter V1/V2-Bestand bleibt
  verifizierbar (V1 nur bei offenem Fenster).
- **Key-Material:** ML-DSA-87-Paar neben dem Ed25519-Key
  (`<evidence-key>.mldsa87` Seed im `StorageCipher`-Envelope, 0600;
  `<evidence-key>.pub.mldsa87` 2592-B-Anchor, 0644). Der 32-B-Ed25519-Key bleibt
  für V1-Verifikation; beide Anchors werden beim Start gegengeprüft. Die
  internal verification helpers (`verifyEvidenceRecord`,
  `recoverUnsealedEvidenceTail`) behalten ihre Signatur (Dateien außerhalb des
  Write-Scopes) und transportieren den Verifier als opaken Wert
  `legacy(32) || ML-DSA-87(2592)`; die Record-Version wählt das Verfahren.
- **Crash-/Rotation-Semantik:** unverändert; die Recovery eines unsealed Tail
  funktioniert auch für V2-Records (Record-Verifikation dispatcht; Checkpoint
  bleibt AEAD). Full-/Tail-/Incremental-Verify und Wasserzeichen unverändert.
- **Performance:** V2-Records sind ~6,2 KB groß (Signatur 4627 B base64) statt
  ~0,2 KB; Append kostet eine ML-DSA-87-Signatur (~1 ms), die Tail-Verifikation
  beim Start prüft weiterhin `evidenceRecentLimit` Records, jetzt mit ML-DSA-87
  (~1 ms/Record → Größenordnung Sekunden bei vollem Fenster). Bewusster
  Trade-off; Bounded-Verify bleibt unverändert begrenzt. Messung auf Zielhardware
  bleibt offen.
- **Grenze:** Der 2592-B-Anchor ist pro Ledger gepinnt; eine Key-Rotation macht
  alte V2-Records unverifizierbar (fail-closed) und erfordert ein neues
  Segment/Archiv des alten Anchors. Eine Public-Key-Registry ist B2c.

### 4b.2 Forensics (implementiert + getestet)

- **Wire-Format additiv:** V1-Dokumente bleiben unverändert (nur
  `envelope`/`signer`/`public_key`/`signature`). V2 ergänzt
  `schema=2`, `algorithm="ml-dsa-87"`, `key_id`, `created_at`,
  `pqc_public_key` (base64url 2592 B). Signierte Bytes bleiben
  `forensicsPayload(envelope)`; die FIPS-204-Domäne
  `VGT-GEDEFENSE-FORENSICS-V2` steckt im ML-DSA-Context.
- **Verifikation nach Schema:** V2 nur gegen 2592-B-ML-DSA-87-Anchor (eingebetteter
  Key muss exakt dem gepinnten Anchor entsprechen, Key-ID geprüft), V1 nur
  Ed25519 bei offenem Fenster. `VerifyForensicsFile` akzeptiert beide
  Anchor-Größen; ein 32-B-Anchor zu einem V2-Dokument liefert eine klare
  Fehlermeldung statt eines stillen Downgrades.
- **Keys:** eigenes ML-DSA-87-Paar aus den Policy-Key-Pfaden abgeleitet
  (`<policy-key>.forensics.mldsa87`, `<policy-pub>.forensics.mldsa87`), gleiche
  StorageCipher-Schutzklasse, kein manuelles Provisionieren nötig.
- `schema`/`algorithm`/`created_at` sind Metadaten und nicht Teil der signierten
  Bytes (wie der bisherige `signer`-Label); sicherheitsentscheidend sind
  Schema-Dispatch, eingebetteter Anchor, Key-ID und die ML-DSA-Signatur.

### 4b.3 Tests (lokal, WSL Ubuntu 24.04, Go 1.27.4)

| Testgruppe | Nachweis |
|---|---|
| `TestEvidenceV2RecordAndReload` | neue Records sind V2/ML-DSA-87, 4627-B-Signatur on-disk, Reload/Verify/Append über Generationen |
| `TestEvidenceLegacyV1ReadOnlyDualVerify` | V1-Record im Fenster akzeptiert, Datei byteidentisch (kein Rewrite), Fenster zu ⇒ fail-closed, kein neuer Write |
| `TestEvidenceMixedV1V2Chain` | gemischte Kette verifiziert, keine Umschreibung, nächster Append ist V2 |
| `TestEvidenceV2OnlyChainAfterWindowClosed` | V2-Kette bleibt bei geschlossenem Fenster gültig und appendierbar |
| `TestEvidenceDowngradeAndTamperRejected` | V2 mit Ed25519-Länge, V1 mit ML-DSA-Signatur, Cross-Domain-Signatur, Payload-Tamper ⇒ alle abgelehnt |
| `TestEvidencePQCKeysFailClosed` | Seed nicht im Klartext, Anchors 2592 B/32 B, korruptes Seed-Chiffrat ⇒ Konstruktor-Fehler |
| `TestForensicsV2SchemaAndRoundTrip` / `TestForensicsLegacyV1DualVerify` / `TestForensicsDowngradeRejected` / `TestForensicsFileVerification` | V2-Roundtrip, V1-Dual-Verify + Fensterschluss, 9-Fälle-Downgrade-Matrix, Offline-Dateiverifikation mit klarer Fehlermeldung bei falschem Anchor |
| bestehende Suites | `go test -run 'Evidence|EvidenceLedger|Rotation|VerifyIncremental|Unsealed|Watermark' .` Exit 0 (91 s); `go test -run 'Forensics' .` Exit 0; `go test -run 'Witness' .` Exit 0 (unveränderte Site) |

### 4b.4 Nachweise

`go build ./...` Exit 0; `go vet ./...` Exit 0; gezielte Tests wie oben Exit 0;
`gofmt -l` auf allen geänderten/neuen Dateien leer. Kein vollständiges
`go test ./...` (Lead-Gate). Keine git-Mutationen.

### 4b.5 Site-Status (ehrlich)

| Site | Status B2b | Technische Begründung / nächster Schritt |
|---|---|---|
| Evidence-Ledger | **implementiert + getestet** | siehe 4b.1 |
| Forensics | **implementiert + getestet** | siehe 4b.2 |
| PermitV1 | **zurückgestellt** | PermitV1 bindet Autorisierung an einen **Operator-Signaturschlüssel im Artefakt** (`signature` 64 B hex, `signer` 32 B hex, feste Längenkonstanten in `permit_types.go`; Binding-Validierung in `permit_store.go`, Signatur/Verify in `permit_broker.go`/`permit_store_lifecycle.go`/`permit_eval.go`). Eine V2-Migration ändert das **externe Permit-Wire-Format und den Key-Provisionierungsvertrag** (Bindings/Settings, CLI/API-Consumer) und berührt die Invariante „niemals AUTHORIZED unsigniert“. Das braucht einen eigenständigen Change inkl. Settings-/Consumer-Anpassung (B2c), nicht nur eine lokale Fassade. |
| Witness-Checkpoints | **zurückgestellt** | Die Signatur kommt aus `EvidenceLedger.WitnessCheckpointSigner()` und den Produktions-Aufrufern `witness_engine.go`/`witness_priority.go`/`main_runtime.go` — diese Dateien liegen **nicht** im Write-Scope. Nur aus den erlaubten Witness-Dateien kann kein V2-Signer injiziert werden; ein V2-Envelope ohne V2-Writer wäre halb verdrahtet. Nächster Schritt: Callback-Vertrag + Engine/Priority gemeinsam (B2c), Push-Priorität dabei unverändert. |
| Boot-Baseline local/TPM | **zurückgestellt** | Der **Writer/Provisioner** der Baseline liegt in `packaging/`/`scripts/` (nicht im Scope) bzw. in Provisionierungs-Aufrufern; nur die Verifikation zu migrieren würde neue V2-Baselines ohne Erzeuger hinterlassen. Zusätzlich braucht der TPM-Attestierungspfad eine eigene Review. Nächster Schritt: Provisioner + Verify + TPM gemeinsam (B2c). |
| Root-/Offline-Artefakte (Release/TUF/Feed/GeoIP) | **Teil implementiert + getestet** | Release-/Installer-Manifest V2, TUF-Root/Feed-Envelope-`pqc`-Feld und GeoIP-`*.sig.pqc` sind hybrid (ML-DSA-87 + SLH-DSA) verifizierbar; Offline-Go-Tool + Python-Subprocess-Anbindung vorhanden (Abschnitt 4c). Feed-Einzelmanifest und Release-Index bleiben Legacy (Begründung 4c.4). |

---

## 4c. B2b-Root — Root-/Offline-Artefakte hybrid (ML-DSA-87 + SLH-DSA)

**Status: implementiert + getestet (2026-12-03).** Alle Site-Verifikationen
importieren ausschließlich `control/pqc`/`control/pqc/slhdsa`; es gibt keine
Fake-Verifikation und keinen Algorithmus-Fallback.

### 4c.1 Neue/geänderte Dateien

| Datei | Zweck |
|---|---|
| `control/pqc_rootsign.go` (neu) | Domänen-/Key-Registry-Pinning, strikter JSON-Wrapper, echte SLH-DSA-Verifikation (`rootSLHDSAVerifier` über `slhdsa.Verify`), Legacy-Fenster, Hybrid-Verifikation |
| `control/pqc_rootsign_keys.go` (neu) | Laden der Offline-Root-Keys (0600, exakte FIPS-Größen), deterministische Dual-Signatur (ML-DSA-87 deterministisch + SLH-DSA deterministisch) |
| `control/pqc_rootsign_test.go` (neu) | KAT-artiger Roundtrip (echte SLH-Signatur), Rotation/Overlap/Retired, Cross-Domain/Tamper, Strict-Parser, Legacy-Fenster, Registry-Validierung |
| `control/cmd/vgt-release-sign/` (neu) | Offline-CLI: `keygen` (0600/0644, kein Overwrite ohne `--force`), `sign` (Hybrid-Envelope + optionale Ed25519-Parallelsignatur), `verify` (echte SLH-Verifikation); Tests in `main_test.go` |
| `control/release_manifest.go` | V2-Release-Manifest: optionales `pqc`-Feld, Hybrid-Verifikation vor Legacy, Fenster-/V2-Regeln, Signaturerzeugung via Env-Keypair |
| `control/tuf_manifest.go`/`tuf_manifest_verify.go` | optionales Hybrid-Root-`pqc`-Feld (Domäne TUF-ROOT-V2), V2-Schema, Fensterregel; 2-von-3-Ed25519-Rollen bleiben unverändert |
| `control/geoip.go` | `<geoip.csv>.sig.pqc` (Hybrid über Sidecar-Bytes, Domäne GEOIP-V2), Fensterregel, `UpdateSigned` |
| `control/internal/updater/verify.go` | `NewProductionHybridVerifier()` (echte FIPS-205-Verifikation) + Default für `RequireHybrid`, ohne die Injektions-/Edge-Case-Tests zu verändern |
| `scripts/vgt_release_security.py` | Hybrid-Signieren/-Verifizieren **nur** über Subprocess des Go-Werkzeugs (Argumentliste, kein Shell); Legacy-Pfad unverändert |
| `scripts/package-artifacts.sh` | expliziter Hybrid-Modus (Env-Guard/Log), Legacy-Pfad unverändert |

### 4c.2 Wire-Format und Domänen

Envelope: `pqc.HybridEnvelope` v1 (Algorithmus 1). JSON-Wrapper:
`{"schema":"vgt-gedefense-pqc-root-envelope-v1","envelope_base64":"…"}`.
Signatur-Eingabe je Artefaktklasse (immer dieselben kanonischen Bytes, die auch
die Legacy-Signatur bindet):

| Artefakt | Domäne | Signierte Bytes |
|---|---|---|
| Release-/Installer-Manifest | `VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n` | kanonischer `ReleaseManifestEnvelope` (Schema V2) |
| TUF-Root/Feed-Envelope | `VGT-GEDEFENSE-TUF-ROOT-V2\n` | kanonischer `TUFSignedManifest` |
| GeoIP-Sidecar | `VGT-GEDEFENSE-GEOIP-V2\n` | exakte Bytes des Integritäts-Sidecars |

Key-ID = SHA-256 über `vgt-gedefense-root-key-v1\n || ML-Public(2592) ||
SLH-Public(64)`, hex. Registry: strikte JSON-Datei mit `schema`, `keys[]`
(`key_id`, `state` active/overlap/retired, Public Keys base64). Verifikation
prüft Dateityp/Rechte, Key-ID-Bindung und Zustand; `retired` wird explizit
abgelehnt, kein Ausweichen auf einen anderen Key.

### 4c.3 Env-Variablen und Dual-Verify-Fenster

| Variable | Bedeutung |
|---|---|
| `GEDEFENSE_PQC_ROOT_KEYS` | Pfad zur gepinnten Public-Key-Registry (absolut, nicht gruppen-/welt-schreibbar) |
| `GEDEFENSE_PQC_LEGACY_VERIFY` | Dual-Verify-Fenster; Default an; `0/false/off/no/disabled` schließt es |
| `GEDEFENSE_PQC_SIGN_TOOL` | Pfad zum Go-Werkzeug für die Python-Tools |
| `GEDEFENSE_PQC_RELEASE_MLDSA87_SEED` / `_SLH_KEY` | Offline-Root-Keys für Signatur (0600) |

Regeln: Ein vorhandener Hybrid-Envelope wird **immer** vollständig geprüft; ein
ungültiger Envelope ist ein harter Fehler, nie ein Grund für den Legacy-Pfad.
V2-Artefakte ohne Envelope werden immer abgelehnt. V1-Artefakte werden nur
akzeptiert, solange das Fenster offen ist; danach nur noch hybrid. Ein
halb-konfiguriertes Keypair (nur Seed oder nur SLH-Key) ist ein Fehler.

### 4c.4 Site-Status (ehrlich)

| Site | Status | Begründung / nächster Schritt |
|---|---|---|
| Release-/Installer-Manifest | **implementiert + getestet** | V2-Schema + `pqc`-Feld; Signieren über `vgt-release-sign` (Env-Keypair im Control-Sign-Pfad, Python via Subprocess); Legacy-V1 bleibt bis Fensterende verifizierbar |
| TUF-Root/Feed-Envelope | **Verifikation implementiert + getestet; Signaturerzeugung dokumentiert** | `pqc`-Feld über kanonische Signed-Bytes; 2-von-3-Rollenschwelle unverändert. Producer-Skripte für TUF-Envelopes liegen außerhalb des Write-Scopes; das Offline-Werkzeug signiert die kanonischen Bytes (`sign --domain VGT-GEDEFENSE-TUF-ROOT-V2\n`), das Einbetten ist dokumentiert |
| GeoIP-Sidecar | **implementiert + getestet** | `.sig.pqc` über Sidecar-Bytes; Hybrid bleibt nach Fensterschluss gültig; Producer `scripts/update-geoip-db.py` (nicht im Scope) kann das Werkzeug aufrufen |
| Updater-Bundle | **produktiv nutzbar (echter Verifier)** | `updater.NewProductionHybridVerifier()` liefert die echte FIPS-205-Verifikation; die AP6b-Komposition injiziert sie in `Config.HybridVerifier` (Koordination im Bericht). Tests/Fake-Injektion unverändert |
| Feed-Einzelmanifest | **zurückgestellt** | Manifest-Struct + Aufrufer (`feeds_*.go`) liegen außerhalb des Write-Scopes; TUF-Envelope ist die stärkere, bereits hybride Feed-Grenze. Nächster Schritt: Sidecar-Feld + Producer zusammen |
| Release-Index (Installer) | **zurückgestellt** | Signiert in `scripts/vgt_release_security.py`; Index-Format/Installer-Header-Consumer außerhalb des Scopes. Hybride Manifest-Signatur + TUF/GeoIP decken die Root-Grenze ab; Index folgt in B2e |
| Evidence/Forensics/Policy | bereits B2a/B2b | siehe 4a/4b |
| Permit/Witness/Boot | zurückgestellt | siehe 4b.5 (unverändert) |

### 4c.5 Tests (lokal, WSL Ubuntu 24.04, Go 1.27.4)

- `go build .` / `go build ./cmd/vgt-release-sign` / `go vet .` → Exit 0.
- `go test -run TestRoot ...` (Roundtrip mit echter SLH-DSA-Signatur, Rotation/
  Overlap/Retired, Cross-Domain/Tamper, Strict-Parser, Registry, Legacy-Fenster)
  → PASS.
- `go test -run TestRelease ...`, `-run TestLegacyRelease ...` (Hybrid-Manifest,
  V2-ohne-Envelope-Restriktion, Fenster-Abschaltung) → PASS.
- `go test -run TestTUFManifestHybrid ...` / `-run TestTUFManifestRequires ...`
  (Hybrid-Root-Signatur, Threshold bleibt Pflicht, Fenster) → PASS.
- `go test -run TestGeoIPHybrid ...` (Hybrid-Sidecar, Registry fehlt ⇒
  fail-closed, Fenster) → PASS.
- `go test ./cmd/vgt-release-sign` (keygen/sign/verify, Rechte, kein Overwrite)
  → PASS; `go test -run TestHybridVerification ./internal/updater` → PASS.
- Python: `python3 -m py_compile` + Cross-Language-Skript (Python ruft Go-Tool
  für Signatur/Verifikation; Legacy-Pfad + Fensterschluss) → PASS.
- Kein vollständiges `go test ./...` (Lead-Gate); keine git-Mutationen.

### 4c.6 Grenzen

- SLH-DSA-Signierung dauert ~1,5–2 s; Hybrid-Signatur bleibt Offline-Release-
  Tooling, nie Hot-Path.
- Offline-Keys liegen als 0600-Dateien vor; HSM/TPM-Sealing offen.
- Der Legacy-Ed25519-Release-Key bleibt im Fenster parallel gültig; nach
  Fensterschluss akzeptieren die migrierten Sites nur noch Hybrid-Artefakte.
- TUF/GeoIP-Producer-Skripte außerhalb des Scopes müssen das Go-Werkzeug noch
  aufrufen (dokumentiert); bis dahin erzeugen sie Legacy-Artefakte, die im
  Fenster gültig bleiben.

---

## 4d. B2d — PermitV1 (implementiert), Witness/Boot-Baseline (Roadmap)

**PermitV1 ist vollständig auf ML-DSA-87 V2 migriert und getestet:**

- additives, **signiertes** Feld `signature_scheme` (`0/1` = Ed25519 Legacy mit
  `VGT-GEDEFENSE-PERMIT-V1\0`, `2` = ML-DSA-87 mit FIPS-204-Context
  `VGT-GEDEFENSE-PERMIT-V2`); ein V1-Permit kann nicht per Umlabeln zu V2
  werden (signierte Bytes ändern sich), ein V2-Permit ist nicht per Ed25519
  verifizierbar.
- Key-Material: `<policy-key>.permit.mldsa87` (32-B-Seed im
  StorageCipher-Envelope, Purpose `permit-pqc-signing-key`, 0600) +
  `<policy-pub>.permit.mldsa87` (2592-B-Anchor, 0644, gegen Seed gepinnt).
- Invarianten: „niemals AUTHORIZED unsigniert" (unsigned ⇒ nur `ANALYST_MODE`),
  fail-closed bei Tamper/Korruption, `unverifiable` (kein Key/Fenster zu) wird
  von `invalid` (Verifier lehnt ab ⇒ Permit verworfen) getrennt; Store-Binding/
  TTL/Scope/Nonce unverändert.
- Dual-Verify: `GEDEFENSE_PQC_LEGACY_VERIFY` (Default an); neue Permits mit
  PQC-Signer strikt V2, Legacy-Pfad nur für kompatible Bindings.
- Tests: `TestPermit*`/`TestPermitV2*` grün (Roundtrip/Reload mit geschlossenem
  Fenster, Tamper/Downgrade/Mixed/Fremd-Key-Reject, V1-Dual-Verify +
  Fensterschluss, unsigned-AUTHORIZED-Reject).

**Witness-Checkpoints und Boot-Baseline bleiben Ed25519 (bewusst zurückgestellt,
nicht stillschweigend).** Harte technische Begründung, exakte Formate und
nächste Schritte stehen in [`docs/PQC-MIGRATION-AP5D3.md`](PQC-MIGRATION-AP5D3.md):

- Witness: strikter v1-Feldlisten-Decoder + Ed25519-Pflichtlänge ⇒ V2 braucht
  ein eigenes Schema v2 mit Payload-Kanonisierung, Decoder-Dispatch und
  Anchor-Plumbing durch Export/Air-Gap-Import (Prioritäts-/Outbox-Logik bleibt
  unangetastet).
- Boot: Baseline-Writer/Provisioner liegt nicht im Repo; eine Verify-only-
  Migration würde Ed25519-only-Baselines weiter zulassen. V2 = detached
  Signatur-Envelope + 2592-B-Anchor, TPM-Attestierungsalgorithmus unverändert,
  Live-TPM bleibt NOT_TESTED.

## 4e. B2c — MAC/KDF (Verweis)

Storage-KDF (KMAC256, `vgt-gedefense-aes256gcm-v2`), Behavior-, Permit-Store-,
Review-Queue-, Mitigation- und Settings-Import-Preview-MACs (HMAC-SHA-512 V2)
sind in [`docs/MAC-AND-KDF-MIGRATION.md`](MAC-AND-KDF-MIGRATION.md) dokumentiert.
Dort stehen auch die verbleibend offenen HMAC-SHA-256-Pfade
(Incident-Log-Hashkette, Parser-Cells Go↔Rust) mit exaktem nächstem Schritt.

## 5. Migrationsphasen (B1a → B2 → B3)

| Phase | Inhalt | Status |
|---|---|---|
| **B1a** | SLH-DSA-SHAKE-256s-Verifikation (FIPS 205) als eigenes Paket `control/pqc/slhdsa`, reine Stdlib (crypto/sha3), KAT gegen NIST-FIPS-205-Vektoren | **implementiert + getestet** (2026-12-03, ACVP-KAT keyGen/sigGen/sigVer byte-exakt) |
| **B1b** | PQC-Fundament `control/pqc` (dieses Dokument), Domänen, ML-DSA-87, KMAC256, Hybrid-Envelope | **implementiert** |
| **B2a** | Runtime-Signatur-Fassade + Dual-Verify-Fenster + Policy-Snapshot auf ML-DSA-87 | **implementiert + getestet** (Abschnitt 4a) |
| **B2b** | Evidence-Ledger-Records + Forensics-Exporte auf ML-DSA-87 mit Dual-Verify; Permit/Witness/Boot nach Prüfung zurückgestellt | **implementiert + getestet** für Evidence/Forensics (Abschnitt 4b); Permit/Witness/Boot offen |
| **B2c** | PermitV1 (Wire-Format/Settings), Witness-Checkpoints (Signer-Callback/Engine), Boot-Baseline (Provisioner/TPM), KDF auf KMAC256 | geplant |
| **B2d** | Release-/TUF-/Feed-/GeoIP-Artefakte auf Hybrid-Dual-Envelope, IPC VGT3→VGT4 | **Teil implementiert + getestet** für Release-Manifest, TUF-Envelope (Verifikation) und GeoIP (Abschnitt 4c); IPC VGT4 (HMAC-SHA-512) implementiert; Feed-Einzelmanifest + Release-Index offen |
| **B3** | V1-Verifikation nach Ablauf des Dual-Verify-Fensters per Build-Flag deaktivieren, V1-Schlüssel aus Vertrauenslisten entfernen, Neu-Signierung archivierter Artefakte | geplant (Fenster-Schalter `GEDEFENSE_PQC_LEGACY_VERIFY` existiert bereits; Default: Fenster offen) |

Vorgeschlagene B2-Reihenfolge (kleinste Angriffsfläche zuerst): (1) isolierte Runtime-Signaturen (Policy/Evidence/Forensics) mit Dual-Write, (2) KDF/KMAC mit KAT-geprüfter Migration, (3) Witness/Permit, (4) Root-/Offline-Artefakte (Release/TUF/GeoIP) mit Dual-Signatur-Tooling, (5) IPC VGT4.

---

## 6. Dual-Verify-Fenster und VGT3→VGT4

Grundregeln:

1. **Keine stille Downgrade-Akzeptanz:** Ein Artefakt, das eine PQC-Signatur enthält, wird nur akzeptiert, wenn diese gültig ist. Ein vorhandener, aber ungültiger PQC-Teil darf niemals durch einen gültigen V1-Teil „gerettet" werden.
2. **Alte Artefakte bleiben prüfbar:** Bis zum Ende des Fensters werden V1-Objekte (Ed25519) mit den bestehenden, gepinnten Schlüsseln verifiziert. Neue Artefakte werden ausschließlich hybrid (Root) bzw. ML-DSA-87 (Runtime) signiert.
3. **Fensterbeginn** ist der erste v6.4.0-Release, der beide Verifikationen enthält; Fensterende ist ein dokumentierter späterer Release (Version >= N). Das Fenster wird über den Release-Floor/Version-Guard abgesichert, damit ein Downgrade auf einen V1-only-Stand unterhalb des Floors scheitert.
4. **IPC:** Der Rust-Core und der Go-Client sprechen ausschließlich `VGT4` (HMAC-SHA-512, Domäne `VGT-GEDEFENSE-IPC-V2\n`, 64-Byte-MAC). Es gibt **keinen** VGT3-Fallback: Ein VGT3-Client wird vom Core mit definierter Mismatch-Meldung ohne Antwort abgewiesen; ein alter VGT3-Core erzeugt auf der Kontrollseite `core IPC protocol mismatch: core speaks VGT3, control requires VGT4; upgrade core+control together`. Replay-/PID-Bindung und Zeitfenster bleiben unverändert (AP5c).
5. **Auditierbarkeit:** Jede Dual-Verify-Entscheidung wird mit Algorithmus-ID, Key-ID, Artefakt-Hash und Ergebnis im Ereignisjournal vermerkt (keine Secrets).

---

## 7. Rollback und Notfall

- **Signaturfehler nach Migration:** neues Artefakt verwerfen, mit korrektem Key neu signieren; Slot A bleibt aktiv (A/B-Updater-Design). Kein stilles Zurückfallen auf V1 für neue Artefakte.
- **Schlüsselkompromittierung:** betroffenen Zweck rotieren (neue Key-ID, Public-Key-Liste aktualisieren), alte Public Keys bis Fensterende nur noch zur Verifikation bereits signierter Altartefakte behalten, Kompromittierungsdatum im Audit dokumentieren; keine automatische Vertrauensübernahme.
- **Dringender Rückfall innerhalb des Fensters:** V1-Signierung nur mit expliziter Operator-Bestätigung und dokumentiertem Grund; release-floor-konforme Version verwenden; nach Fix sofort hybrid neu signieren.
- **Evidence-Ledger:** append-only; alte Ed25519-Einträge bleiben über ihre bestehende Kette verifizierbar. Ein hybrid/ML-DSA-signierter Checkpoint verankert die neue Kette; keine Um-Schreibung alter Einträge.
- **Notfall-Stop/Freeze-Pfade** (`EMERGENCY_STOP`, Canary-Schutz, FIM/Titan) bleiben unverändert; die PQC-Migration lockert keine bestehende Schutzgrenze.

---

## 8. Offene Punkte und Risiken

1. **SLH-DSA-Stdlib-Lücke:** FIPS 205 ist in Go 1.27 nicht in der Stdlib. B1a implementiert eine geprüfte Verifikation; bis zu deren Abnahme bleibt der Hybrid-Envelope in B2 nicht produktiv nutzbar (Envelope-Tests nutzen eine injizierte Verifier-Schnittstelle).
2. **Python-Release-Toolchain:** `scripts/vgt_release_security.py`/`release-tool.py` bleiben stdlib-only (Legacy-Ed25519) und implementieren **kein** ML-DSA/SLH-DSA. Die hybride Signatur/Verifikation wird über das Offline-Go-Werkzeug `control/cmd/vgt-release-sign` per Subprocess-Argumentliste aufgerufen (`GEDEFENSE_PQC_SIGN_TOOL`); ohne Werkzeug/Keys bleibt der Legacy-Pfad byte-identisch. Release-Index und Feed-Einzelmanifest bleiben Legacy (Abschnitt 4c.4).
3. **Rust-Core/SHA3:** Für KMAC im Core ist eine gepinnte, geprüfte SHA3/Keccak-Abhängigkeit nötig (neue Vendor-Abhängigkeit, Security-Review). Kurzfristig bleibt HMAC-SHA-512 für `VGT4` vorgesehen (vorhandene `hmac`+`sha2`-Crates).
4. **FIPS-140-3-Go-Modul:** `crypto/mldsa` ist im FIPS-140-3-Modul v1.0.0 nicht verfügbar und liefert Fehler. Die Wrapper propagieren diese Fehler (kein Fallback auf nicht-approbierte Verfahren); ein späteres FIPS-Modul-Update ist zu verfolgen.
5. **Performance:** SLH-DSA-SHAKE-256s-Verifikation ist CPU-teuer (~10⁵–10⁶ Hash-Operationen, Größenordnung ms–10 ms). Einsatz nur für seltene Root-/Offline-Artefakte, nicht im Hot-Path; Messung auf Zielhardware in B2.
6. **Trust-Bootstrap/Rollback-Anker:** Die Verteilung der neuen Public Keys (Hybrid-Root) braucht einen sicheren Bootstrap (bereits signierter Release-Index/Manifest). Externe monotone Anti-Rollback-Anker bleiben offen (siehe Plan AP 6).
7. **Zeroize-Grenzen:** ML-DSA-Private-Keys werden als 32-Byte-Seed gehalten und pro Signatur expandiert; Go-GC kann Kopien kurzzeitig halten. `Zeroize` ist Best-Effort und dokumentiert; TPM-Sealing/HSM ist eine spätere Härtung.
8. **Envelope-Bindung an Artefakttyp:** Die Domäne ist im Envelope gebunden und muss vom Aufrufer gepinnt werden. B2 muss pro Artefaktklasse den erwarteten Domänenwert fest verdrahten (keine Werte aus dem Artefakt selbst).
9. **Keine Produktionsverdrahtung in B1b:** `control/pqc` wird von keinem bestehenden Produktionspfad importiert. Das ist beabsichtigt und durch die Scope-Regel dieses Stands abgesichert.
10. **Runtime-Key-Rotation (B2a):** Der Policy-Verifier pinnt die aktive ML-DSA-87-Key-ID; eine Rotation erfordert ein explizites Neu-Signieren (kein automatisches Vertrauen in alte/neue Key-IDs). Eine Public-Key-Registry mit Gültigkeitsfenstern für die Dauer des Dual-Verify-Fensters ist B2b.
11. **No-Storage-Modus (B2a):** Ohne `StorageKeyFile` liegt der ML-DSA-87-Seed als 0600-Datei im Klartext (gleiche Schutzklasse wie der bisherige Ed25519-Key in diesem Modus). Produktionsprofile mit Storage-Cipher sind davon nicht betroffen; der Modus ist für lokale/Test-Konfigurationen dokumentiert.
12. **Evidence-V2-Performance (B2b):** Records sind ~6,2 KB groß; Append + Tail-Verifikation kosten je eine ML-DSA-87-Operation. Messung/Soak auf Zielhardware offen; bei Bedarf ist die Tail-Fensterung bzw. ein separates Segment-Format (B2c) zu prüfen.
13. **Evidence-Key-Rotation (B2b):** Der ML-DSA-87-Anchor ist pro Ledger gepinnt; Rotation erfordert neue Segmente + Archivierung des alten Anchors (fail-closed). Public-Key-Registry bleibt B2c.
14. **Evidence-Status-Anzeige:** Die bestehende Status-Projektion meldet weiterhin den Ed25519-Fingerprint (Feld liegt in `evidence_ledger_query.go`, außerhalb des B2b-Write-Scopes); die ML-DSA-87-Key-ID erscheint in den V2-Evidence-Signaturen selbst und in Forensics-/Policy-Envelopes. Anzeige-Angleichung B2c.
15. **Witness/Permit/Boot (B2b):** bewusst zurückgestellt; Gründe je Site in Abschnitt 4b.5 (Callback-/Provisioner-/Wire-Format-Abhängigkeiten außerhalb des B2b-Scopes).
16. **Root-Hybrid (B2b-Root):** SLH-DSA-Signierung kostet ~1,5–2 s und ist ausschließlich Offline-Tooling. Offline-Keys liegen als 0600-Dateien vor; HSM/TPM-Sealing offen. TUF-Envelope- und GeoIP-Producer-Skripte außerhalb des Scopes müssen das Go-Werkzeug noch aufrufen (dokumentiert); bis dahin erzeugen sie Legacy-Artefakte, die innerhalb des Fensters gültig bleiben. Feed-Einzelmanifest und Release-Index sind noch Legacy (4c.4).

---

## 9. Referenzen

- FIPS 204, *Module-Lattice-Based Digital Signature Standard* (ML-DSA), NIST, 2024: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
- FIPS 205, *Stateless Hash-Based Digital Signature Standard* (SLH-DSA), NIST, 2024: <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
- NIST SP 800-185, *SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and ParallelHash*, 2016: <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf>
- NIST Example Values (KMAC/KMACXOF-Samples): <https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values>
- `GEDEFENSE_6.3.2_PLAN.md`, Abschnitt AP 5; `docs/security/CRYPTOGRAPHY.md`; `docs/security/RELEASE-KEYS.md`
- Go-Standardbibliothek: `crypto/mldsa`, `crypto/sha3` (Go 1.27)
