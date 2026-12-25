# MAC-/KDF-Migration (AP 5.2) — KMAC256-Storage-KDF, HMAC-SHA-512-MACs, Dual-Verify

**Stand:** 2026-12-03  
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 5 (Track B, B2c), GeDefense Linux `v6.4.0`  
**Status:** StorageCipher-KDF auf KMAC256 (v2-Envelope) migriert; Behavior-Profil-MAC auf HMAC-SHA-512 (v2) migriert; Deception-Canary-MAC auf versionierte V2-Domäne mit KMAC256-Master-Key umgestellt. Permit-Store-, Review-Queue-, Settings-Bundle-, Mitigation- und Parser-Cell-MACs sind technisch begründet zurückgestellt (Abschnitt 6). Keine Sicherheitsinvariante wurde abgeschwächt.

## 1. Entscheidung: KMAC256 vs. HMAC-SHA-512

| Einsatz | Verfahren | Begründung |
|---|---|---|
| AES-256-GCM-Purpose-Key (`storage_crypto.go`) | **KMAC256** (SP 800-185), custom `VGT-GEDEFENSE-KDF-V2\n` | reine, lokale KDF ohne Cross-Language-Verifikation; native Go-Stdlib (`crypto/sha3`) über `control/pqc`, volle Domain-Trennung, kein Length-Extension |
| Behavior-Profil-MAC | **HMAC-SHA-512** | lokales Go-Format ohne externe Verifikation; SHA-512 ist überall (Go/Rust/Python) ohne SHA3-Abhängigkeit verfügbar; 64-B-Tag, gleiches Schlüsselmaterial |
| Deception-Canary-MAC | HMAC-SHA-256 auf **KMAC256-abgeleitetem Master-Key**, Domänen **V2** | lokale, ephemere MACs (siehe 4); Wechsel der Key-Ableitung ist unkritisch, Domain wird versioniert |
| Settings-Bundle | Ed25519-Signatur (nicht HMAC); Preview-Token `importNonce` = HMAC-SHA-256 | Verify-/Token-Code liegt in `fabric_surface_api.go` außerhalb des Write-Scopes → zurückgestellt |
| Permit-Store / Review-Queue / Mitigation / Parser-Cells | HMAC-SHA-256 (Bestand) | Formate/Consumer-Kopplung → zurückgestellt (Abschnitt 6) |

Grundsatz: **keine Eigenimplementierung** von Primitiven; KMAC256 kommt aus `control/pqc` (NIST-SP-800-185-KATs), HMAC-SHA-512 aus `crypto/hmac`+`crypto/sha512`.

## 2. StorageCipher v2 (KMAC256-KDF) — implementiert + getestet

- **Envelope-Schema:** neu `vgt-gedefense-aes256gcm-v2`, additiv `"kdf":"kmac256"`;
  v1 (`vgt-gedefense-aes256gcm-v1`) bleibt lesbar (read-only).
- **Ableitung:** `key_v2 = KMAC256(rootKey, custom = "VGT-GEDEFENSE-KDF-V2\n", data = nodeName || 0x00 || purpose, L = 32)`.
  Alte Ableitung `HMAC-SHA-256(rootKey, "VGT-GEDEFENSE-AES256GCM-KEY-V1\0" || node || 0 || purpose)` bleibt ausschließlich für die Entschlüsselung von v1-Dokumenten.
- **AAD unverändert gebunden:** Schema-Token + Node + Purpose + Pfad + Sequence; v1-Dokumente behalten ihre historische AAD exakt, v2-Dokumente sind an das v2-Schema gebunden. Ein umetikettiertes v1-Chiffrat als v2 (oder umgekehrt) authentifiziert nicht.
- **Nur-v2-Write:** `Encrypt` schreibt ausschließlich v2; kein Batch-Rewrite. Bestehende Stores werden beim nächsten legitimen Schreiben (Persist/Re-Encrypt-Pfad) automatisch v2.
- **Dual-Read-Fenster:** v1-Envelopes werden nur bei aktivem Fenster gelesen; Schalter `GEDEFENSE_MAC_LEGACY_VERIFY` (Default **an**; `0/false/off/no/disabled` schließt fail-closed). Geschlossen ⇒ `ErrMACLegacyVerifyDisabled`, kein stilles Fallback, `DecryptForMigration` behandelt v1-Envelopes dann ebenfalls als Fehler (nicht als Plaintext).
- **Fehlende/fremde Schemata:** strikt abgelehnt; `Decrypt` liefert weiterhin `errStoragePlaintext` für ein nicht-Envelope-Dokument, `DecryptForMigration` bleibt der explizite Plaintext-Migrationspfad.
- **API:** `StorageCipher.DeriveKeyV2(purpose)` (KMAC256) und `LegacyPurposeKey(purpose)` (v1-HMAC, read-only/Übergang) sind die benannten Einstiegspunkte; der Deception-Master-Key in `control/xdr.go` nutzt `DeriveKeyV2`.

Tests (`control/kdf_storage_test.go`): v2-Roundtrip + Schema/KDF-Token; v1-lesen im Fenster; v1 fail-closed nach Fensterschluss (auch `DecryptForMigration`); Cross-Schema-Reject; KDF-Token-Binding; AAD-Bindung (Pfad/Purpose/Sequence); Plaintext-Verhalten.

## 3. Behavior-Profil-MAC — implementiert + getestet

- **V2:** `HMAC-SHA-512` über `"VGT-GEDEFENSE-BEHAVIOR-V2\0" || canonical payload`;
  Dokumentfelder additiv `mac_version: 2`, `mac_algorithm: "hmac-sha-512"`.
- **V1 (legacy, read-only):** HMAC-SHA-256 über `"VGT-GEDEFENSE-BEHAVIOR-V1\0"`, nur bei offenem Fenster.
- Dispatch per `mac_version` (0/1 = V1); unbekannte Version/Algorithmus und falsche MAC-Länge ⇒ `integrityErr` fail-closed, kein stiller Fallback. Neue Dokumente werden immer V2 geschrieben; das nächste legitime Persist upgraded ein V1-Dokument.
- Tests (`control/mac_behavior_test.go`): V2-Write/Reload, V1-Dual-Verify + Fensterschluss, Mixed-Version/Algorithmus/Tamper/Truncation-Reject.

## 4. Deception-Canary-MAC — umgestellt (kein Dual-Verify nötig)

- Deception-Master-Key wird jetzt in `control/xdr.go` mit `DeriveKeyV2` (KMAC256) abgeleitet; Canary-Domänen auf `VGT-CANARY-CONTENT-V2|` / `VGT-CANARY-TOKEN-V2|` versioniert.
- **Begründung „kein Legacy-Pfad“:** Canary-Tokens existieren nur in-memory (Karten im `DeceptionEngine`) und werden bei Start/Apply neu abgeleitet; Decoy-Inhalte werden deterministisch pro Deployment-Revision erzeugt und bei Bedarf neu deployed. Es gibt keine persistierten MAC-gesicherten Deception-Artefakte, deren altes HMAC nach einem Upgrade weiter verifiziert werden müsste; eine Versionierung der Domäne verhindert zudem Cross-Purpose-Replays zwischen Alt-/Neu-Material. Restrisiko: Decoy-Dateien aus Altinstallationen bleiben bis zur Neu-Deployung inhaltlich alt — sie werden weiterhin über Zugriffserkennung (nicht über Content-MAC) erkannt.

## 5. Dual-Verify-Fenster, Migration, Rollback

- Fenster-Schalter: `GEDEFENSE_MAC_LEGACY_VERIFY` (Default an). Er steuert Storage-v1-Read und Behavior-v1-MAC. Nach vollständigem Rollout (alle Stores einmal neu geschrieben) kann er geschlossen werden; danach sind Alt-Dokumente fail-closed.
- **Migration:** kein Batch-Rewrite; nächstes legitimes Schreiben erzeugt v2. Kein Batch-Tool in diesem Stand. Für beschleunigte Migration kann ein Operator die betroffenen Stores durch reguläre Persist-Zyklen neu schreiben lassen.
- **Rollback:** Ältere Binaries verstehen das v2-Envelope/`mac_version` nicht (strikte Decoder) → Rollback nur mit Pre-Upgrade-Backup der verschlüsselten Stores (inkl. Storage-Key) bzw. nach Re-Encrypt durch den alten Stand. Kein stilles Downgrade.
- **Key-Rotation:** Root-Storage-Key bleibt 32 Byte; die Purpose-Keys ändern sich mit dem KDF-Wechsel naturgemäß. Ein Root-Key-Wechsel erfordert weiterhin Re-Encrypt aller Stores (bestehender Prozess).

## 6. Zurückgestellte MAC-Pfade (technisch begründet)

| Pfad | Status | Begründung / nächster Schritt |
|---|---|---|
| Settings-Bundle (`fabric_surface.go`) | zurückgestellt | Das Bundle ist **Ed25519-signiert** (kein HMAC über Module); der tatsächliche HMAC (Preview-Token `importNonce`) wird in `fabric_surface_api.go` verifiziert — Datei außerhalb des Write-Scopes. Ein additiver `mac_algorithm`-Umbau ohne die dortige Verify-Seite wäre halb verdrahtet. |
| Permit-Store (`permit_store_validate.go`) | zurückgestellt | Der Store-HMAC sichert ein **externes Permit-/Binding-Format** (feste Signatur-/Key-Längen, Binding-Validierung, Operator-Key-Provisionierung). Eine V2-MAC-Version braucht eine versionierte Store-Schema-/Binding-Migration inkl. Settings/Consumer-Koordination; ohne diese würde die Invariante „niemals AUTHORIZED unsigniert“ berührt. |
| Review-Queue (`review_queue_store.go`) | zurückgestellt | HMAC über persistierte Queue-Einträge; das Dokument hat kein MAC-Versionsfeld und die Queue wird über mehrere Consumer/API-Pfade gelesen. Benötigt versioniertes Store-Schema + Dual-Read, vergleichbar mit dem Behavior-Umbau, aber mit externem Formatvertrag. |
| Mitigation-State (`mitigation_restore.go`) | zurückgestellt | MAC schützt Wiederherstellungs-/Rollback-Zustand, der bewusst fail-closed ist; eine Umstellung muss gemeinsam mit dem Recovery-/Restore-Pfad versioniert und getestet werden, nicht nur der MAC-Aufruf. |
| Parser-Cell-Protokoll (`internal/parsercells/`) | zurückgestellt | Der MAC ist Teil eines **Cross-Komponenten-Protokolls** (Go-Control ↔ Parser-Cell-Helper, teils Rust/C); ein Wechsel auf HMAC-SHA-512/KMAC256 erfordert die Gegenseite (außerhalb dieses Scopes, `rust/` unangetastet). |

## 7. Verbleibende SHA-256-Nutzung (nicht schlüsselgebunden, nicht migriert)

Unverändert und bewusst: Evidence-/Incident-Chain-Digests (`SHA-256`-Kettenhashes), Forensics-/Policy-Digests, Case-Fingerprints, TUF-/Feed-SHA-256-Prüfsummen. Diese sind **Integritäts-/Content-Digests** und keine MACs/KDFs; die Migration betrifft nur schlüsselgebundene Verfahren. (Dokumentation der verbleibenden Nutzung obliegt `docs/security/CRYPTOGRAPHY.md`.)

## 8. Testmatrix / Nachweise

| Bereich | Test |
|---|---|
| Storage v2 | `control/kdf_storage_test.go` (6 Tests: v2-Write, AAD-Bindung, v1-Dual-Read, Fensterschluss, Cross-Schema/KDF-Token, Plaintext) |
| Behavior MAC | `control/mac_behavior_test.go` (V2, V1-Dual-Verify, Fensterschluss, 7-Fälle-Reject-Matrix) |
| Deception | bestehende `deception_test.go`/`-Suite` (Kanary-Material/Token deterministisch, Gate-Suite) |
| Regression | bestehende Storage-/Behavior-/Encrypted-Store-Suites |

Ausgeführt (WSL Ubuntu 24.04, Go 1.27.4): `go build ./...` Exit 0; `go vet ./...` Exit 0; gezielte Tests mit Exit 0 (siehe Bericht). Kein vollständiges `go test ./...` (Lead-Gate).

## 9. Offene Punkte / Risiken

1. Zurückgestellte MAC-Pfade (Abschnitt 6) verbleiben auf HMAC-SHA-256; die Migration ist damit unvollständig und wird in einem Folgeschritt mit erweitertem Scope fortgesetzt.
2. Kein automatisches Batch-Re-Encrypt; v1-Stores bleiben bis zum nächsten legitimen Schreiben lesbar, Fenster muss so lange offen bleiben.
3. Deception-Wechsel auf v2-KDF ist ohne persistierte MACs begründet; Decoy-Dateien aus Altinstallationen werden inhaltlich erst bei Neu-Deployung aktualisiert (Erkennung unverändert access-basiert).
4. Root-Key-Rotation und Fensterschluss bleiben Operator-Vorgänge; Rollback erfordert Backup der v1-Stores + Storage-Key.
5. Cross-Language-MAC-Pfade (Parser-Cells) und Settings-Preview-Token können erst mit den jeweiligen Gegenstellen migriert werden.

## 10. Nachtrag AP5f2 — restliche lokale MAC-Pfade

Stand 2026-12-03. Vier der fünf zurückgestellten Pfade sind migriert; Parser-Cells
ist mit harter technischer Begründung und exaktem nächstem Schritt offen.

| Pfad | Schema/Domäne | Verfahren | Dual-Verify | Status |
|---|---|---|---|---|
| Permit-Store-HMAC (`permit_store_validate.go`) | Envelope-Schema `vgt-gedefense-permit-store-hmac-v2`, Domäne `VGT-GEDEFENSE-PERMIT-STORE-HMAC-V2` | HMAC-SHA-512 (64-B-Tag), Felder `mac_version`/`mac_algorithm` | V1-Schema (`…-hmac-v1`, SHA-256) read-only im Fenster; jeder V2-Store wird beim nächsten Persist geschrieben | **implementiert + getestet** |
| Review-Queue-HMAC (`review_queue_store.go`) | `vgt-gedefense-review-queue-hmac-v2`, `VGT-GEDEFENSE-REVIEW-QUEUE-HMAC-V2` | HMAC-SHA-512 | V1 SHA-256 read-only im Fenster; Migration beim nächsten Flush (kein Batch-Rewrite); Disk-Reserve/TTL/Dedupe unverändert | **implementiert + getestet** |
| Settings-Import-Preview (`fabric_surface.go`) | Token `v2:` + `VGT-GEDEFENSE-SETTINGS-IMPORT-NONCE-V2` | HMAC-SHA-512 über Inhalt+Revision+Ablauf | kein persistierter V1-Token existiert (Preview-Store ist in-memory, single-use) ⇒ Legacy-Pfad entfällt; unbekannte/legacy-formatierte Tokens werden strikt nicht geclaimt. Die Ed25519-Bundle-Signatur bleibt unverändert. | **implementiert + getestet** |
| Mitigation-State (`mitigation_restore.go`) | signiertes Feld `signature_version` (additiv, Teil des Payloads); V2-MAC `VGT-GEDEFENSE-MITIGATION-STATE-V2`, V2-Subkey `VGT-GEDEFENSE-MITIGATION-STATE-KEY-V2` | HMAC-SHA-512 | V1 SHA-256 read-only im Fenster; Recovery-/Rollback-Semantik und fail-closed-Verhalten unverändert | **implementiert + getestet** |
| Parser-Cells Go↔Rust (`internal/parsercells/` ↔ `rust/gedefense-cell-helper/src/protocol.rs`) | V1: HMAC-SHA-256 über Protokollzeile | – | – | **zurückgestellt** (siehe unten) |

**Parser-Cells — harte technische Begründung und nächster Schritt:** Die
MAC-Berechnung ist beidseitig Teil des Wire-Protokolls des privilegierten
`gedefense-cell-helper` (Rust-Crate `rust/gedefense-cell-helper/src/protocol.rs`,
Go-Seite `control/internal/parsercells/`). Eine V2-Umstellung (Protokoll-Tag
`VGT5`, HMAC-SHA-512, versionierte Domain) muss **beide Seiten gleichzeitig**
ändern und mit byte-identischen Cross-Language-Testvektoren belegen; das erfordert
einen `cargo test -p gedefense-cell-helper`-Lauf (vendored Deps) und eine
Protokoll-Versionsverhandlung. Nur eine der beiden Seiten umzustellen würde die
privilegierte Zellen-Schnittstelle brechen, daher wurde der Pfad nicht halb
verdrahtet. **Nächster Schritt:** (1) gemeinsamer Testvektor (fixer Key, Nonce,
Felder; HMAC-SHA-512 über `VGT5\0`-Tag + kanonische Felder), (2) Rust
`protocol.rs` + Go `internal/parsercells/` gleichzeitig, (3) Cross-Language-Test
in beiden Crates/Paketen mit demselben Vektor, (4) Mismatch fail-closed,
(5) `cargo check/test -p gedefense-cell-helper` + gezielte Go-Tests.

**Tests AP5f2:** `control/mac_store_v2_test.go` deckt V2-Roundtrip, V1-Dual-Read,
Fensterschluss, Mixed-Version/Algorithmus/Tamper/Cross-Key-Reject und den
versionierten Settings-Preview-Token ab; bestehende Permit-/ReviewQueue-/
Mitigation-/Fabric-Import-Suites bleiben grün.


## 11. Nachtrag AP5f3 — Incident-Log-MAC V2 und Parser-Cells VGT5

Stand 2026-12-03. Die letzten beiden schlüsselgebundenen HMAC-SHA-256-Pfade sind
migriert; neue Persistenz/Protokoll-Traffic ist ausschließlich V2/512.

| Pfad | Schema/Domäne | Verfahren | Dual-Verify | Status |
|---|---|---|---|---|
| Incident-Log-Hashkette (`control/xdr_log.go`, `control/mac_incident.go`) | Record-Feld `mac_version` (additiv, Teil des MAC-Inputs); Domäne `VGT-GEDEFENSE-INCIDENT-V2\0`; V2-Subkey KMAC256(`VGT-GEDEFENSE-KDF-V2\n`, Label `incident-v2`, L=64) | V2 HMAC-SHA-512 (128 hex); Chain-/Head-Layout unverändert | V1 HMAC-SHA-256 (64 hex) read-only im `GEDEFENSE_MAC_LEGACY_VERIFY`-Fenster; Mixed-Chain V1→V2 per Versions-Dispatch; kein Rewrite alter Zeilen | **implementiert + getestet** |
| Parser-Cells Go↔Rust (`control/internal/parsercells/` ↔ `rust/gedefense-cell-helper/src/protocol.rs`) | Tags `VGT5`/`VGT5R`; Domäne `VGT-GEDEFENSE-CELL-MAC-V2\0` | HMAC-SHA-512 (128 hex), beide Seiten gleichzeitig | kein Dual-Accept: Legacy-Tag/-Breite fail-closed (alter Helper ↔ neue Control Plane und umgekehrt) | **implementiert + getestet** (Vektoren in `docs/MAC-MIGRATION-GO-RUST.md`) |
| Deception-Canary-MAC (`control/xdr.go` / `deception.go`) | V2-Domänen, ephemeres Material | HMAC-SHA-256 auf KMAC256-Master-Key | kein Legacy nötig (in-memory) | unverändert; als letzter HMAC-SHA-256-Pfad dokumentiert (kein persistiertes Artefakt, Rotation bei Neustart) |
| StorageCipher v1 | `vgt-gedefense-aes256gcm-v1` | AES-GCM, v1-HMAC-KDF read-only | Fenster | unverändert (read-only im Fenster) |

### 11.1 Exakte Incident-V2-Konstruktion

```text
record_mac_version  = 2 (Feld `mac_version`; 0/1 = V1)
subkey_v2           = KMAC256(masterKey32, custom="VGT-GEDEFENSE-KDF-V2\n",
                              data="incident-v2", L=64)
mac_input_v2        = "VGT-GEDEFENSE-INCIDENT-V2\0" || prev_hash_ascii || 0x00
                      || u32be(record_version) || u32be(mac_version) || payload
hash_hex_v2         = lowercase_hex(HMAC-SHA-512(subkey_v2, mac_input_v2))   (128 Zeichen)
payload             = kanonisches JSON des Incident (ohne RecordHash)
```

V1 bleibt exakt byte-kompatibel: HMAC-SHA-256(masterKey, alte Domäne || prev || 0x00 || payload), 64 hex.
Kette, `previous`-Verkettung, AES-GCM-Head-Checkpoint, Strict-JSON-
(`DisallowUnknownFields`, Trailing-Reject), Reihenfolge- und 0600/Private-
Permissions-Semantik sind unverändert. V2 ist **nur** über neue Appends; die
V1-Historie bleibt bis zum Fensterschluss prüfbar, danach liefert der Loader
`ErrMACLegacyVerifyDisabled` und quarantänisiert fail-closed.

### 11.2 Remaining SHA-256 (bewusst, nicht schlüsselgebunden)

- Evidence-/Forensics-/Policy-/TUF-/Feed-Digests und Checksummen: Content-Digests,
  keine MACs.
- Behavior-Profil: bereits HMAC-SHA-512 (V2).
- StorageCipher-v1-Envelopes und Permit-/ReviewQueue-/Mitigation-/Settings-
  Preview-MACs: V2 migriert (AP5f/AP5f2), v1 nur read-only im Fenster.
- Deception-Canary: HMAC-SHA-256 auf KMAC256-Master-Key; ephemere, nicht
  persistierte MACs, Domänen bereits V2 — ein Verfahrenswechsel wäre ohne
  Migrationsnutzen, daher dokumentiert statt migriert.

### 11.3 Tests AP5f3

`control/mac_incident_test.go`: V2-Roundtrip, V1-Dual-Verify, Fensterschluss-
Reject (`errors.Is(ErrMACLegacyVerifyDisabled)`), Mixed-Chain V1→V2 (kein
Rewrite), Tamper/Reorder/Truncation/Head-Mismatch fail-closed, paralleles
Append/Verify (Race-fähig). `control/parser_cells_mac_v2_test.go` +
`rust/.../protocol_tests.rs`: byte-identische Cross-Language-Vektoren,
Legacy-Tag-/Breiten-Reject. Nachweise/Ausgaben siehe Bericht.
