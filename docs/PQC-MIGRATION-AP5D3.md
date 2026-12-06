# PQC-Migration AP5d3 — PermitV1, Witness, Boot-Baseline (Status)

**Stand:** 2026-12-03  
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 5 (B2d), `task-14`. Ergänzt `docs/PQC-MIGRATION.md`, das vom parallel laufenden AP5e-Agenten gepflegt wird (dieses Dokument wird vom Lead zusammengeführt).  
**Status:** **PermitV1 vollständig auf ML-DSA-87 V2 migriert und getestet.** Witness-Checkpoints und Boot-Baseline sind mit harter technischer Begründung und exaktem nächsten Schritt zurückgestellt (Abschnitte 3 und 4). Keine Sicherheitsinvariante wurde abgeschwächt.

## 1. PermitV1 — implementiert + getestet

### Wire-Format (additiv, signiert)

`PermitV1` erhält das additive Feld `signature_scheme` (omitempty, Teil der signierten Bytes):

| scheme | Verfahren | `signature`-Hex | `signer`-Hex |
|---|---|---|---|
| 0/1 (Legacy) | Ed25519 über `VGT-GEDEFENSE-PERMIT-V1\0 ‖ canonical` | 128 | 64 |
| 2 | ML-DSA-87 über `canonical` mit FIPS-204-Context `VGT-GEDEFENSE-PERMIT-V2` | 9254 | 5184 |

Das Feld `signature_scheme` ist in `permitSigningDocument` enthalten. Dadurch sind V2-Permits nicht per Ed25519 verifizierbar (Downgrade-Reject) und V1-Permits nicht durch bloßes Umlabeln aufwertbar (die signierten Bytes ändern sich). Die kanonischen Bytes selbst bleiben strukturell identisch; für Legacy-Permits (scheme 0) fehlt das Feld, die V1-Bytes bleiben byteidentisch.

### Key-Material

ML-DSA-87-Paar aus den Policy-Key-Pfaden, gleiche Schutzklasse wie die übrigen Runtime-Sites:

- `<policy signing key>.permit.mldsa87` — 32-B-Seed, StorageCipher-Envelope (0600; im expliziten No-Storage-Modus 0600-Datei wie der Legacy-Fallback)
- `<policy public key>.permit.mldsa87` — 2592-B-Anchor (0644, regular, kein Symlink, gegen den Seed gepinnt)
- Storage-Purpose: `permit-pqc-signing-key`; FIPS-204-Context: `VGT-GEDEFENSE-PERMIT-V2`

### Invarianten (unverändert)

- **„niemals AUTHORIZED unsigniert“**: unsigned ⇒ nur `ANALYST_MODE`; `validatePermitV1` lehnt `AUTHORIZED` ohne Signatur weiterhin ab.
- **Fail-closed:** ein vorhandener Verifier, der die Signatur ablehnt ⇒ `signature_invalid` (Permit wird verworfen, Tamper-Evidenz); kein Verifier verfügbar (kein Key, geschlossenes Legacy-Fenster, V2 ohne ML-DSA-Signer) ⇒ Demotion nach `ANALYST_MODE`, niemals Autorisierung.
- Store-/Binding-Validierung ist versionsbewusst (`verifyKey` 0/32 B, `signKey` 0/64 B bleiben; der neue `PQCSigner` wird über die Fassade validiert).
- Replay-/TTL-/Scope-/Nonce-Prüfungen und die Store-HMAC-Schicht wurden nicht verändert.

### Dual-Verify-Fenster

`GEDEFENSE_PQC_LEGACY_VERIFY` (Default an) steuert die V1-Verifikation. Neue Permits werden von einem Broker mit PQC-Signer immer V2 geschrieben; der Legacy-Ed25519-Signierpfad bleibt nur für kompatible/pre-migration Bindings (Tests, Altinstallationen) und schreibt V1-Permits, die im Fenster lesbar sind. Nach Fensterschluss werden V1-Permits demoted (oder verworfen) und nie autorisiert.

### Dateien

- `control/permit_types.go`: `signature_scheme` (Objekt + signiertes Dokument), versionsbewusste Signatur-/Signer-Längenvalidierung, Legacy-Verifier mit Fenster + V2-Ablehnung.
- `control/permit_broker.go`: `pqcSigner`-Feld, `permitBrokerBinding.PQCSigner`, Ableitung des PQC-Signers aus der Engine-Konfiguration (fail-closed: ohne Signer keine V2-Autorisierung).
- `control/permit_store.go`: Binding akzeptiert den PQC-Signer, Admit-Dispatch (V2/V1/Fenster), unverifiable-vs-invalid-Trennung, `SignatureStatus` berücksichtigt den PQC-Anker.
- `control/permit_store_lifecycle.go`: Upsert signiert bevorzugt V2 (`signPermitLocked`), sonst Legacy, sonst explizit unsigned ⇒ ANALYST.
- `control/pqc_permit.go` (neu): Signer-Ableitung, `SignPermitObjectV2`, `verifyPermitObjectV2`, Dispatch, Signatur-/Signer-Hexlängen.
- `control/pqc_permit_test.go` (neu): V2-Roundtrip/Reload (auch mit geschlossenem Fenster), Tamper/Downgrade/Mixed/Fremd-Key-Reject, V1-Dual-Verify + Fensterschluss, unsigned-AUTHORIZED-Reject.

### Tests

`go test -run 'Permit' -count=1 .` → **ok, Exit 0** (alle bestehenden Permit-Suites plus 4 neue V2-Suites und der Permit-Fuzz-Parser grün).

## 2. Restrisiken Permit

1. **Key-Rotation:** Der Verifier pinnt den aktiven ML-DSA-87-Anchor; ein Schlüsseltausch erfordert Re-Issue der Permits. Alte V2-Permits bleiben nur mit dem alten Anchor verifizierbar (Registrierung mehrerer Anchors = Folgeschritt, wie bei den anderen Runtime-Sites).
2. **Store-HMAC:** unverändert HMAC-SHA-256 (AP5f-Entscheidung: Permit-Store-HMAC zurückgestellt); die Integrität der Permit-Signatur hängt nicht davon ab.
3. **Legacy-Signierpfad:** bleibt für Bindings ohne PQC-Signer bestehen (Kompatibilität); in Produktionskonfigurationen mit Policy-Key-Pfaden wird der PQC-Signer abgeleitet, neue Permits sind dann strikt V2.
4. Vollständiger Suite-/Soak-Lauf auf Zielhardware bleibt Lead-Gate.

## 3. Witness-Checkpoints — zurückgestellt (harte technische Begründung)

**Blockiert durch das bestehende strikte Wire-Format, nicht durch Zeitmangel allein:** `witness_checkpoint.go` erzwingt eine exakte Feldliste (`witnessCheckpointFieldNames`), lehnt jedes unbekannte Feld ab und verlangt eine Ed25519-Signatur (128 Hex) in `ValidateWitnessCheckpoint`. Ein ML-DSA-87-V2-Checkpoint braucht daher ein **zweites, eigenes Schema (`vgt-gedefense-witness-checkpoint-v2`) mit eigener Feldliste, Payload-Kanonisierung, Signaturlängen-Validierung und Decoder-Dispatch** — plus Public-Key-Plumbing durch `VerifyWitnessExport`/`VerifyWitnessCheckpointJSON` (externer Air-Gap-Import) und den Ledger-/Engine-Signer. Ein additiv-optionales Feld würde von alten, strikten Lesern verworfen und den Export-/Import-Vertrag brechen; ohne die zweite Schema-Version wäre die Migration halb verdrahtet.

**Exakter nächster Schritt:** (1) `WitnessCheckpointSchemaV2` + `witnessCheckpointV2FieldNames` (`…, signature_algorithm, signing_key_id`) + schema-dispatchender Decoder/`Validate`; (2) Payload-V2 inkl. dieser Felder; (3) `SignWitnessCheckpointV2(checkpoint, *runtimePQCSigner)` mit Context `VGT-GEDEFENSE-WITNESS-CHECKPOINT-V2` und `code signWitnessCheckpointForLedger` (Signer aus `<evidence-key>.witness.mldsa87`); (4) `VerifyWitnessCheckpoint`/`VerifyWitnessExport` akzeptieren 2592-B-ML-DSA-Anchor (Schema-Dispatch, V1-Ed25519 nur im Fenster); (5) Call-Sites `witness_engine.go` (2×), `witness_priority.go` (1×), `main_runtime.go`; (6) Tests: V2-Roundtrip/Export, V1-Dual-Verify, Fensterschluss, Mixed/Tamper, **Push-Prioritäts-/Outbox-Regression** (unverändert). Die Prioritäts-/Outbox-Logik selbst bleibt dabei unangetastet.

## 4. Boot-Baseline (local/TPM) — zurückgestellt (harte technische Begründung)

**Kein Writer/Provisioner im Repository:** Die Baseline-Dateien (`/var/lib/vgt/gedefense/boot-baseline.json`, `.sig`, `/etc/vgt/gedefense/boot-baseline.ed25519.pub`) werden ausschließlich außerhalb des Go-Baums erzeugt (Operator-/Installationsprozess; in `packaging/`/`scripts/` gibt es keinen Writer, nur Verifikation/Konstanten in `control/boot_trust_local.go`). Eine V2-Umstellung der Verifikation ohne produktiven V2-Writer würde neue Baselines mit altem Format weiter erzeugen (Ed25519-only) — genau das ist laut Task verboten; das Ed25519-Format ist zudem als „Operator-Key + detached signature + ssh-ed25519-Pubkey“ fest in `boot_trust_local.go`/Tests dokumentiert und der TPM-Attestierungspfad (`boot_trust_tpm.go`) nutzt eine eigene Manifest-/PCR-Signaturkette.

**Exakter nächster Schritt:** (1) V2-Baseline-Format definieren: `boot-baseline.json` bleibt unverändert, detached Signaturdatei wird zu einem versionierten Envelope `{"schema":"vgt-gedefense-boot-baseline-sig-v2","algorithm":"ml-dsa-87","key_id":…,"created_at":…,"signature":<base64url>}`; (2) `boot_trust_local.go`: Schema-Dispatch der Signaturdatei (V2 → 2592-B-Anchor `boot-baseline.mldsa87.pub`, V1 → ssh-ed25519/hex nur im Fenster), Claim-Level/Fail-closed-Verhalten unverändert; (3) Go-Helper `SignLocalBootBaselineV2` (auditierbar, auch vom Provisioner aufrufbar) + Operator-Doku; (4) TPM-Pfad: Attestierungs-**Signatur**-Ebene auf denselben Anchor umstellen, PCR-/Quote-Algorithmus unverändert, synthetische Unit-Tests; (5) Provisioner minimal anpassen (derzeit extern — Ort im Installationsprozess verifizieren, dann `scripts/` minimal). Live-TPM bleibt NOT_TESTED (nur synthetisch).

## 5. Verbleibende, nicht schlüsselgebundene SHA-256-Nutzung

Unverändert: Evidence-/Chain-Digests, TUF-/Feed-Prüfsummen, Case-Fingerprints, Boot-Baseline-Digests. Diese sind Content-/Chain-Integrität, keine MACs/KDFs; dokumentiert in `docs/MAC-AND-KDF-MIGRATION.md`.

## 6. Nachweise

`go build ./...` Exit 0; `go vet ./...` Exit 0; `go test -run 'Permit' -count=1 .` Exit 0; `gofmt -l` auf den geänderten/neuen Dateien leer. Kein vollständiges `go test ./...` (Lead-Gate). Keine git-Mutationen, keine externen Module.
