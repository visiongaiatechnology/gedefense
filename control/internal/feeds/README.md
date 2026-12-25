# `control/internal/feeds` — Feed-Kernel (Welle 3C) + TUF-Trust-Core (Welle 3D-6 / S4g)

**Layer:** L3 (Domain Engine), Welle 3C + Welle 3D-6 (S4g). **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** ausschließlich Go-Standardbibliothek plus L1/L2: `internal/config` (`ThreatFeedSource`, `FeedAction`), `internal/settings` (`ThreatIntelFabricSettings`, `ThreatIntelValidationSettings`) und `internal/secguard` (`AtomicWriteFile` für den High-Water-Store). Kein Root (`package main`), kein L3-Peer, kein `pqc`-Import (PQC kommt als fail-closed Hook), kein `internal/state`, keine externen Abhängigkeiten, kein `go.mod`-Eingriff.

## Zweck

Der reine Threat-Intelligence-Feed-Kern aus `control/feeds_types.go`, `control/feeds_parser.go`, `control/feeds_reserved.go`, `normalizeThreatPrefix`/`parseThreatToken`/`isCloudMetadataNetip`/`threatTokenRegex` aus `control/feeds.go`, `classifyThreatLine` aus `control/threat_intel_fabric.go` sowie `feedTransientError`/`newFeedTransientError` aus `control/feeds_manager.go` ist 1:1 hierher gehoben. Typen, JSON-Tags/Feldreihenfolge, Fehlermeldungen, Bounds, Validierungs- und Anti-Poisoning-Logik sind unverändert.

**Welle 3D-6 (S4g)** hebt zusätzlich den TUF-Trust-Core und den signierten Feed-Manifest-Kern aus sechs Root-Dateien hierher (Option B2): `tuf_manifest.go`, `tuf_manifest_verify.go`, `tuf_guard.go` (pure Teile), `tuf_regex.go`, `tuf_epoch.go` (High-Water-Store) und `feeds_manifest.go` (pure Teile). Die Originalnamen der Implementierung bleiben als Audit-Anker stehen; `control/tuf_compat.go` hält die historischen `package main`-Namen als echte Aliase und dünne Delegations-Wrapper, `control/tuf_compat_test.go` ist eine reine Test-only-Fassade.

| Datei | Inhalt |
| --- | --- |
| `types.go` | Paketdoku; `ThreatIntel*Exception`-Hierarchie + Konstruktoren; Schema-/Kernel-/State-Konstanten; State-Envelope, Integrity-Event, Signatur-Domäne; `FeedGenerationState`, `ComputeFeedStatus`, `ThreatIntelPersistentState` |
| `lock.go` | `LockState` mit `TryLock`/`Unlock`/`Status`: TTL (15 min), Live-Owner-Schutz (Invariant 6), Crash-Recovery; injizierbare Uhr für deterministische Tests |
| `token.go` | `ParseThreatToken`, `IsCloudMetadataNetip`, Token-Regex-Whitelist; Längenbound 3..49, `netip`-Validierung, IPv4-Mapped-Normalisierung, Anti-Poisoning |
| `prefix.go` | `NormalizeThreatPrefix` (IPv4-gemapptes IPv6 → kanonisches IPv4, `/96`-Grenze, Maskierung) |
| `reserved.go` | FIND-010: `threatReservedPrefixes` (22 Netze), `ThreatPrefixTooBroad` (/16 IPv4, /32 IPv6), `ThreatPrefixTouchesReserved` (Overlap, nicht Basisadresse) |
| `classify.go` | `ThreatLineKind` + `ClassifyThreatLine` (Policy-Familienfilter, Kommentar-/Leerzeilen, Anti-Poisoning bleibt unbedingt) |
| `index.go` | `ThreatIndex`/`NewThreatIndex`, `Replace`, `ContainsString`, `Count`, `Fingerprint`, `Generation`; `ComputeFingerprint`; `MaskIPv4`/`MaskIPv6` |
| `parser.go` | `ParseThreatLine`, `ParseJSONThreatFeed`, `CollectJSONThreatEntries`, `CouldBeNetworkToken`, `ThreatFeedStats`, `ParseFeedRaw`, `FinalizeThreatFeed` |
| `transient.go` | `TransientError` + `NewTransientError` (Root-Alias `feedTransientError`/`newFeedTransientError`) |
| `tuf_manifest.go` | S09-Envelope-Typen (`TUFError`, `TUFReason*`, `TUFLimits`, `TUFRoleDocument`, `TUFSignedManifest`, `TUFManifestEnvelope`, `TUFTrustSet`, `TUFVerifiedManifest`), Schema-/Rollen-/Max-Konstanten, `TUFVerifyOptions` inkl. der zwei fail-closed Root-of-Trust-Hooks `HybridRootVerifier` + `LegacyEd25519Allowed` |
| `tuf_manifest_verify.go` | Strikter Parser (`parseTUFManifestEnvelope`, kanonisches JSON, bounded 4 MiB), Rollen-/Threshold-Verifier (`verifyTUFManifestEnvelope`, 2-of-3 Ed25519), `readTUFManifestFile`, `tufFeedManifestContentDigest`; PQC/legacy ausschließlich über die Options-Hooks |
| `tuf_guard.go` | Semantischer Anti-Poisoning-Guard: Schutztypen/-snapshot, Limits (20 % Diff-Budget), Immutable-Zone (`/proc`, `/sys`, sshd, systemd, kernel, GeDefense/VGT), Global-Allow-Ablehnung, `GuardTUFProtectionUpdate`, `TUFSecurityStatus`, `TUFBlockedEvent`, R5-/Capability-Konstanten |
| `tuf_regex.go` | Deterministischer RE2-Komplexitätsbudget-Estimator (`TUFRegexBudget`, `estimateTUFRegexBudget`) und `validateTUFRegexPattern` (Länge, Nesting, Repeat, Amplification) |
| `tuf_epoch.go` | Persistenter Anti-Rollback-High-Water-Store: `TUFHighWaterRegister`, HMAC-SHA256 mit Domänen-Tag, 0600-Dateipaare, `Load`/`Commit`, `secguard.AtomicWriteFile`; kanonisches JSON, Key-Erzeugung mit `O_EXCL`, Owner-/Symlink-/Größen-Checks |
| `feeds_manifest.go` | Signierter Feed-Manifest-Kern (F-03/CHAIN-009): Schema/Bounds, `threatFeedManifestEntry`/`-Document`/`-Message`/`-Certificate`, `parsePinnedFeedSigningKeys`, `threatFeedManifestMessageFor`, `readFeedManifestRaw`, `parseSignedFeedManifestDocument`, `verifyFeedManifestSignature`, `validateSignedFeedManifestIntegrity`, `validateSignedFeedManifest`, `checkManifestRollback`; `FeedAction` aus `internal/config` |
| `tuf_export.go` | Export-Oberfläche für die Root-Fassade: Typ-/Const-Aliase und Einzeilen-Wrapper für die historischen unexportierten Namen; die Audit-Anker (`verifyTUFManifestEnvelope`, `parseTUFManifestEnvelope`, `tufSignatureThreshold`, …) bleiben in den Originaldateien |

`ThreatIntelLock` selbst bleibt als dünner Root-Adapter in `control/feeds_compat.go`: Der eingefrorene Root-Test `feeds_sync_test.go` manipuliert `lock.mu`, `lock.active`, `lock.acquiredAt` und `lock.persistedAt` direkt. Der Adapter hält Mutex und Legacy-Felder, delegiert aber **jeden** Zustandsübergang an `feeds.LockState`; im Root liegt keine TTL-/Owner-/Recovery-Logik.

## Vertrauensgrenze

- **Feed-Parser rein:** kein Netzwerk, kein Socket, kein Prozess; `ParseFeedRaw` verarbeitet ausschließlich den übergebenen Byte-Slice; `ParseJSONThreatFeed`/`CollectJSONThreatEntries` lesen nur den übergebenen `io.Reader` (kein eigener Dial/Read-Loop). Kein `FeedManager`, kein State-/Snapshot-Hub.
- **TUF-Trust-Core:** liest ausschließlich lokal begrenzte Dateien (Envelope ≤4 MiB, High-Water-Register ≤64 KiB, Manifest ≤1 MiB) über `os.Lstat`+`os.ReadFile`/`os.Open` mit Regulär-/Nicht-Symlink-/Rechte-/Owner-Checks; schreibt nur das High-Water-Register und dessen HMAC-Key atomar über `internal/secguard.AtomicWriteFile` (0600, mkdir 0700). Kein HTTP, kein Dial, kein Feed-Fetch, keine URL-Auflösung.
- **PQC-Hooks fail-closed:** `HybridRootVerifier == nil` → `TUFReasonPQCRequired` für hybride Envelopes; `LegacyEd25519Allowed == false` → `TUFReasonPQCRequired` für Legacy-V1 ohne PQC; V2 ohne PQC → `TUFReasonPQCRequired`. Ein vorhandener, aber fehlschlagender Hybrid-Verifier wird nie auf den Legacy-Pfad heruntergestuft. Die Bibliothek liest **keine** Umgebungsvariable und importiert **kein** `pqc`; der Root-Helfer `tufRootVerifyOptions` in `control/tuf_gate.go` setzt beide Hooks pro Aufruf (`verifyRootHybridEnvelopeJSON(pqc.DomainTUFRoot, …)` + `rootLegacyVerifyEnabled()`). Defaults in `internal/feeds` sind strikt abweisend.
- **Bounds:** Scanner-Zeilenlimit 64 KiB (`sc.Buffer(..., 64*1024)`), `maxEntries`-Abbruch in Text-/JSON-Pfad, `maxEntries < 1` → `ThreatIntelValidationException("feed entry bound is not configured")`; Tokenlänge 3..49; `CouldBeNetworkToken` ≤128 Zeichen; JSON-Metadaten werden von adressförmigen Kandidaten getrennt; Pure-Noise-Dokumente bleiben ein Validierungsfehler. `MaxThreatIntelStateBytes` (96 MiB) ist als Konstante dokumentiert; das State-Datei-I/O bleibt Root (`feeds_store.go`, `readBoundedPrivateFile`).
- **Anti-Poisoning (FIND-010, unverändert):** reservierte Netze inkl. Loopback, RFC1918, CGNAT, Link-Local/Metadata, Multicast, Benchmark/Documentation-Space, Unspecified, IPv4-Mapped; Prefixbreite mindestens /16 (IPv4) bzw. /32 (IPv6); Overlap-Erkennung; Cloud-Metadata (`169.254.169.254`, `100.100.100.200`, `168.63.129.16`, `fd00:ec2::254`) zusätzlich explizit; IPv4-Mapped `::ffff:a.b.c.d/128` wird kanonisch als IPv4 indiziert. Die Allowlist-Präzedenz-Invariante bleibt: ein Token wird nicht verworfen, nur weil eine Allowlist-Adresse darin liegt.
- **Validierungspolitik (unverändert):** Malformed-Grenze (`Malformed*1000 > limit*Candidates`), Mindest-Akzeptanzquote (`acceptedPermille < minimum`), Familienfilter (`IPv4Enabled`/`IPv6Enabled`), `GenerationPolicy` bleibt Root (`shouldAdvanceGeneration`).
- **State-Signaturdomäne:** `ThreatIntelStateSignatureMessage` präfixt `vgt-gedefense/threat-intel-state/v1\x00`; Signaturprüfung/Schlüssel/Manifest-Anchor bleiben Root (`feeds_store.go`).
- **TUF-Semantik-Guard:** rein lokal und signaturunabhängig; `ThreatPrefixTooBroad`/`ThreatPrefixTouchesReserved` kommen aus demselben Paket (`reserved.go`). Keine State-/Core-/Evidence-/Response-Ports.

## Was im Root bleibt (Residual, ehrlich)

- **FeedManager/Sync/Transport:** `feeds.go` (HTTP-Client, `Proxy: nil`, `DialContext`-SSRF-Policy, Redirect-Policy, `validateFeedSourceURL`, TUF-Gate-Glue, `FeedManager`), `feeds_manager.go` (Fetch/Retry/Pipeline), `feed_signing_verify.go`, `feed_tuf_manifest.go`, `threat_intel_fabric.go`, `tuf_shadow.go`.
- **Persistenz/State/Apply:** `feeds_store.go` (State-Envelope-/Quarantäne-Datei-I/O), `feeds_apply.go` (Kernel-Apply/Rollback), Handler/Server/State/Snapshot/Settings/Config/XDR.
- **TUF-Gate:** `tuf_gate.go` bleibt vollständig Root (Gate/Commit-Orchestrierung, Status/Capability, `tufRootVerifyOptions`-Hook-Helfer); der Verifier-Aufruf geht über `feeds.VerifyTUFManifestEnvelope(..., tufRootVerifyOptions(TUFVerifyOptions{...}))`.
- **TUF-/Manifest-Residual:** `tuf_guard.go` hält nur `TUFBlockedStateEvent`, `SetTUFEventSink`, `emitTUFStateEventLocked`; `tuf_epoch.go` nur `cloneFeedGenerationStateForRollback`, `snapshotLastKnownGoodLocked`, `restoreLastKnownGoodLocked`; `feeds_manifest.go` nur die fünf `FeedManager`-Methoden `signingConfig`, `readSignedFeedManifest`, `verifyFeedArtifact`, `verifyFeedItemsDigest`, `verifySignedKernelGenerationsLocked`.
- **Root-Fassaden:** `control/feeds_compat.go` (Welle 3C, unverändert) und neu `control/tuf_compat.go` (183 Z., Typ-/Const-Aliase + dünne Delegations-Wrapper, **0 Root-Outbound**). `control/tuf_compat_test.go` ist test-only: historische unexportierte Namen, `verifyTUFManifestEnvelope`-Hook-Wrapper, Alias-/Const-/Hook-Pins. Keine Verifikations-, Guard-, Parser- oder Persistenzlogik in den Fassaden.

### Altname → neue Oberfläche (Welle 3D-6)

| Alt (`package main`) | Neu (`internal/feeds`) |
| --- | --- |
| `TUFError`, `TUFLimits`, `TUFRoleDocument`, `TUFSignedManifest`, `TUFEnvelopeSignature`, `TUFHybridRootSignature`, `TUFManifestEnvelope`, `TUFTrustSet`, `TUFVerifyOptions`, `TUFVerifiedManifest`, `TUFProtectionKind`, `TUFProtectionEntry`, `TUFProtectionSnapshot`, `TUFSemanticGuardLimits`, `TUFSecurityStatus`, `TUFBlockedEvent`, `TUFRegexBudget`, `TUFHighWaterRegister`, `TUFHighWaterStore`, `threatFeedManifestEntry`, `threatFeedManifestDocument`, `threatFeedCertificate` | gleichnamige (teils exportierte) Typen; Root-Aliasse in `control/tuf_compat.go` |
| `TUFReason*` (16 Codes), `TUFKind*` (11), `TUFR5IsolationShadow`/`TUFR5HelperPending`, `TUFCapabilityAvailable`/`TUFCapabilityUnavailable`, `tufEnvelopeSchema`/`V2`, `tufRoleSchema`, `tufManifestFilename`, `tufRequiredRoleKeys`, `tufSignatureThreshold`, `tufMaxEnvelopeBytes`, `tufRoleRoot/Content/Snapshot`, `tufHighWaterSchema`, `tufHighWaterFile`, `tufHighWaterKeyFile`, `tufBlockedEventLimit`, `threatFeedManifestSchema`, `maxThreatFeedManifestBytes` | `TUFReason*`, `TUFKind*`, `TUFR5*`, `TUFCapability*`, `TUFEnvelopeSchema`/`V2`, `TUFRoleSchema`, `TUFManifestFilename`, `TUFRequiredRoleKeys`, `TUFSignatureThreshold`, `TUFMaxEnvelopeBytes`, `TUFRoleRoot/Content/Snapshot`, `TUFHighWaterSchema`, `TUFHighWaterFile`, `TUFHighWaterKeyFile`, `TUFBlockedEventLimit`, `ThreatFeedManifestSchema`, `MaxThreatFeedManifestBytes`; Root-Const-Aliasse |
| `DefaultTUFLimits`, `DefaultTUFSemanticGuardLimits`, `GuardTUFProtectionUpdate`, `newTUFError`, `tufErrorReason`, `newTUFTrustSet`, `tufKeyID`, `parseTUFCanonicalTime`, `readTUFManifestFile`, `tufFeedManifestContentDigest`, `newTUFHighWaterStore`, `tufProtectionDiff`, `estimateTUFRegexBudget`, `parsePinnedFeedSigningKeys`, `threatFeedManifestMessageFor`, `readFeedManifestRaw`, `parseSignedFeedManifestDocument`, `verifyFeedManifestSignature`, `validateSignedFeedManifestIntegrity`, `validateSignedFeedManifest`, `checkManifestRollback` | `DefaultTUFLimits`, `DefaultTUFSemanticGuardLimits`, `GuardTUFProtectionUpdate` (exportiert); Export-Wrapper `NewTUFError`, `TUFErrorReason`, `NewTUFTrustSet`, `TUFKeyID`, `TUFTrustKeyForRole`, `ParseTUFCanonicalTime`, `ReadTUFManifestFile`, `ParseTUFManifestEnvelope`, `VerifyTUFManifestEnvelope`, `TUFFeedManifestContentDigest`, `NewTUFHighWaterStore`, `TUFProtectionDiff`, `EstimateTUFRegexBudget`, `ParsePinnedFeedSigningKeys`, `ThreatFeedManifestMessageFor`, `ReadFeedManifestRaw`, `ParseSignedFeedManifestDocument`, `VerifyFeedManifestSignature`, `ValidateSignedFeedManifestIntegrity`, `ValidateSignedFeedManifest`, `CheckManifestRollback`; Root-Wrapper delegieren |
| `verifyTUFManifestEnvelope`, `parseTUFManifestEnvelope`, `tufKeyID`, `tufProtectionDiff`, `estimateTUFRegexBudget`, `roles.trust.keyForRole` | Originalnamen bleiben als Audit-Anker in `tuf_manifest_verify.go`/`tuf_regex.go`/`tuf_epoch.go`/`tuf_guard.go`; Root-Tests nutzen die Test-only-Wrapper in `control/tuf_compat_test.go` (`verifyTUFManifestEnvelope` mit `tufRootVerifyOptions`, `tufTrustKeyForRole` an den zwei Schema-Testzeilen) |

`tufRootVerifyOptions` liegt bewusst **nicht** in der Compat-Fassade, sondern in `control/tuf_gate.go`; Produktionsaufrufer setzen die Hooks immer. `internal/feeds` exportiert die Hook-Felder, nicht die Root-PQC-Implementierung.

## Audit-Anker (Welle 3C + Welle 3D-6)

`scripts/audit/01_shell_and_secret_hygiene.sh` liest `control/feeds.go` **plus** alle `control/internal/feeds/*.go` (ohne `_test.go`) als eine Quellmenge; `scripts/audit/08_hardening_and_release.sh` liest die TUF-Dateien über explizite Pfade:

| Anker | Ort nach der Extraktion |
| --- | --- |
| `Proxy: nil`, `DialContext`, `validateFeedSourceURL`, `IsLoopback()`/`IsPrivate()`/… | `control/feeds.go`, `control/internal/feeds/token.go` (unverändert) |
| `TUF TUFSecurityStatus`, `tufFeedProtectionSnapshot`, `SetTUFEventSink`, `feed.poisoning_blocked`, TUF-Gate vor LKG-Promotion | `control/feeds.go` (unverändert; Audit 08 liest `feeds.go`) |
| `vgt-gedefense-tuf-manifest-v1`, `tufSignatureThreshold = 2`, `TUFReason*`, `TUFReasonPQCRequired` | `control/internal/feeds/tuf_manifest.go` |
| `func verifyTUFManifestEnvelope`, `func parseTUFManifestEnvelope`, `ed25519.Verify` | `control/internal/feeds/tuf_manifest_verify.go` |
| `immutable`, `0.0.0.0/0`, Guard-Funktionen | `control/internal/feeds/tuf_guard.go` |
| `vgt-gedefense-tuf-high-water-v1`, `tuf-high-water.json`, `tuf-high-water.key`, `hmac`, `0600`, `secguard.AtomicWriteFile` | `control/internal/feeds/tuf_epoch.go` |
| `r5_isolation=shadow`, `r5_helper_isolation=helper-pending` | `control/tuf_shadow.go` (unverändert Root) |
| `TestTufManifest*`, `TestTufGuard*`, `TestTufFeedBoundary*`, `TestTufHighWaterStore*` | Root-Tests unverändert (nur `tuf_manifest_schema_test.go` 2 Zeilen Helper) |
| `feeds_parser.go`/`feeds_types.go`/`feeds_reserved.go`; `tuf_manifest.go`/`tuf_manifest_verify.go`/`tuf_regex.go` (Root) | gelöscht; Inhalte in `internal/feeds/{parser,types,reserved,index,token,classify,lock,transient,prefix}.go` bzw. `internal/feeds/tuf_*.go` |

## Tests

```bash
cd control
go test -count=1 ./internal/feeds
go test -race -count=1 ./internal/feeds
go test -count=1 -run 'TUF|Tuf|Feed|Threat|Signed|Manifest|Epoch|Guard' .
go test -count=1 .
go vet ./...
```

Interne Tests: 10 `*_test.go`-Dateien (9 bestehende + neu `tuf_verify_hooks_test.go`), 47 Testfunktionen (43 bestehende unverändert + 4 Hook-Fail-closed-/Hook-Input-Tests): Token-/Injection-/Anti-Poisoning-Fälle, reservierte CIDRs + Overlap, Prefix-Matching, Klassifikation/Familienfilter, Zeilen-/JSON-Parser, 64-KiB-Zeilenbound, `maxEntries`, Malformed-/Acceptance-Ratio, Reader-Fehler (`TransientError`), `LockState` TTL/Live-Owner/Crash-Recovery, `ComputeFeedStatus`, Exception-Hierarchie, State-Signaturdomäne; neu: Legacy ohne Flag → `TUFReasonPQCRequired`, Hybrid ohne Hook → `TUFReasonPQCRequired`, fehlschlagender Hook wird nicht auf Legacy heruntergestuft, V2 ohne PQC → `TUFReasonPQCRequired`, Hook erhält kanonische `signed`-/Wrapper-Bytes. Die 103 bestehenden Root-Tests bleiben erhalten (98 Tests in 18 Dateien byte-identisch; nur `tuf_manifest_schema_test.go` zwei Zeilen `tufTrustKeyForRole`; `tuf_compat_test.go` ergänzt 2 Alias-/Hook-Parity-Tests). `feeds_compat_test.go` deckt weiterhin die 3C-Alias-/Konstanten-/Wrapper-/JSON-/Fehler-Identität und den Root-Lock-Adapter ab.
