# Architektur-Entscheidungen (ADRs)

**Zweck:** Index der akzeptierten Architektur-Entscheidungen. Jede ADR beschreibt Kontext, Entscheidung, Konsequenzen und Belege; der Einzeiler ist nur eine Orientierung.

| ADR | Entscheidung | Status |
| --- | --- | --- |
| [`0001-dual-verify-pqc-migration.md`](0001-dual-verify-pqc-migration.md) | Dual-Verify für die PQC-Migration: ML-DSA-87 auf neuen Schreibpfaden, Ed25519 nur im befristeten Legacy-Fenster, fail-closed. | akzeptiert, umgesetzt |
| [`0002-vgt4-privilege-separation.md`](0002-vgt4-privilege-separation.md) | VGT4-Privilegienschichtung: Control Plane ↔ Core über authentisierten Unix-Socket/HMAC; der Core erzwingt eigene Grenzen. | akzeptiert, umgesetzt |
| [`0003-test-mode-block-without-ban.md`](0003-test-mode-block-without-ban.md) | Test-Mode `block_without_ban`: CIDR-/TTL-begrenzte Unterdrückung nur der persistenten IP-Sperre bei weiter aktiver Erkennung, Blocking und Evidence. | akzeptiert, umgesetzt |
| [`0004-go-internal-dag-composition-root.md`](0004-go-internal-dag-composition-root.md) | Go-`internal/`-DAG, Layer-2-Subordnung und Composition Root; `arch_boundaries_test.go` erzwingt die Schichtgrenzen. | akzeptiert; Welle 0–2C umgesetzt, Welle 3–5 geplant |
| [`0005-wave3a-compliance-parsercells-extraction.md`](0005-wave3a-compliance-parsercells-extraction.md) | Welle 3A: `internal/compliance` + `internal/parsercells`-Clientkern (stdlib-only, L3) ohne State-Hub-Umbau; Root-Adapter; gemessener SCC-Effekt. | akzeptiert, Welle 3A umgesetzt |
| [`0006-wave3b-capture-layer3-runtime-injection.md`](0006-wave3b-capture-layer3-runtime-injection.md) | Welle 3B: `internal/capture` (stdlib-only, L3) mit neutralem `Runtime`/Callback-Injection für flowguard/workerguard/sdNotify; Root-Adapter; 0660/SO_PEERCRED/Bounds unverändert. | akzeptiert, Welle 3B umgesetzt |
| [`0007-wave3c-internal-feeds-pure-core.md`](0007-wave3c-internal-feeds-pure-core.md) | Welle 3C: `internal/feeds` (Parser/Index/Token/Anti-Poisoning/LockState; L3, Stdlib+config+settings); FeedManager/Store/TUF bleiben Root; größte SCC 192→190. | akzeptiert, Welle 3C umgesetzt |
| [`0008-v7-glass-amethyst-ui.md`](0008-v7-glass-amethyst-ui.md) | V7-UI: Dark-Only Glass Amethyst (3 Editionen + Classic), Studio/Galerie/Wasserzeichen/i18n, Gateway-Login-Asset-Allowlist, CSP ohne unsafe-*. | akzeptiert, UI integriert |
| [`0009-wave3d-state-hub-and-engine-extraction.md`](0009-wave3d-state-hub-and-engine-extraction.md) | Welle 3D: Option D (DTOs/Ports/Statusquellen), Deception, Witness, GaiaCells, ParserCells, Lockdown, Feeds-TUF-Trust-Core; größte SCC 190→163. | akzeptiert, Welle 3D umgesetzt |
| [`0010-wave4-domain-extractions-l3.md`](0010-wave4-domain-extractions-l3.md) | Welle 4: Rest-Integrity, Kinetic, StyX, Titan, L7, XDR in Layer 3 (`21/21` L3-Pakete); größte SCC 163→96 (−50 % seit W2C). | akzeptiert, Welle 4 umgesetzt |
| [`0011-wave5-httpapi-layer4-and-v7-cut.md`](0011-wave5-httpapi-layer4-and-v7-cut.md) | Welle 5/5B: Layer-4 `internal/httpapi` (14 Module), 35-Compat-Audit, bewusste Vertagung von `cmd/gedefense-control`, Versionsschnitt `7.0.0`; größte SCC 96→94. | akzeptiert, V7.0.0 umgesetzt |

**Übergeordnet:** [`architecture/README.md`](../README.md) · [`docs/README.md`](../../README.md)
