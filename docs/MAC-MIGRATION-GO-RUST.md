# MAC-Migration Go ↔ Rust (AP5f3) — VGT5/HMAC-SHA-512 Parser-Cells

**Stand:** 2026-12-03
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 5 (B2c), AP5f3; ergänzt `docs/MAC-AND-KDF-MIGRATION.md`.
**Scope:** Cross-Language-MAC des privilegierten Parser-Cell-Protokolls
(`control/parser_cells_client.go` ↔ `rust/gedefense-cell-helper/src/protocol.rs`).

---

## 1. Entscheidung und Versionierung

| Element | V1 (alt) | V2 (neu) |
|---|---|---|
| Request-Tag | `VGTGC2` | **`VGT5`** |
| Response-Tag | `VGTGC2R` | **`VGT5R`** |
| MAC-Verfahren | HMAC-SHA-256 | **HMAC-SHA-512** |
| MAC-Länge | 64 hex | **128 hex** |
| MAC-Domäne | keine (nur Tag im Input) | **`VGT-GEDEFENSE-CELL-MAC-V2\0`** (vor dem Feld-Input) |
| Eingabe | `tag ␟ id ␟ ts ␟ command ␟ b64` (Request) bzw. `tag ␟ id ␟ status ␟ b64` (Response) | identisch, mit Domäne davor |

Begründung: Das Protokoll ist ein Cross-Komponenten-Vertrag zwischen Go
(Control Plane, unprivilegiert) und Rust (privilegierter Helper). HMAC-SHA-512
ist in beiden Toolchains ohne neue Abhängigkeiten verfügbar (`crypto/hmac` +
`crypto/sha512`; `hmac` + `sha2`-Crate, bereits im Lockfile), liefert ein
64-Byte-Tag und ist konsistent mit den übrigen AP5-V2-MACs. Die Wire-Version
wird über Tag **und** Domäne getrennt, sodass alte und neue Frames sich nie
gegenseitig authentifizieren; ein Downgrade ist fail-closed, keine stillen
Fallbacks.

## 2. Exakte Konstruktion (byte-identisch)

Sei `key` der 32-Byte-HMAC-Key aus der gepackten Zell-Helper-Key-Datei,
`SEP = 0x1f`.

```text
DOMAIN  = "VGT-GEDEFENSE-CELL-MAC-V2\x00"          (Bytes inkl. NUL)
REQ_IN  = "VGT5"  SEP id SEP ts SEP COMMAND SEP b64url(payload)
RESP_IN = "VGT5R" SEP id SEP status SEP b64url(payload)
MAC     = HMAC-SHA-512(key, DOMAIN || REQ_IN)      (Response analog)
Wire    = <IN> SEP lowercase_hex(MAC) "\n"         (128 Hex-Zeichen)
```

Unverändert gegenüber V1: Unix-Socket, `peer_uid`-Prüfung, ±30 s Zeitfenster,
ID-Replay-Cache, kanonisches base64url, Feld-/Größenvalidierung, SCM_RIGHTS für
genau einen Export-FD, Zellen-Isolation/Sandbox/Rechte-Modell (keinerlei
Änderung an `sandbox.rs`, `seccomp.rs`, `lifecycle.rs`).

## 3. Cross-Language-Testvektor (pinned)

Fixpunkte (identisch in beiden Tests):

```text
key          = "0123456789abcdef0123456789abcdef"   (ASCII, 32 Bytes)
id           = "00112233445566aa"
ts           = 1700000000
command      = "CELL_CREATE"
payload      = profile=pdf-viewer ␟ input_token=ab*16 ␟ input_sha256=cd*32
               ␟ input_size=1234 ␟ ttl_seconds=120 ␟ max_rss_bytes=268435456
               ␟ max_pids=32
```

Ergebnisse (128 Hex, bytes = Tag):

```text
REQUEST_MAC  = e67a25be76dada5822856d9ab24b4a1ff831460df6ab521fc87e4ce084d50f96d38aacbd5d557685c81de9032ad3f3b41f3f8e41f3e802c9ff2fc50922766ef8
RESPONSE_MAC = 48cc934c54f36f3c2d28fbaa02bd0aafdf20a828f1554ce73922a7471c6bd9b31a59aa218efd1910813cde3b20ca01d9dd205e44cbb694c70a86c3f0831cabc3
```

Der Response-Vektor ist `VGT5R ␟ id ␟ OK ␟ b64url("burned=true")`; beide Tests
pinnen dieselben Hex-Werte:

- Go: `control/parser_cells_mac_v2_test.go::TestParserCellMACCrossLanguageVector`
- Rust: `rust/gedefense-cell-helper/src/protocol_tests.rs::cross_language_mac_vector_matches_go`

Zusätzlich prüfen beide Tests die AKZEPTANZ des jeweils authentifizierten
Frames (Go: `parseParserCellResponse`, Rust: `parse_request`/`parse_response`)
und die Fail-closed-Ablehnung von legacy Tag (`VGTGC2`/`VGTGC2R`) sowie von
64-Hex-SHA-256-Tags.

## 4. Kompatibilitätsmatrix (Fail-closed)

| Go (neu, VGT5) | Rust (alt, VGTGC2) | Ergebnis |
|---|---|---|
| sendet `VGT5` | erwartet `VGTGC2` | Helper: `BadRequest`/`BadMac`; keine Zellen-Ausführung |
| erwartet `VGT5R` | sendet `VGTGC2R` | Client: Protokollfehler, keine Antwortakzeptanz |
| `VGT5`+SHA-512 | `VGT5`+SHA-256 (64 hex) | Header-Validierung: falsche MAC-Länge ⇒ `BadMac` |
| `VGT5` ohne Domäne | `VGT5` mit Domäne | MAC-Mismatch ⇒ `BadMac`/`Protocol` |

Ein gemischter Rollout ist daher nicht möglich; Control Plane und Helper müssen
gemeinsam (Paket-/Crate-Version) aktualisiert werden. Ein alter Helper bleibt
für eine neue Control Plane funktional unsichtbar und umgekehrt (kein
Teil-Erfolg, keine unautorisierte Zellen-Aktion).

## 5. Tests und Nachweise

| Nachweis | Kommando | Ergebnis |
|---|---|---|
| Go-Vektor + bestehende Parser-Suiten | `cd control && go test -run 'TestParserCell' .` | Exit 0 |
| Rust-Vektor + komplette Crate | `cargo test -p gedefense-cell-helper` | 42 passed, 0 failed, 1 ignored |
| Rust-Core-Gegenprobe | `cargo check --locked -p gedefense-core` | Exit 0 (siehe Bericht) |
| Formatierung | `gofmt -w` (eigene Dateien), `cargo fmt`/rustfmt nur eigene Dateien | sauber |
| **NOT_TESTED** | echter privilegierter Helper-Prozess mit Unix-Socket + SCM_RIGHTS auf Host, echter XDR-/Zellen-Live-Lauf, Downgrade-Rollback auf alte Crate | dokumentiert |

## 6. Restpunkte / Risiken

1. **Gemeinsamer Rollout:** Control-Go und Helper-Rust müssen zusammen
   ausgeliefert werden; ein Downgrade einer Seite ist fail-closed (alte Frames
   werden nicht akzeptiert), erfordert aber ein kontrolliertes Paket-Rollback
   (beide Artefakte).
2. **Key-Material unverändert:** weiterhin 32 Byte, 0640 root:gedefense; keine
   neue Key-Datei. Rotation unberührt.
3. **STATUS-Seite:** absolute Fail-closed-Parität ist durch die Vektor- und
   Ablehnungstests belegt; ein echter Lauf gegen einen kompilierten Helper mit
   Socket/SCM_RIGHTS bleibt Host-Abnahme.
4. **Kein SHA-256-HMAC mehr** im Parser-Cell-Pfad; verbleibende SHA-256-Nutzung
   in GeDefense ist Content-/Integritätsdigest bzw. dokumentierter Legacy-Read
   (siehe `docs/MAC-AND-KDF-MIGRATION.md`).
