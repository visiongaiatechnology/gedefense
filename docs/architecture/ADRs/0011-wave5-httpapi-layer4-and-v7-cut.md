# ADR 0011 — Welle 5/5B: Layer-4-HTTP-Schicht (`internal/httpapi`) & Version Cut `7.0.0`

- **Status:** akzeptiert, umgesetzt (Kern DONE_VERIFIED; `cmd/gedefense-control` bewusst vertagt)
- **Datum:** 2026-12-25
- **Commit-Reihe:** `e162f4f` … `13f25b0` (+ V7.0.0-Version-Cut)

## Kontext

Nach Abschluss von Welle 4 (`007d9a6`) waren alle 21 Layer-3-Domänen sauber isoliert, die HTTP-API-Infrastruktur (Response-Writer, Disclosure-Allowlist, Rate-Limit/Replay, RBAC-Typen/-Guards/-Krypto) sowie 12 Handler-Familien lagen jedoch noch direkt in `control/package main`. Gleichzeitig sollte der Versionsschnitt auf **7.0.0** ohne Risiko eines kaputten `cmd/gedefense-control`-Imports vorbereitet werden.

## Entscheidung

1. **Neues Layer-4-Paket `control/internal/httpapi/`** (`archRoleLayer4`, darf abwärts in L1–L3 importieren, niemals Root `package main`) mit 14 Modulen hinter schmalen Host-Ports:
   - Infrastruktur: `operator_messages.go`, `response.go`, `rate_limit.go`, `rbac_types.go`, `rbac_guard.go`, `rbac_crypto.go`, `exports.go`, `testhooks.go`, `httpapi_test.go`.
   - Handler-Familien & Formatter: `test_mode.go`, `undo.go`, `compliance.go`, `transactions.go`, `feeds.go`, `integrity.go`, `titan_styx.go`, `updates.go`, `kinetic.go`, `xdr.go`, `defense.go`, `permits.go`, `antispyware.go`, `metrics.go`.
   - Pure Root-Fassade: `control/httpapi_compat.go` (0 Root-Outbound-Kanten).
2. **Kein blindes Entfernen der 35 Compat-Fassaden:** Ein vollständiges Audit ergab 21/35 durch gepinnte `*_compat_test.go` abgesicherte Fassaden sowie 14 unpinned Zero-Logic-Adapter/Aliases für bestehende Root-Tests. Sie bleiben bestehen, um 200+ Testdateien nicht ohne funktionalen Gewinn umzuschreiben.
3. **`cmd/gedefense-control` bewusst noch nicht umgestellt:** `Makefile`, `scripts/checksec-gate.sh` und `scripts/oneclick-source-bootstrap-header.sh` bauen weiterhin `./control`, weil Go keinen Import von `package main` erlaubt und `server.go` (Mux), `server_handlers_middleware.go` (Audit-Literale), `server_handlers_web.go` (`//go:embed web`), `server_handlers_lifecycle.go`, `server_settings.go`, `server_temporary_allowlist.go`, `clientSnapshot`/`stream` sowie `xdr_*.go` als Kompositionswurzel in `control/` verbleiben.
4. **Kanonischer Versionsschnitt auf `7.0.0`:** `VERSION`, `control/main.go`, `control/cmd/gedefense-updater/main.go`, `gateway/main.go`, `rust/Cargo.toml`, `rust/Cargo.lock`, `packaging/arch/PKGBUILD`, `integration/astraeaos/contract.json`, `scripts/oneclick-installer-header.sh`, `scripts/oneclick-source-bootstrap-header.sh`. Das Legacy-Theme-Label `Classic 6.4.5` in `control/web/` bleibt als historischer Theme-Name unverändert.

## Konsequenzen (gemessen)

- **Architektur:** `TestArchitectureBoundaries` **39 Pakete (`layer1=6 layer2a=4 layer2b=2 layer2c=1 layer3=21 layer4=1 root=1 toolRoots=3 unclassified=0`), 140 Kanten (`root=34`, `non-root=106`), 0 Verletzungen**.
- **SCC (`depmatrix-after-w5b.tsv`):** `226/1178/127/96/103` → **`222/1141/125/94/101`** (**−4 Dateien, −37 Kanten, größte SCC `192 → 94` = −51,0 %** seit W2C).
- **API & Parität:** `TestAPIContractGolden` **164 auth / 5 public / 3 L7 / 15 gateway / 30+17 status keys**; `gegencheck`-Parität vs. `6.4.5` mit `195` echten Root + `35` Compat, **`484`** Dateien in `control/internal/`, `+12.673` Code-Zeilen, `Test*` `1993 → 2461` (`missing=0`), JSON `1840 → 1850` (`missing=0`), Routen `168 → 171` (`missing=0`), alle 14 Welle-5-/5B-Dateien `miss_fn=[]`, `miss_ty=[]`.
