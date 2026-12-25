# GeDefense 7.0 — Welle 0: Inventar der 33 UNGEKLÄRT-Kandidaten

**Stand:** 2026-12-23
**Repo/Branch:** `Linux/6.4.5-github` · `refactor/v7-modularization` · Basis `927a6ed`
**Grundlage:** Masterplan §0.5 und §11 #5; `ARCHITECTURE.md` §6.4 und §11 #5; Shared Task `task-3`
**Charakter:** Bestandsaufnahme. **Keine Codeänderung, keine Löschung, kein Commit, kein Push.** Diese Datei ist die einzige Änderung dieses Auftrags. „Entfernen-Kandidat“ ist ein Prüfauftrag für Welle 7, keine Freigabe.

---

## 1. Ergebnis auf einen Blick

| Primärklasse | Anzahl | Zeilen |
| --- | ---: | --- |
| `UI-aktiv` | 0 | — |
| `CLI/Operator-only` | 18 | T07, T08, T11–T23, W07, W08, W09 |
| `Gateway-intern` | 1 | T06 |
| `Test/Lab-only` | 3 | T02, T03, T05 |
| `Entfernen-Kandidat` | 11 | T01, T04, T09, T10, T24, W01–W06 |
| **Gesamt** | **33** | **24 Textscan-Kandidaten + 9 api.js-Wrapper** |

**Kernbefunde:**

1. **Kein einziger der 33 Kandidaten wird heute aus `control/web/**` aufgerufen.** Die JS-Textscan-Heuristik aus `ARCHITECTURE.md` §6.4 bestätigt sich bei kontextueller Prüfung: Alle 24 Textscan-Routen haben keinen Web-Treffer; bei allen 9 api.js-Wrappern existiert nur die Definition (plus ein wirkungsloser Import von `getRelease` in `protection.js`), kein View-/Init-Aufruf. `UI-aktiv = 0` ist daher keine Lücke der Suche, sondern das Ergebnis.
2. **Alle 9 api.js-Wrapper sind ungenutzt.** Bei W07–W09 (`auth/roles`, `release`, `xdr/update-window/override`) bleibt die Route eine belegte CLI-/Operator-API; nur der Wrapper ist ein Entfernen-Kandidat. Bei W01–W06 sind Wrapper und Route ohne Client; sie sind gemeinsam Entfernen-Kandidaten.
3. **Der größte Teil ist bewusst API-only:** drei Updater-Endpunkte, die Test-Mode-Trias, zwei Parser-Cell-Endpunkte, drei Witness-Endpunkte, die beiden StyX-Go-Evaluator-Routen, die Titan-Exec-Events und drei Operator-Routen mit totem Wrapper sind als CLI-/Operator-only eingeordnet. Sie dürfen nicht mit totem Code verwechselt werden.
4. **Elf Entfernen-Kandidaten** sind entweder ausdrücklich Legacy (vier Kinetic-Routen), ohne jeden Aufrufer und ohne Operator-Prozedur (fünf Textscan-Routen) oder beides zusammen mit einem toten Wrapper (Policy, Cells-Confinement). Vor einer Löschung ist der externe Consumer-/API-Zusagen-Check in Welle 7 zwingend (siehe §7 und §8).

---

## 2. Methodik und Klassenrubrik

### 2.1 Suchraum und Vorgehen

Für jede Route wurden nicht nur String-Treffer gezählt, sondern Registrierung, Handler und Kontext gelesen:

- **Registrierung und Handler:** `control/server.go` sowie die jeweils genannte Handler-Datei; bei Wrappern zusätzlich die Definition in `control/web/api.js` und alle Importe/Aufrufe im übrigen `control/web/**`.
- **Browser:** Suche nach Routenstring und Wrapper-Namen in `control/web/**` (JS, HTML, i18n). Treffer in `operations.js` (Pfad-Label für das Fortschritts-Overlay) und i18n sind **keine** Aufrufer. Views wurden bei unklarer Lage zusätzlich gelesen: `v61/v6-witness.js`, `v61/v6-cells.js`, `v61/v6-titan.js`, `kinetic.js`, `protection.js`.
- **Nicht-UI-Clients:** `gateway/**`, `control/cmd/**` (insbesondere `control/cmd/gedefense-updater`), `scripts/**`, `integration/**`, `packaging/**`, `benchmarks/**`, `desktop/**`, `rust/**`.
- **Tests:** `control/**/*_test.go` (Routen-HTTP-Tests, Engine-Tests), `gateway/**/*_test.go`, `control/cmd/**/*_test.go`.
- **Doku:** `AGENTS.md`, `docs/operations/OPERATIONS.md`, `ARCHITECTURE.md`, `docs/API-REFERENCE.md`, Feature-Dokumente (`POINT1`–`POINT4`, `UPDATER-WINDOW.md`, `V6.3.0-RBAC.md`), `CHANGELOG.md`, `setup-wizard.js`-Bedienhinweise.
- **Suchbegriffe:** exakte Routenpfade, Platzhalterformen (z. B. `/api/v1/parser-cells/`), Handler-/Client-Funktionsnamen, Wrapper-Namen (z. B. `getPolicy`, `getKineticMap`, `overrideUpdateWindow`).

**Wichtig für die Bewertung:** `docs/API-REFERENCE.md` ist ein Endpunktkatalog, kein Nutzungsnachweis. Ein reiner Katalogeintrag begründet weder einen Aufrufer noch eine Operator-Prozedur. Umgekehrt belegt eine Registrierung in `control/server.go` nur die Existenz, nicht die Nutzung.

### 2.2 Klassen (genau eine Primärklasse je Zeile)

| Klasse | Bedeutung in diesem Inventar |
| --- | --- |
| `UI-aktiv` | Wird aus dem ausgelieferten Browser-Code (`control/web/**`) aufgerufen; ein von einem View/Init aufgerufener `api.js`-Wrapper zählt als UI-Aufruf. |
| `CLI/Operator-only` | Kein UI-Aufruf, aber belegter Nicht-UI-Client (z. B. `gedefense-updater`) oder dokumentierte Operator-/API-only-Prozedur (Runbook, Feature-Doku oder ausdrückliche API-only-/Operator-only-Deklaration). |
| `Gateway-intern` | Wird vom Access-Gateway (`gateway/**`) selbst aufgerufen. |
| `Test/Lab-only` | Ausdrücklicher Test-, Benchmark- oder Lab-Harness-Zweck; keine Produktions-UI und keine reguläre Operator-Prozedur. |
| `Entfernen-Kandidat` | Kein belegter Aufrufer und keine dokumentierte Operator-/API-only-Prozedur; oder Wrapper nachweislich ungenutzt und Route legacy bzw. ohne Client. **Nur Kandidat** — vor Löschung externen Consumer und API-Zusage in Welle 7 prüfen. |

### 2.3 Konfidenz

| Stufe | Bedeutung |
| --- | --- |
| `hoch` | Direkter Aufrufer im Code (UI, Gateway, Updater) oder dokumentierte Operator-Prozedur mit konkretem Aufruf; Klassifikation eindeutig. Bei Entfernen-Kandidaten: Wrapper nachweislich ungenutzt und Route ausdrücklich legacy. |
| `mittel` | Ausdrückliche Feature-/Architektur-/Source-Doku oder Testnutzung, aber kein automatisierter In-Repo-Client; oder Legacy-/Redundanzbefund ohne direkten Aufrufer. |
| `niedrig` | Nur Handler-/Katalog-/Namensindiz; externer Verbraucher nicht verifiziert, Operator-Nutzung offen. |

### 2.4 Lesehilfe

- **T01–T24:** die 24 Textscan-Kandidaten aus `ARCHITECTURE.md` §6.4 in der dortigen Reihenfolge; `GET/POST /api/v1/styx/rules` und `GET/POST/DELETE /api/v1/test-mode` sind einzeln aufgeführt.
- **W01–W09:** die 9 ungenutzten `api.js`-Wrapper aus `ARCHITECTURE.md` §6.4 in der dortigen Reihenfolge.
- **Primärklasse** bezieht sich auf die **Route**. Bei W01–W09 steht zusätzlich in der letzten Spalte, ob der Wrapper selbst ein Entfernen-Kandidat ist und ob die Route trotzdem bleiben sollte.
- **Evidenz:** relevante Datei:Zeile; bei negativer Evidenz die geprüften Suchräume. Keine Geheimnisse, keine IP-Adressen und keine personenbezogenen Daten in diesem Dokument.

---

## 3. 24 Textscan-Kandidaten

| ID | Methode + Pfad | Primärklasse | Konf. | Evidenz | Begründung | Sekundär / offen / Welle-7-Hinweis |
| --- | --- | --- | --- | --- | --- | --- |
| T01 | `POST /api/v1/airlock/inspect` | `Entfernen-Kandidat` | mittel | Reg. `control/server.go:435`; Handler `control/server_handlers_xdr.go:290-331`; Doku nur `docs/API-REFERENCE.md:51`; kein Web-/Gateway-/Updater-/Script-Treffer; kein Routentest (nur Engine-Tests `control/airlock_test.go:27,184,226`). | Kein Aufrufer und keine dokumentierte Operator-Prozedur; der Endpoint inspiziert Dateien unter dem konfigurierten Staging-Root. In Welle 7 als Operator-API dokumentieren oder entfernen. | Offen: externer Operator-/Tool-Consumer nicht verifiziert. |
| T02 | `POST /api/v1/allowlist/temporary` | `Test/Lab-only` | mittel | Reg. `control/server.go:377`; Handler `control/server_temporary_allowlist.go:362`; Header `:4-17` („for measurement harnesses“); Test `control/server_temporary_allowlist_test.go:4-7,42-43` („benchmark-only“, „HardRed WAF measurement“); kein In-Repo-Harness-Treffer. | Ausdrücklich für eine TTL-begrenzte Benchmark-/Measurement-Harness gebaut; kein UI- oder regulärer Operator-Weg. Der Harness (RedHard) liegt nicht im Repo. | Sekundär: Security-Regressionstests. Offen: externer Aufrufer nicht verifiziert. |
| T03 | `POST /api/v1/allowlist/temporary/remove` | `Test/Lab-only` | mittel | Reg. `control/server.go:378`; Handler `control/server_temporary_allowlist.go:500`; Header `:4-17`; Test `control/server_temporary_allowlist_test.go:4-7,65,202,269`; kein Web-/Gateway-/Script-Treffer. | Gegenstück zu T02 für Benchmark-Harnesses; exakte Host-IP, TTL-begrenzt. Kein UI-/Operator-Standardweg. | Sekundär: Tests. Offen: externer Harness. |
| T04 | `GET /api/v1/chronos/status` | `Entfernen-Kandidat` | mittel | Reg. `control/server.go:436`; Handler `control/server_handlers_xdr.go:333-344`; Doku nur `docs/API-REFERENCE.md:62`; kein Web-/Gateway-/Updater-/Script-Treffer; kein Routentest (`control/chronos_fim_test.go` testet Engine, nicht Route). | Kein Aufrufer, keine Operator-Prozedur; reiner Katalog-Eintrag. Die Checkpoint-Phase wäre sonst nicht über `/status` sichtbar. | Offen: falls Diagnosebedarf, als Operator-API dokumentieren; sonst entfernen. |
| T05 | `POST /api/v1/deception/test-access` | `Test/Lab-only` | niedrig | Reg. `control/server.go:427`; Handler `control/server_handlers_xdr.go:230-262`; `ARCHITECTURE.md:927` („API-only“), `:2399`; `docs/API-REFERENCE.md:36`; kein Web-/Gateway-/Script-Treffer; kein Routentest; Engine-Tests `control/deception_test.go:44-57`. | Test-Hook: simuliert einen Canary-Zugriff für die Deception-Validierung. Kein Produktions-Workflow und kein In-Repo-Aufrufer. | Offen: falls kein Lab-Harness den Endpoint nutzt, ist er Entfernen-Kandidat. |
| T06 | `POST /api/v1/gateway/auth-denials` | `Gateway-intern` | hoch | Gateway `gateway/routes_proxy.go:616-655` (POST `:635`; `reportAuthDenial`-Aufrufe `:410,478,546`, `gateway/stepup.go:304`); Handler `control/server_handlers_middleware.go:469-497`; Reg. `control/server.go:437`; `ARCHITECTURE.md:2405`. | Das Gateway meldet fehlgeschlagene Operator-Anmeldungen und Origin-/Step-up-Verstöße an das signierte Evidence-Ledger (F-19); einziger bestätigter Aufrufer. | Kein UI-Aufruf; Gateway-Klasse. |
| T07 | `POST /api/v1/parser-cells/inputs` | `CLI/Operator-only` | hoch | Reg. `control/server.go:332`; Handler `control/parser_cells_api.go:151-209`; Operator-Ablauf `AGENTS.md:199`; API-Beschreibung `docs/POINT2-PARSER-CELLS.md:106`; Routentests `control/parser_cells_api_test.go:86-316`; UI `control/web/v61/v6-cells.js:34-35,172,198` nutzt nur status/list/burn/freeze/unfreeze. | Operator staged eine Probe (base64, decoded ≤8 MiB) als ersten Schritt; die Parser-Cells-View hat keinen Upload-/Open-Pfad. | Sekundär: Tests. Doku-Drift: `docs/API-REFERENCE.md:66` nennt `GET` statt `POST`. |
| T08 | `POST /api/v1/parser-cells/open` | `CLI/Operator-only` | hoch | Reg. `control/server.go:333`; Handler `control/parser_cells_api.go:213-236`; `AGENTS.md:199`; `docs/POINT2-PARSER-CELLS.md:106`; Routentests `control/parser_cells_api_test.go:189,201`; UI `control/web/v61/v6-cells.js:34-35,172,198` ohne Open-Aufruf. | Operator öffnet eine Zelle nach Profil-Setup (`input_token`, `sha256`, `size`, `ttl_seconds`); die UI deckt nur Lifecycle-Aktionen ab. | Sekundär: Tests; kein Web-Aufruf. |
| T09 | `GET /api/v1/platform/caps` | `Entfernen-Kandidat` | mittel | Reg. `control/server.go:425`; Handler `control/server_handlers_overview.go:393-399`; Doku nur `docs/API-REFERENCE.md:22`; Engine-Tests `control/platform_caps_test.go:10,44` (nicht Route); kein Web-/Gateway-/Updater-/Script-Treffer; kein Routentest. | Read-only-Plattformdiagnose ohne Aufrufer und ohne Operator-Prozedur; nur Katalog. | Offen: als Operator-API dokumentieren oder entfernen. |
| T10 | `GET /api/v1/responses` | `Entfernen-Kandidat` | mittel | Reg. `control/server.go:426`; Handler `control/server_handlers_overview.go:401-407`; `ActiveResponses()` nur dort und in Engine-Tests `control/response_engine_test.go:108`; **nicht** in `docs/API-REFERENCE.md`; kein Web-/Gateway-/Updater-/Script-Treffer; kein Routentest. | Keine Doku, kein UI-/CLI-Aufrufer; der Handler ist der einzige Produktionsaufrufer von `ResponseEngine.ActiveResponses()`. | Starker Entfernen-Kandidat, falls kein externes Monitoring den Endpoint nutzt. |
| T11 | `GET /api/v1/startup` | `CLI/Operator-only` | niedrig | Reg. `control/server.go:285`; Handler `control/server_handlers_integrity.go:54-64`; `CHANGELOG.md:801-802,835-836`; `docs/API-REFERENCE.md:22`; Startup-Feld zusätzlich im Status (`control/state.go:129-132`, `control/server_handlers_overview.go:110-116`); Tests `control/startup_status_test.go:6-79` nur Store/View. | Dedizierte API des Startup-Selfchecks („warum noch nicht armed?“) für API-Consumer/Operator; `/status` enthält dasselbe Feld. Kein In-Repo-Client. | Offen: als API-only dokumentieren oder mit `/status` konsolidieren. |
| T12 | `GET /api/v1/styx/rules` | `CLI/Operator-only` | mittel | Reg. `control/server.go:428`; Handler `control/server_handlers_titan_styx.go:22-33`; `docs/POINT3-EGRESS-BEACON.md:199`; `docs/API-REFERENCE.md:50`; In-Memory-Go-Evaluator `control/styx_egress.go:230-266`; keine Routentests, Engine-Tests `control/styx_egress_test.go:56-80`; `GoRuleCount` in Statusansicht `control/server_handlers_titan_styx.go:86-91`. | Legacy-API des Go-Evaluators (advisory, nicht Kernel-Policy); die Doku hält sie ausdrücklich unverändert. Kein Client. | Offen: Legacy-API behalten/dokumentieren oder in Welle 7 entfernen. |
| T13 | `POST /api/v1/styx/rules` | `CLI/Operator-only` | mittel | Reg. `control/server.go:429`; Handler `control/server_handlers_titan_styx.go:35-50`; `docs/POINT3-EGRESS-BEACON.md:199`; `docs/API-REFERENCE.md:50`; `control/styx_egress.go:230-266` (nur In-Memory, keine Persistenz); kein Web-/Gateway-/Script-Treffer; kein Routentest. | Operator kann In-Memory-Regeln des Go-Evaluators anlegen; alter Regelpfad neben der Kernel-StyX-Policy, kein UI-Client. | Offen: Kompatibilitätszusage oder Entfernen-Kandidat in Welle 7. |
| T14 | `GET /api/v1/test-mode` | `CLI/Operator-only` | hoch | Reg. `control/server.go:381`; Handler `control/server_test_mode.go:35-43`; Operator-Runbook `AGENTS.md:224-251`; `ARCHITECTURE.md:1326` (API-only), `:2126` (keine View), `:2768`; Routentests `control/test_mode_test.go:416-420`; keine Web-Treffer. | Dokumentierter API-only-Operator-Toggle für zeitlich begrenzte Test-Mode-Suppression; Status zusätzlich im `/status`-Feld. | Sekundär: Test/Lab (HardRed/Genesis); UI-Panel ist erst Welle-7-Vorschlag. |
| T15 | `POST /api/v1/test-mode` | `CLI/Operator-only` | hoch | Reg. `control/server.go:382`; Handler `control/server_test_mode.go:45-109`; `AGENTS.md:227-230`; `ARCHITECTURE.md:1326`; Routentests `control/test_mode_test.go:412-424`. | Operator aktiviert/aktualisiert Test-Mode per API mit CIDR, TTL und Reason; keine Web-View. | Sekundär: Test/Lab. |
| T16 | `DELETE /api/v1/test-mode` | `CLI/Operator-only` | hoch | Reg. `control/server.go:383`; Handler `control/server_test_mode.go:111-137`; `AGENTS.md:232-233,251`; `ARCHITECTURE.md:1326`; Routentests `control/test_mode_test.go:457-459`. | Operator beendet Test-Mode per API; explizit dokumentierter API-only-Ablauf. | Sekundär: Test/Lab. |
| T17 | `GET /api/v1/titan/exec/events` | `CLI/Operator-only` | mittel | Reg. `control/server.go:312`; Handler `control/server_handlers_titan_styx.go:125-138`; `docs/POINT1-TITAN-EXEC-GATE.md:186` (optional, API-only); `ARCHITECTURE.md:1009`; Routentests `control/titan_exec_api_test.go:215-280`; UI `control/web/v61/v6-titan.js:26` nutzt nur `/titan/exec/status`. | Bounded read-only Kernel-Entscheidungshistorie (max. 64 Einträge); ausdrücklich optionale API-only-Sicht, kein UI-Caller. | Sekundär: Tests; kein UI. |
| T18 | `POST /api/v1/updates/finalize` | `CLI/Operator-only` | hoch | Reg. `control/server.go:243`; Handler `control/update_finalize.go:263`; Updater-Client `control/cmd/gedefense-updater/window.go:206-212` (POST `:208`), Aufrufkette `:298-330` (`:311`), `apply.go:205`; Doku `docs/UPDATER-WINDOW.md:19,45-57,72`; Tests `control/update_finalize_test.go:188`, `control/cmd/gedefense-updater/window_test.go:199`. | Wird vom privilegierten A/B-Updater nach grünem Health-Gate aufgerufen; schließt das Fenster und stößt die autorisierte Release-Rebaseline an. | Kein Web-Aufruf. |
| T19 | `POST /api/v1/updates/window/close` | `CLI/Operator-only` | hoch | Reg. `control/server.go:242`; Handler `control/update_window.go:366`; Updater `control/cmd/gedefense-updater/window.go:214-220` (POST `:219`), `closeAbort` `:335-347` (`:341`), `apply.go:144,244`; `docs/UPDATER-WINDOW.md:19,41-43,72`; Test `control/cmd/gedefense-updater/window_test.go:197`. | Updater schließt das Fenster bei Rollback oder Fehler; Crash lässt es bis TTL offen. | Kein Web-Aufruf. |
| T20 | `POST /api/v1/updates/window/open` | `CLI/Operator-only` | hoch | Reg. `control/server.go:241`; Handler `control/update_window.go:224`; Updater `control/cmd/gedefense-updater/window.go:198-204` (POST `:200`), `openWindowBeforeCommit` `:260-294` (`:278`), `apply.go:118`; `docs/UPDATER-WINDOW.md:19,27-39,72`; Tests `control/update_window_test.go:114,218`, `control/cmd/gedefense-updater/window_test.go:194`. | Updater öffnet vor dem Slot-Swap ein signiertes, TTL-begrenztes Fenster; Voraussetzung für Finalize. | Kein Web-Aufruf. |
| T21 | `POST /api/v1/witness/challenge` | `CLI/Operator-only` | niedrig | Reg. `control/server.go:259`; Handler `control/witness_api.go:138-152` (Kommentar `:139` „operator-only“); `docs/POINT4-WITNESS.md:101`; Test `control/witness_api_test.go:343`; kein Web-/Gateway-/Script-Treffer; UI `control/web/v61/v6-witness.js:31-37,59,74` nutzt nur status/checkpoint/push; Push holt Challenge intern (`control/witness_engine.go:159-188`, `transport.Challenge` `:171`). | Handler nennt die Route operator-only; im Repo existiert aber kein Client und keine Operator-Prozedur. Der Push-Pfad nutzt die Route nicht. | **Offen:** tatsächlicher Client unklar; falls nicht bestätigt, Entfernen-Kandidat in Welle 7. |
| T22 | `GET /api/v1/witness/export` | `CLI/Operator-only` | mittel | Reg. `control/server.go:256`; Handler `control/witness_api.go:61-75`; `docs/POINT4-WITNESS.md:90,101,169,184` (Air-Gapped Mode B: erst Export, dann Import); Tests `control/witness_api_test.go:284,394`; kein Web-/Gateway-/Script-Treffer; UI `v61/v6-witness.js` ohne Export-Aufruf. | Dokumentierter Air-Gapped-Export (JSON + kompakte `vgtw1`-Form, Ziel ≤2 KiB); QR-/Offline-Tool ist Phase 2 und nicht im Repo. | Offen: kein In-Repo-Client/Tool. |
| T23 | `POST /api/v1/witness/import` | `CLI/Operator-only` | mittel | Reg. `control/server.go:260`; Handler `control/witness_api.go:154-187`; `docs/POINT4-WITNESS.md:91,101,169,184`; Tests `control/witness_api_test.go:403,407`; kein Web-/Gateway-/Script-Treffer. | Signierter Receipt-Import, gebunden an den letzten Export; dokumentierter Operator-Workflow im Air-Gapped-Betrieb. | Offen: kein In-Repo-Client/Tool. |
| T24 | `GET /api/v1/xdr/attack-stories` | `Entfernen-Kandidat` | mittel | Reg. `control/server.go:424`; Handler `control/server_handlers_xdr.go:264-288`; `docs/API-REFERENCE.md:39`; `docs/V6.4.1-PLAN.md:30,69` (Konzept); kein Web-/Gateway-/Script-Treffer; kein Routentest; `/status` entfernt AttackStory bewusst (`control/server_handlers_overview.go:72-80`, Test `control/status_readiness_test.go:127-205`); UI-Stories laufen über L7-/Forensik-/Overview-Endpoints (Kommentar `:74-77`). | Kein Aufrufer; vollständige Story ist über `/status` absichtlich entfernt und wird von der UI über eigene Endpoints gelesen. | Offen: externer Forensik-API-Consumer? |

---

## 4. 9 ungenutzte api.js-Wrapper

**Alle neun Wrapper sind ungenutzt.** Geprüft wurden nicht nur String-Treffer, sondern Importe und Aufrufe in `control/web/**`: nur `getRelease` wird in `control/web/protection.js:7` importiert und dort nie aufgerufen; alle anderen acht kommen ausschließlich an ihrer Definitionsstelle in `control/web/api.js` vor. `kinetic_ui_contract_test.go:20` verbietet die vier Kinetic-Altaufrufe sogar ausdrücklich als „legacy multi-request Kinetic polling path“.

| ID | Methode + Pfad | Primärklasse | Konf. | Evidenz | Begründung | Wrapper-/Welle-7-Hinweis |
| --- | --- | --- | --- | --- | --- | --- |
| W01 | `GET /api/v1/policy` | `Entfernen-Kandidat` | hoch | Wrapper `control/web/api.js:158` (`getPolicy`), kein Import/Aufruf; Reg. `control/server.go:339`; Handler `control/server_handlers_defense.go:351-353`; keine Routentests; kein Eintrag in `docs/API-REFERENCE.md`; Policy im Status (`control/state.go:95`, `ARCHITECTURE.md:2120`); kein Gateway-/Updater-/Script-Treffer. | Wrapper und Route ohne Client; Policy ist bereits im Status-Snapshot; die Route liefert zusätzlich Blocks. | **Wrapper entfernen: ja.** Route nur nach API-Zusage-Check entfernen; sonst als Operator-API dokumentieren. |
| W02 | `GET /api/v1/cells/confinement` | `Entfernen-Kandidat` | mittel | Wrapper `control/web/api.js:218` (`getCellConfinement`), kein Import/Aufruf; Reg. `control/server.go:293`; Handler `control/server_handlers_defense.go:167-174`; `docs/API-REFERENCE.md:65`; kein Web-/Gateway-/Script-Treffer; kein Routentest; keine Einbindung in `/status` (Suche nach `CellConfinement`/`confinement`). | Nur Wrapper plus Katalog; Auto-Confinement-Status ist sonst nicht über die API sichtbar. Falls Operator-Bedarf besteht, als API-only dokumentieren. | **Wrapper entfernen: ja.** Route: Entfernen-Kandidat. |
| W03 | `GET /api/v1/kinetic/status` | `Entfernen-Kandidat` | hoch | Wrapper `control/web/api.js:224` (`getKineticStatus`), kein Import/Aufruf; Reg. `control/server.go:392`; Handler `control/server_handlers_kinetic.go:180-186`; UI nutzt `getKineticLive` (`control/web/kinetic.js:6,80`); `control/kinetic_ui_contract_test.go:10-23` verbietet `getKineticStatus()` als Legacy; `docs/API-REFERENCE.md:47`; kein Routentest. | Ausdrücklich Legacy; durch `/api/v1/kinetic/live` ersetzt. Wrapper ungenutzt, Route ohne Client/Test. | **Wrapper + Route:** Entfernen-Kandidat (Route nur nach Consumer-Check). |
| W04 | `GET /api/v1/kinetic/events` | `Entfernen-Kandidat` | hoch | Wrapper `control/web/api.js:226` (`getKineticEvents`), kein Import/Aufruf; Reg. `control/server.go:394`; Handler `control/server_handlers_kinetic.go:188-213`; `kinetic.js:6,80` nutzt `getKineticLive`; `kinetic_ui_contract_test.go:20-23` verbietet `getKineticEvents()`; `docs/API-REFERENCE.md:47`; kein Routentest. | Legacy-Endpoint; der Handler liefert JSON, kein SSE. Doku-Drift: `docs/kinetic/architecture-boundary.md:71` nennt ihn noch als SSE-Stream. | **Wrapper + Route:** Entfernen-Kandidat. |
| W05 | `GET /api/v1/kinetic/sources` | `Entfernen-Kandidat` | hoch | Wrapper `control/web/api.js:227` (`getKineticSources`), kein Import/Aufruf; Reg. `control/server.go:395`; Handler `control/server_handlers_kinetic.go:215-248`; `kinetic.js:6,80` nutzt `getKineticLive`; `kinetic_ui_contract_test.go:20-23` verbietet `getKineticSources(`; `docs/API-REFERENCE.md:47`; kein Routentest. | Legacy-Endpoint; Quellen sind Teil von `/kinetic/live`. | **Wrapper + Route:** Entfernen-Kandidat. |
| W06 | `GET /api/v1/kinetic/map` | `Entfernen-Kandidat` | hoch | Wrapper `control/web/api.js:228` (`getKineticMap`), kein Import/Aufruf; Reg. `control/server.go:396`; Handler `control/server_handlers_kinetic.go:297-325`; `kinetic.js:6,80` nutzt `getKineticLive`; `kinetic_ui_contract_test.go:20-23` verbietet `getKineticMap()`; `docs/API-REFERENCE.md:47`; kein Routentest. | Legacy-Endpoint; die Karte wird aus `/kinetic/live` bzw. `/overview/threat-map` gespeist. | **Wrapper + Route:** Entfernen-Kandidat. |
| W07 | `GET /api/v1/auth/roles` | `CLI/Operator-only` | hoch | Wrapper `control/web/api.js:272` (`getRBACRoles`), kein Import/Aufruf; Reg. `control/server.go:265`; Handler `control/rbac.go:215-217`; `docs/operations/OPERATIONS.md:243`; `docs/V6.3.0-RBAC.md:52`; `docs/API-REFERENCE.md:11,24`; Routentests `control/rbac_test.go:716,743,749`; kein Web-Aufruf. | Route ist die dokumentierte Operator-/Auditor-Auskunft (Rollen, kritische Routen, Step-up-Vertrag); Wrapper ungenutzt. | **Nur Wrapper entfernen:** ja. Route behalten. |
| W08 | `GET /api/v1/release` | `CLI/Operator-only` | hoch | Wrapper `control/web/api.js:183` (`getRelease`), nur Import `control/web/protection.js:7`, dort kein Aufruf; Reg. `control/server.go:345`; Handler `control/server_handlers_defense.go:355-357`; `AGENTS.md:91`; `docs/TROUBLESHOOTING.md:47`; `docs/API-REFERENCE.md:27`; `ARCHITECTURE.md:810,2121` (toter Wrapper); kein Web-Aufruf. | Route wird in Operator-Checks/AGENTS/Troubleshooting genutzt; der Wrapper ist tot (nur Import). | **Nur Wrapper entfernen** (inkl. Import `protection.js:7`); Route behalten. |
| W09 | `POST /api/v1/xdr/update-window/override` | `CLI/Operator-only` | mittel | Wrapper `control/web/api.js:286` (`overrideUpdateWindow`), kein Import/Aufruf; Reg. `control/server.go:421`; Handler `control/server_handlers_permits.go:382-434`; `docs/API-REFERENCE.md:44`; Operator-Hinweis `control/web/setup-wizard.js:62,80`; kritische Route in `control/rbac.go:271`, `control/rbac_types.go:244`, `gateway/rbac.go:184`; RBAC-Tests `control/audit40_fixes_test.go:48`, `gateway/rbac_test.go:189`, `gateway/rbac_audit40_test.go:39`; kein Routentest/Client. | Kritischer manueller Operator-Override für ein signiertes Update-Window (Step-Up, Confirm-Phrasen); kein automatischer In-Repo-Aufrufer. | **Nur Wrapper entfernen:** ja. Route als Operator-API behalten/dokumentieren. Offen: manuelle Nutzung nicht telemetriert. |

---

## 5. Zusammenfassung je Klasse

### 5.1 `UI-aktiv` — 0

Keiner der 33 Kandidaten wird heute aus dem Browser aufgerufen. Positive Gegenproben:

- **Witness-UI** (`control/web/v61/v6-witness.js:31-37,59,74`) nutzt ausschließlich `witness/status`, `witness/checkpoint` und `witness/push`; `export`, `import` und `challenge` werden nicht berührt.
- **Parser-Cells-UI** (`control/web/v61/v6-cells.js:34-35,172,198`) nutzt status/list/burn/freeze/unfreeze; `open` und `inputs` nicht. Der Operator-Ablauf steht in `AGENTS.md:199` und `docs/POINT2-PARSER-CELLS.md:106`.
- **Titan-Exec-UI** (`control/web/v61/v6-titan.js:26`) nutzt nur `titan/exec/status`; `titan/exec/events` ist API-only (`ARCHITECTURE.md:1009`).
- **Kinetic-UI** (`control/web/kinetic.js:6,80`) nutzt für Telemetrie nur `kinetic/live` (plus den separaten Mutationsweg `kinetic/reconcile`); die vier alten Wrapper sind durch `control/kinetic_ui_contract_test.go:10-23` ausdrücklich als Legacy verboten.
- **Release-UI** nutzt `/status`, `/release/readiness`, `/release/transition`, `/release/emergency-stop*`; `getRelease` ist nur importiert (`protection.js:7`), nicht aufgerufen (`ARCHITECTURE.md:2121`).
- **Test-Mode** hat keine View (`ARCHITECTURE.md:2126`); im Web-JS gibt es keinen Treffer für `test-mode`/`test_mode`/`testMode`.

### 5.2 `CLI/Operator-only` — 18

| Gruppe | Zeilen | Beleg |
| --- | --- | --- |
| Updater (A/B-Release) | T18, T19, T20 | Echte POST-Aufrufe im Updater `control/cmd/gedefense-updater/window.go:200,208,219`; Aufrufkette in `apply.go:118,144,205,244`; Doku `docs/UPDATER-WINDOW.md`. |
| Test-Mode (API-only) | T14, T15, T16 | `AGENTS.md:224-251` (Operator-curl), `ARCHITECTURE.md:1326,2126,2768`; keine UI. |
| Parser Cells (Operator-Workflow) | T07, T08 | `AGENTS.md:199`, `docs/POINT2-PARSER-CELLS.md:106`; UI deckt nur Lifecycle ab. |
| Witness (Air-Gapped/Mode B) | T21, T22, T23 | `docs/POINT4-WITNESS.md:90-101,169,184`; T21 nur niedrige Konfidenz, kein Client gefunden. |
| Titan-Exec-Events (API-only) | T17 | `docs/POINT1-TITAN-EXEC-GATE.md:186`, `ARCHITECTURE.md:1009`; Routentests vorhanden. |
| StyX-Go-Evaluator (Legacy-API) | T12, T13 | `docs/POINT3-EGRESS-BEACON.md:199`; In-Memory-Regeln `control/styx_egress.go:230-266`; kein Client. |
| Startup-Selfcheck-API | T11 | `CHANGELOG.md:801-802,835-836`; Feld zusätzlich im Status (`control/state.go:129-132`); niedrige Konfidenz. |
| Operator-/Auditor-Routen mit totem Wrapper | W07, W08, W09 | `docs/operations/OPERATIONS.md:243`; `AGENTS.md:91`; `docs/TROUBLESHOOTING.md:47`; `setup-wizard.js:62,80`; `control/rbac.go:271`; jeweils Wrapper ungenutzt. |

**Nicht als UI-aktiv zählen:** Treffer in `operations.js`/i18n (nur Fortschritts-Labels) und bloße Erwähnungen in `setup-wizard.js` als Operator-Hinweistext.

### 5.3 `Gateway-intern` — 1

- **T06 `POST /api/v1/gateway/auth-denials`:** einziger nicht-UI-Client mit echtem HTTP-Aufruf außerhalb des Updaters: `gateway/routes_proxy.go:635`, ausgelöst durch `reportAuthDenial` (`:410,478,546`, `gateway/stepup.go:304`). Der Handler schreibt Authentifizierungs-Denials ins Evidence-Ledger (`control/server_handlers_middleware.go:469-497`).

### 5.4 `Test/Lab-only` — 3

- **T02/T03 `POST /api/v1/allowlist/temporary` und `/remove`:** Header `control/server_temporary_allowlist.go:4-17` bezeichnet sie als „TTL-bounded temporary management-allowlist entries for measurement harnesses“; Test `control/server_temporary_allowlist_test.go:4-7` nennt sie „benchmark-only“. Kein In-Repo-Harness; der externe RedHard-Harness ist nicht verifiziert.
- **T05 `POST /api/v1/deception/test-access`:** Canary-Testzugriff, API-only laut `ARCHITECTURE.md:927`; kein In-Repo-Aufrufer. Niedrige Konfidenz; falls kein Lab-Harness, Entfernen-Kandidat.

### 5.5 `Entfernen-Kandidat` — 11

| Gruppe | Zeilen | Gemeinsamer Befund |
| --- | --- | --- |
| Wrapper + Route ohne Client, ausdrücklich Legacy | W03, W04, W05, W06 | `kinetic_ui_contract_test.go:10-23` verbietet die vier Wrapper als Legacy; UI nutzt `getKineticLive` (`kinetic.js:6,80`); Handler liefern weiter JSON, aber kein Client/Test. |
| Wrapper + Route ohne Client, kein Katalog-/Runbook-Beleg | W01, W02 | `GET /policy` hat weder API-REFERENCE-Eintrag noch Test/Client; Policy steckt im `/status` (`state.go:95`). `GET /cells/confinement` steht nur im Katalog und hat keinen Client/Test. |
| Textscan-Route ohne Aufrufer und ohne Operator-Prozedur | T01, T04, T09, T10, T24 | `airlock/inspect`, `chronos/status`, `platform/caps`, `responses`, `xdr/attack-stories`: kein Web-/Gateway-/Updater-/Script-Treffer, kein Routentest, keine dokumentierte Operator-Prozedur. T10 fehlt sogar in `API-REFERENCE.md`. |

**Auffälligste Kandidaten:**

1. **Vier Kinetic-Legacy-Routen + vier Wrapper** (W03–W06): Der UI-Vertragstest bezeichnet den alten Pfad ausdrücklich als „legacy multi-request Kinetic polling path“; die aktuelle Kinetic-View liest Telemetrie ausschließlich über `/api/v1/kinetic/live` (der separate `POST /api/v1/kinetic/reconcile` bleibt). Die vier Routen stehen aber noch in `docs/API-REFERENCE.md:47` — Doku und UI-Vertrag driften auseinander.
2. **`GET /api/v1/policy`** (W01): Weder Wrapper noch Route haben einen Client; kein Test, kein Katalogeintrag; Policy ist bereits Teil des `/status`-Snapshots (`control/state.go:95`). Der Wrapper ist der klarste tote Wrapper im Set.
3. **`GET /api/v1/responses`** (T10): nicht in `API-REFERENCE.md`, kein UI-/CLI-/Gateway-Aufrufer, kein Routentest; `ResponseEngine.ActiveResponses()` wird nur von diesem Handler (und Engine-Tests) verwendet.
4. **`GET /api/v1/xdr/attack-stories`** (T24): kein Aufrufer; `/status` entfernt `AttackStory` bewusst (`server_handlers_overview.go:72-80`), und die UI liest Stories über L7-/Forensik-/Overview-Endpoints. Falls kein externer Forensik-Consumer existiert, ist der Endpoint redundant.
5. **`POST /api/v1/airlock/inspect`**, **`GET /api/v1/chronos/status`**, **`GET /api/v1/platform/caps`**: jeweils nur Katalogeintrag + Handler; sie können als read-only Operator-Diagnose-APIs gemeint sein. Welle 7 muss entscheiden: dokumentieren oder entfernen.

**Wichtig:** Bei W07–W09 sind die Wrapper ungenutzt, die **Routen** aber CLI-/Operator-API und damit **keine** Routen-Entfernen-Kandidaten. Die Spalte „Primärklasse“ bezieht sich auf die Route; der Wrapper ist dort separat als „nur Wrapper entfernen“ markiert.

---

## 6. Doku-Drift (nicht in diesem Auftrag behoben)

1. `docs/API-REFERENCE.md:66` listet `GET /api/v1/parser-cells/inputs`; die tatsächliche Registrierung ist `POST` (`control/server.go:332`, Handler `control/parser_cells_api.go:151-209`).
2. `docs/kinetic/architecture-boundary.md:71` bezeichnet `/api/v1/kinetic/events` als Echtzeit-SSE-Stream; der Handler liefert JSON (`control/server_handlers_kinetic.go:188-213`), und der SSE-Stream ist `/api/v1/stream` (`control/web/api.js:102-146`). Auch `docs/metrics.md:11` nennt `/api/v1/kinetic/events` als Quelle.
3. `docs/API-REFERENCE.md` ist mit „6.3.0“ betitelt und listet weder Test-Mode noch `/responses` oder `/policy`; die aktuellen Routen sind in `control/server.go` registriert. Ein Abgleich mit der Golden-Contract-Liste aus Welle 0 (Task-1) ist sinnvoll.
4. `ARCHITECTURE.md:2405-2407` nennt bereits bestätigte Nicht-Web-Aufrufer; dieses Inventar präzisiert sie und ergänzt die Route-Klassen.

---

## 7. Offene Unklarheiten

1. **Externe Konsumenten außerhalb des Repos sind grundsätzlich nicht widerlegbar.** Das Repo enthält keine Telemetrie über API-Clients. Ein „kein Aufrufer im Repo“ ist deshalb kein Beweis für „nirgends genutzt“. Besonders betroffen: T02/T03 (der Harness ist laut Kommentar extern), T05, T21 sowie die fünf Textscan-Entfernen-Kandidaten T01, T04, T09, T10, T24. Vor Löschung: Maintainer-/Betreiberbestätigung, API-Zusage prüfen, ggf. Access-Logs oder Deprecation-Zyklus.
2. **`POST /api/v1/witness/challenge` (T21):** Handler-Kommentar sagt „operator-only“; Doku listet die Route (`POINT4:101`), aber es gibt keinen Client und keine beschriebene Operator-Prozedur. Der Push-Pfad holt die Challenge intern (`witness_engine.go:171`). Ob die Route ein manueller Diagnose-Endpoint bleiben soll oder ein Entfernen-Kandidat ist, bleibt offen.
3. **`POST /api/v1/deception/test-access` (T05):** Test-Hook ohne In-Repo-Test oder -Skript; die Klassifikation `Test/Lab-only` ist eine Zweckzuordnung, keine belegte Nutzung. Falls kein externer Lab-Harness existiert, ist die Route ein Entfernen-Kandidat.
4. **`GET /api/v1/startup` (T11):** Die Daten sind auch im `/status`-Snapshot (`state.go:129-132`). Der dedizierte Endpoint ist als API für „API consumers“ dokumentiert (`CHANGELOG.md:835-836`), hat aber keinen In-Repo-Aufrufer. Entscheidung in Welle 7: als API-only-Operatorroute dokumentieren oder in `/status` konsolidieren.
5. **StyX-Go-Evaluator (T12/T13):** `docs/POINT3-EGRESS-BEACON.md:199` hält die bestehende API unverändert; die Regeln liegen aber nur im Speicher (`control/styx_egress.go:230-266`) und haben keinen Client. Kompatibilitätszusage vs. Entfernen-Kandidat ist offen.
6. **`GET /api/v1/kinetic/events` & Co. (W03–W06):** Der UI-Vertragstest verbietet die alten Aufrufe; ob externe Konsumenten die vier Routen noch nutzen, ist offen. Vor Routenlöschung muss die API-REFERENCE bereinigt und ein Deprecation-/Consumer-Check durchgeführt werden.
7. **Routen-Testlücken:** Für folgende Kandidaten wurde kein direkter Routen-HTTP-Test gefunden (Engine-Tests existieren teilweise): T01, T04, T05, T06, T09, T10, T11, T12, T13, T24, W01, W02, W03, W04, W05, W06, W08, W09. Ein grüner Golden-Contract-Test (Task-1) belegt nur die Registrierung, nicht das Verhalten. Vor Umbau/Löschung in Welle 7 sollten die betroffenen Routen mindestens einen kleinen HTTP-Test erhalten.
8. **`getRelease`-Import:** `control/web/protection.js:7` importiert den ungenutzten Wrapper; beim Entfernen des Wrappers muss der Import mit entfernt werden. Kein weiterer toter Import eines der neun Wrapper gefunden.

---

## 8. Nächste Verifikationsschritte (Vorschlag Welle 7)

1. **Wrapper-Hygiene zuerst (risikoarm):** Alle neun ungenutzten `api.js`-Exporte entfernen; `getRelease`-Import in `control/web/protection.js:7` bereinigen; danach UI-Loader/Node-Syntaxcheck und die Golden-Contract-Prüfung laufen lassen. Keine Route wird dadurch gelöscht.
2. **Entfernen-Liste bestätigen:** Für die 11 Entfernen-Kandidaten externen Consumer und API-Zusage klären. Wenn kein Consumer: Route aus `control/server.go`, Handler, ggf. Typen und `docs/API-REFERENCE.md` entfernen und den Golden-Snapshot (Task-1) bewusst aktualisieren. Wenn Consumer oder Operator-Bedarf: als CLI-/Operator-API in `docs/API-REFERENCE.md` markieren und mit einem Routentest absichern.
3. **Niedrig-konfidente Operator-Routen klären:** T11, T12/T13, T21 sowie T05/T02/T03 mit dem Betreiber/Harness-Verantwortlichen abgleichen; Ergebnis in dieser Tabelle nachtragen. Insbesondere für `witness/challenge` und `deception/test-access` gilt: kein Client im Repo, also nicht „automatisch tot“, aber auch nicht als aktive UI-/Operator-Funktion verkaufen.
4. **Test-Mode-UI (geplante Welle-7-Maßnahme) nicht mit dieser Inventur vermischen:** T14–T16 sind bewusst API-only; ein späteres UI-Panel ändert die Primärklasse zu `UI-aktiv` mit weiterhin bestehender API-Nutzung. Die Route bleibt.
5. **Doku-Drift bereinigen:** `docs/API-REFERENCE.md` (Parser-Cells-Methode, Test-Mode/Responses/Policy, Kennzeichnung der Operator-/Gateway-/Legacy-Endpunkte), `docs/kinetic/architecture-boundary.md:71` und `docs/metrics.md:11` korrigieren. Nicht Teil dieses Auftrags, aber Voraussetzung für die Wave-7-Doku-Synchronisation.
6. **Nach Welle 1–5 erneut prüfen:** Nach den `git mv`-Umbauten und der `httpapi`-Herauslösung sollten die 33 Zeilen gegen die dann gültige Routenregistrierung neu abgeglichen werden; die Klassen dieses Dokuments sind die Welle-0-Baseline, keine dauerhafte Route-Zusage.

---

*Ende des Inventars. Keine Funktion wurde gelöscht, kein Code geändert, kein Commit erstellt und kein Push durchgeführt.*
