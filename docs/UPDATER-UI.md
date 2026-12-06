# GeDefense — WebUI für den Offline-Update-Upload (AP 6c-UI)

**Stand:** 2026-12-03
**Bezug:** `GEDEFENSE_6.3.2_PLAN.md` AP 6.1/AP 6c; Backend-Vertrag in `docs/UPDATER-UPLOAD.md` (AP 6d-Go).  
**Umfang:** Operator-Oberfläche für den authentifizierten Offline-Update-Upload im bestehenden Vanilla-JS-Dashboard: Dateiauswahl, Critical-Unlock-Step-Up, Upload mit Fortschritt/Abbruch, ehrliche Staged-Anzeige, Staging-Queue, Reject, Window-/Slot-/Health-Zustand. Keine neue Abhängigkeit, kein CDN, kein Build-Tooling.

## 1. Trust-Boundary und Grundsätze

- Die UI ist **nie Autorität**. Dateityp/-größe werden clientseitig nur als UX geprüft; Server (Control Plane) und privilegierter Worker entscheiden.
- **Upload und Reject erfordern immer einen frischen Argon2id-Step-Up** über den bestehenden Critical-Unlock (`withCriticalStepUp` → `X-VGT-Step-Up-Proof`, bzw. direkter Loopback-Proof bei volatilem Dashboard-Key). Ohne Step-Up wird kein Update-Request gesendet.
- **„Gestaged“ ist nicht „angewendet“.** Die UI zeigt ausschließlich die Serverprojektion; der Worker verifiziert das Bundle erneut (Signatur, Checksums, Anti-Rollback, Preflight, Health) und tauscht dann den A/B-Slot. Es gibt keine Fake-Fortschritts- oder „angewendet“-Anzeige.
- **Bundle-Inhalte werden nie gelesen, gerendert oder ausgeführt.** Der Server liefert nur Name, Version, Größe, SHA-256, Job-ID und Status; alle Werte werden als Text (`textContent`) gerendert.
- **Keine Secrets in URL/Storage:** Step-Up-Proof und volatiler Dashboard-Key bleiben in flüchtigem Speicher; keine `localStorage`/`sessionStorage`-Nutzung, keine Query-Parameter mit Tokens.
- **Same-Origin/Cookies:** Requests laufen same-origin mit `credentials: 'same-origin'` (XHR) bzw. der bestehenden `api()`-Konvention; mutierende Requests tragen die bestehende `X-VGT-Request-ID`.

## 2. Bedienablauf

1. **Navigation → Betrieb & Investigation → Updates.** Status wird geladen (`GET /gateway/updates/status`; bei volatilem Dashboard-Key direkt `GET /api/v1/updates/status`). Health-Pille zeigt: „Fenster offen“, „Staged ausstehend“, „Bereit“ oder ehrlich „Status unbekannt“.
2. **Bundle auswählen** per Button oder Drag & Drop in die Drop-Zone. Akzeptiert werden nur `*.tar.gz`, `*.tgz`, `*.vgtupdate`; die 1-GiB-Grenze wird angezeigt und clientseitig vorgeprüft (nur UX).
3. **Upload starten** → bestehender Critical-Unlock-Dialog (Passwort ≥12 Zeichen, Argon2id). Nach erfolgreichem Step-Up startet der Upload mit Fortschrittsbalken (Prozent + Bytes), `role="progressbar"`/`aria-valuenow` und Live-Region. **Upload abbrechen** ist jederzeit möglich (XHR-Abbruch; der Server verwirft die unvollständige Tempdatei).
4. **Ergebnis:** `201 Created`/`200 OK` (idempotent) → Karte „Bundle gestaged“ mit Version, SHA-256, Job-ID, Bundle-Name und explizitem Hinweis „noch nicht angewendet“. Die Staging-Queue wird anschließend neu geladen.
5. **Staging-Queue:** Tabelle mit Status, Bundle, Version, Job-ID, Größe, SHA-256 (gekürzt, vollständig als Tooltip) und Zeit. Nur `staged`-Jobs haben eine **Verwerfen**-Aktion.
6. **Verwerfen:** Bestätigungsdialog mit Pflicht-Begründung (≥8 Zeichen, Audit-Log), danach **erneuter Step-Up**; erst dann `POST /gateway/updates/reject`. Ergebnis: Job/Bundle nach `rejected/` verschoben, niemals angewendet. Live-Meldung + Queue-Refresh.
7. **Rechte Spalte:** Update-Window (`update_window`: offen/geschlossen, Ablauf, Version, Öffner, Grund), A/B-Slots (`slots.current/previous/source`) und `last_update_result` (bzw. `last_result`). Fehlende Werte werden als „unbekannt“/„kein Ergebnis gemeldet“ dargestellt, nie erfunden.

### Endpunkt-Auswahl (Gateway vs. Control)

| Modus | Bedingung | Status | Upload/Reject |
|---|---|---|---|
| Operator über Gateway | kein volatiler Dashboard-Key | `GET /gateway/updates/status` | `POST /gateway/updates/upload|reject` + Step-Up-Proof |
| Direkter Loopback-Zugriff | volatiler Dashboard-Key gesetzt | `GET /api/v1/updates/status` | `POST /api/v1/updates/upload|reject` + Step-Up-Proof |

Upload-Format: `multipart/form-data` mit genau einem Datei-Teil (`bundle`, Basename als `filename`). Es wird kein Inhalt geparst.

## 3. Zustände und Fehler-Mapping

| Zustand | Anzeige |
|---|---|
| Laden | Health „Lädt“, Live-Region „Status wird geladen…“ |
| Schema unbekannt | „Status unbekannt“, keine angenommenen Werte, Queue mit Hinweiszeile |
| Upload läuft | Fortschrittsbalken, Buttons deaktiviert, Abbrechen sichtbar, `aria-busy` |
| Erfolg | „Bundle gestaged“, Fokus auf die Staged-Karte, Queue-Refresh |
| Abbruch | „Upload abgebrochen“, Datei bleibt für einen erneuten Versuch ausgewählt |
| Reject | Begründung + Step-Up + Bestätigung; Erfolg nur nach Serverantwort |

Fehler werden über einen geschlossenen Code-Katalog verständlich gemappt (keine internen Details, kein Roh-Servertext); der optionale `error_id` erscheint ausschließlich als Support-Referenz:

| HTTP | Meldung (Kurzfassung) |
|---|---|
| 400 | Bundle-Format/Dateiname abgelehnt → gültiges A/B-Archiv prüfen |
| 401 | Sitzung ungültig → neu anmelden |
| 403 | Critical-Unlock fehlt/abgelaufen/verbraucht → Step-Up erneut |
| 404 | Staging-Job existiert nicht mehr |
| 409 | Konflikt mit bereits gestagtem Job → Version/Inhalt prüfen |
| 413 | 1-GiB-Limit überschritten |
| 415 | Inhaltstyp nicht akzeptiert → signiertes `.tar.gz` |
| 422 | Bundle-Verifikation fehlgeschlagen → nicht gestaged |
| 429 | Upload-Slot belegt/Ratelimit → kurz warten |
| 503 | Staging derzeit nicht verfügbar |
| Netzwerk/Abbruch | Verbindungsfehler bzw. „Upload abgebrochen“ |

Doppelklick-/Replay-Schutz: Buttons während eines laufenden Uploads deaktiviert; Reject bestätigt+Step-Up-geschützt; kein Request ohne Step-Up.

## 4. i18n und Accessibility

- **i18n:** Alle neuen Strings liegen in `control/web/i18n/{de,en,ru,zh-CN}.js` (104+ Keys, `updates.*`/`nav.updates`), inklusive Platzhaltern (`{percent}`, `{loaded}`, `{total}`, `{limit}`, `{name}`, `{size}`, `{time}`, `{bundle}`). Die Parity-/Coverage-Prüfung des Security-Audits (inkl. Platzhalter-Gleichheit) ist bestanden.
- **ARIA/Semantik:** `role="status"`-Live-Regionen für Status/Upload/Reject, `role="progressbar"` mit `aria-valuemin/max/now` und `aria-valuetext`, Tabellen-Header mit `scope="col"`, `aria-labelledby` je Panel, `aria-busy` auf der Drop-Zone während des Uploads, `role="alert"` für Datei-Validierungsfehler, `aria-label` für Verwerfen-Buttons inkl. Bundle.
- **Fokus/Tastatur:** Dateiauswahl als echter Button (kein reines Drag-only), Fokus nach Staged-Ergebnis auf die Ergebnis-Karte (`tabindex="-1"`), bestehender Dialog-Fokus-Trap des Critical-Unlock-Modals, sichtbare Fokus-Ringe über die Design-Tokens.
- **Reduced Motion/Transparency:** `prefers-reduced-motion` deaktiviert Progress-/Dropzone-Transitions; `prefers-reduced-transparency` und `forced-colors` ersetzen Glas durch opake Flächen, ohne Bedienbarkeit zu verlieren. Kontrast auf dem tatsächlich zusammengesetzten Hintergrund über die bestehenden Text-/Muted-Tokens (WCAG-AA-Ziel).

## 5. Design (GLASS 2100)

- Ruhige Arbeitsfläche mit klarer Makro-Hierarchie: **Staging (Handlung)** links, **Operator-Zustand** rechts, **Queue** als opake Lesefläche darunter.
- Glas ist Material **funktionaler Grenzen** (Upload-Panel, Zustands-Rail, Staged-Karte); die Tabelle bleibt opak für Lesbarkeit. Keine dekorativen Hintergrund-Gitter, keine Partikel, keine Glow-Stapel, keine Karteninflation.
- Ein Produkt-Pigment (bestehende Ice/Cyan-Tokens) trägt die Interaktion; Statusfarben (Grün/Amber/Rot) werden nur semantisch und zusätzlich durch Text/Badges ausgedrückt (Farbe nie allein).
- Responsive: Desktop zweispaltig (1.55fr/0.95fr), ≤1100px einspaltig, ≤640px kompakte Buttons und einspaltige Rail-Zeilen; Touch-Targets über bestehende Button-Maße. Tabelle scrollt horizontal statt Inhalte zu quetschen.

## 6. Nachweise (ausgeführt)

| Prüfung | Ergebnis |
|---|---|
| `node --check` für alle geänderten/neuen JS-Dateien (`updates/*.js`, `js/navigation.js`, `app.js`, `i18n/*.js`) | **OK, Exit 0** |
| `bash scripts/security-audit.sh` | Web-Stages **PASS** („no unsafe DOM HTML sinks/eval/javascript/inline“, „DE/EN/RU/zh-CN catalog parity, translation coverage“, „volatile operator bearer“); Gesamtaudit lief zum Prüfzeitpunkt in einen **fremden** AP6b-Fund (`control/cmd/gedefense-updater/preflight.go:9 "os/exec"`, außerhalb dieses Tasks) — nach dessen Bereinigung erneut zu prüfen |
| `go build ./...` (control) | **Exit 0** |
| `go test -run 'TestEmbeddedWebAssetsAreExactlyAllowlisted|TestEveryDashboardModuleReachableAndServed|TestAssetResolutionRejectsTraversalAndUnknownNames|TestWebModuleElementReferencesResolve|TestDashboardIndexEntryPointIsTheModuleGraphRoot|TestDirectoryImportRedirectsToATrailingSlash' -count=1 .` | **ok, Exit 0** |
| i18n-Parität/Platzhalter (Audit-Stage + eigener JSON-Parse) | 4 Kataloge à 2470 Keys, **parity OK** |
| Keine externen Abhängigkeiten/CDNs | bestätigt (nur bestehende ES-Module/CSS) |

## 7. Visual QA — ehrlich NOT_TESTED

Kein Browser-/Screenshot-Tooling in dieser Session verfügbar; **VISUAL_QA = NOT_TESTED**. Vor Freigabe real zu prüfen:

1. Viewports 1440×900 (Desktop, zweispaltig), 834×1112 (Tablet), 390×844 (Phone portrait) inkl. Tabelle horizontalem Scroll und gestapelten Rail-Zeilen.
2. Zustände: leer (keine Jobs), Fenster offen/geschlossen, Schema unbekannt, Upload 0–100 %, Abbruch, Fehler 400/413/422/429/503, Staged (neu + idempotent), Reject-Flow inkl. Bestätigung + Step-Up.
3. Tastatur: Tab-Reihenfolge Datei→Upload→Abbrechen→Queue/Reject; Escape im Step-Up-/Bestätigungsdialog; Fokus-Rückgabe; Screenreader-Ansage der Live-Regions.
4. Reduced Motion/Transparency und forced-colors (Windows High Contrast) auf Kontrast/Erkennbarkeit; Zoom 200 %/Reflow.
5. Light-/Dark-Verhalten (bestehendes Dashboard ist dark-first; hier keine Abweichung eingeführt).

## 8. Dateien

- `control/web/updates/updates-api.js` — Routenwahl Gateway/Control, XHR-Upload mit Fortschritt/Abbruch, Reject, Step-Up-Proof, Fehler-Key-Mapping.
- `control/web/updates/updates-view.js` — View-Lifecycle, Queue-Rendering, Upload-/Reject-Flow, Step-Up-Anbindung, A11y-Live-Regionen.
- `control/web/updates/updates-render.js` — kleine DOM-Renderer für die Zustands-Rail (Window/Slots/Last-Result); unbekannte Werte bleiben sichtbar unbekannt.
- `control/web/css/updates.css` — Glass-Materialflächen, Progress, Queue-Tabelle, Responsive, Reduced-Motion/Transparency/Forced-Colors.
- `control/web/index.html` — Nav-Eintrag „Updates“, View-Sektion, CSS-Link (keine Inline-Skripte/Handler).
- `control/web/js/navigation.js` — `viewMeta`-Eintrag + Lazy-Loader; `control/web/app.js` — Modul-Init.
- `control/web/i18n/{de,en,ru,zh-CN}.js` — neue Katalog-Keys (Parity).
- `control/server_handlers_web.go` — **minimal-additive** `webAssetAllowlist`-Einträge für die vier neuen Assets (vom Lead als Scope-Erweiterung bestätigt; keine anderen Änderungen).
- `docs/UPDATER-UI.md` — dieses Dokument.

## 9. Offene Punkte / Grenzen

1. **Real-Browser-Visual-QA** offen (siehe 7); keine Screenshots erzeugbar.
2. **Kein resumable Upload**; Abbruch verwirft den Request (Server löscht die Tempdatei). Erneuter Upload startet bei 0.
3. Fortschritt ist transportbasiert; die serverseitige Signatur-/Manifest-Verifikation läuft nach dem letzten Byte und kann eine kurze Phase ohne Fortschritt zeigen (ehrlich als „wird übertragen und serverseitig verifiziert“ beschriftet).
4. Clientseitige Typ-/Größenprüfung ist nur UX; die Autorität bleibt beim Server (Magic-Byte-/Allowlist-/Limit-Prüfung dort).
5. Im Gateway-Modus ist eine gültige Server-Session nötig; im direkten Modus der volatile Dashboard-Key. Beide Pfade nutzen denselben Step-Up-Mechanismus.
