# ADR 0003 — Test-Mode `block_without_ban`: zeitlich begrenzte IP-Ban-Unterdrückung

- **Status:** akzeptiert, umgesetzt (6.4.x); Welle-6-Dokumentation
- **Kontext:** Pentests/Genesis-Läufe brauchen wiederholbare Angriffe vom selben Testhost, ohne den Testhost dauerhaft zu sperren. Ein pauschales „Schutz aus“ wäre nicht akzeptabel.
- **Entscheidung:** Ein **eng begrenzter, opt-in** Test-Mode:
  - Nur explizite CIDRs (IPv4 /24 oder schmaler, IPv6 /64 oder schmaler), max. 24 h TTL, nur `POST/DELETE` durch Operator mit Step-Up/Request-ID; `0.0.0.0/0`/`::/0` und breite Netze werden abgelehnt.
  - Unterdrückt **nur** die persistente IP-Sperre (`State.AddBlockAt`/`coreAddContainment`) für gelistete Ziele. Erkennung, L7-Block/403, Incidents, Evidence, `titan_exec`, `xdr=enforce`, `worker_guard`, `kinetic`-Erkennung und alle Gates 0–4 bleiben scharf.
  - `protection.gaps` enthält `test_mode_no_ip_ban`, Summary-Suffix mit CIDR/TTL; Events `MODE.TEST_MODE_*`; manuelle Operator-Blocks werden **nie** unterdrückt.
  - Der Test-Mode ist im Dashboard als Warnbanner sichtbar, solange `test_mode.active == true`; ein 10-s-Poll/Expiry-Refresh hält den Zustand aktuell.
- **Konsequenzen:** Wiederholbare Tests ohne dauerhafte Sperre; Restrisiko ist ein vergessener aktiver Test-Mode → explizite Sichtbarkeit, TTL und Berichtspflicht. Kein Ersatz für eine normale Allowlist (umgekehrt: Test-Traffic wird weiter blockiert/erkannt).
- **Belege:** `control/internal/testmode/`, `control/internal/settings`, `control/web/js/state.js` (`testModeBanner`), `AGENTS.md` §4, `docs/SECURITY-MODEL.md`.
