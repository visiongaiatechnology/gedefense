# VGT GeDefense × GaiaCom — Konzept: Souveränes One-Way-Alerting & Schutzkontinuität

**Status:** `EXPLORATORY / GEPLANT`  
**Erstellt am:** 2026-12-05  
**Anlass:** Auf dem Produktivserver blieb ein `phase=degraded`-Zustand (`"XDR is degraded"` nach Hash-Drift) über längere Zeit unbemerkt, während `kinetic.response_suppressed` neue automatische XDP-IP-Sperren deaktiviert hat.  
**Ziel:** Sofortige Benachrichtigung + Status-Transparenz innerhalb von Sekunden, **ohne zentrale Server**, **ohne neue Inbound-Angriffsfläche** und mit möglichst hoher Schutzkontinuität auch im Fehlerfall.

---

## 1. Verbindliche Architektur-Prinzipien

1. **Strikte Einbahnstraße (Data-Diode / Outbound-Only):**
   - GeDefense **sendet ausschließlich Status-/Alert-Informationen nach außen**.
   - GeDefense öffnet hierfür **keinen neuen Inbound-Socket**, akzeptiert über diesen Kanal **keinerlei Steuerbefehle** und ignoriert jeden Response-Body außer dem HTTP-Statuscode für Retry-/Health-Diagnose.
   - Administrative Eingriffe (Rollback, Unblock, Config) bleiben exklusiv beim separaten PQC-SSH-/Access-Pfad.
2. **Keine zentralen VGT-/Cloud-Server:**
   - Direkte Node-zu-Instanz- bzw. P2P-Kommunikation ohne zentrale Telemetrie-, Push- oder Relay-Infrastruktur Dritter.
3. **Zero-Secret-Admin (Asymmetrische E2EE):**
   - Auf dem geschützten Server liegen **niemals** private Admin-Schlüssel oder Session-Tokens.
   - GeDefense benötigt lediglich die Zieladresse und den **öffentlichen Identity-Key** des im Dashboard eingetragenen GaiaCom-Empfängers.
4. **Entkopplung vom Datenpfad:**
   - Alerting läuft komplett asynchron über eine begrenzte In-Memory-Queue (`drop-oldest` bei Überlast) mit kurzen Timeouts (`<= 5s`). Ein nicht erreichbares Benachrichtigungsziel darf niemals XDP, XDR, L7 oder Core-IPC ausbremsen.

---

## 2. Kernfeature: GeDefense → GaiaCom One-Way Info-Sender

Aus den zwei VGT-Produkten **GeDefense** und **GaiaCom** entsteht eine direkte, E2EE-gesicherte Benachrichtigungsschnittstelle:

### 2.1 Konfiguration im GeDefense-Admin-Dashboard
- Neue Sektion in den GeDefense-Einstellungen (z. B. `Benachrichtigungen → GaiaCom`):
  - **GaiaCom-Instanz-URL:** z. B. `https://beta.gaiacom.de` (oder explizit freigegebenes Loopback `http://127.0.0.1:8080`, falls Co-Hosting auf demselben Host)
  - **Empfänger-Account / GaiaCom-ID:** Ziel-Nutzername des Administrators
  - **Public-Key-Fingerprint (Pinning):** Automatischer Abruf des öffentlichen Keys über GaiaCom-Discovery + Anzeige des Fingerprints zur manuellen Verifikation/Bestätigung im Dashboard
  - **Ereignis-Filter:**
    - `[x]` Phase-Wechsel (`enforce → degraded / observe`, plus `RECOVERED`-Entwarnung)
    - `[x]` `XDR.SELF_TAMPER` / Baseline-Mismatch / FIM-Kritisch
    - `[x]` Kinetic-Response unterdrückt (`kinetic.response_suppressed`)
    - `[x]` Kernel-/eBPF-Sensor-Ausfall (`not attached` / Core-Restart)
    - `[x]` Feed-Sync überfällig
    - `[ ]` Optionaler periodischer Heartbeat (z. B. alle 6h/24h oder P2P-Minutentakt als Dead-Man’s-Switch)
  - **Cooldown / Anti-Flood:** z. B. sofort bei State-Transition, Erinnerung frühestens alle 30 Minuten solange der Zustand anhält.
  - **Button „Test-Alert senden“:** Direkte End-to-End-Prüfung auf das Endgerät (Web & Android/Desktop-App).

### 2.2 Nachrichtenfluss & Sicherheit auf beiden Seiten
1. **Zustandswechsel in `gedefense-control`:**
   - Ein leichter Watcher beobachtet `release.phase`, `xdr.degraded`, `kinetic.response_suppressed`, Core-/eBPF-Attach-Status und `feed_status`.
   - Bei Trigger erzeugt er ein kompaktes, deterministisches Alert-JSON (`node`, `version`, `phase`, `blockers`, `degraded_reason`, `kernel_policy_state`, `l7_mode`, `kinetic_suppressed`, `timestamp`, `nonce`).
2. **Verschlüsselung & PQC-Signatur vor dem Versand:**
   - Zielstandard ohne klassische Signaturen (kein `Ed25519`): Standard-Integrität über **`ML-DSA-87`** (FIPS 204), für höchste Schutzstufe (`Top-Secret`) als Hybrid-Kaskade **`ML-DSA-87 + SLH-DSA`** (FIPS 204 + FIPS 205).
   - GeDefense signiert den Alert mit dem Node-Key und verschlüsselt den Payload asymmetrisch auf den gepinnten **Public Key** des GaiaCom-Empfängers.
3. **Zustellung an GaiaCom:**
   - Ausgehender HTTPS-`POST` (mit **deaktiviertem Redirect-Follow**, strikter SSRF-/Target-Prüfung und eigenem Bot-/Ingest-Token bzw. signierter Node-Authentifizierung).
   - Im GaiaCom-Backend: dedizierter System-Ingest-Endpunkt (z. B. `/api/v1/alerts/ingest` oder System-Service-Absender), der die verschlüsselte System-Nachricht direkt in das Postfach des Ziel-Nutzers legt → sofortiger Push auf Web, Desktop und Android-App.
4. **GeDefense Self-Policy-Kompatibilität:**
   - Der ausgehende Endpunkt/Port der konfigurierten GaiaCom-Instanz wird für `gedefense-control` sauber in Baseline/StyX-Egress berücksichtigt, damit sich der Info-Sender nicht selbst blockt.
5. **Fallback-Option:**
   - Optionaler zweiter Kanal (**SMTPS / E-Mail-Relay**) nur als Reserve, falls der konfigurierte GaiaCom-Endpunkt nach *N* Versuchen selbst nicht erreichbar ist (z. B. Host-Totalausfall auf demselben Server).

---

## 3. Ergänzende Resilienz- & Dashboard-Bausteine (für spätere Releases)

### 3.1 Blast-Radius-Isolation bei `degraded` (`control/`)
- **Problem heute:** Ein reiner XDR-Self-Tamper auf `gedefense-control` schaltet pauschal auch die **Kinetic Active Response** ab (`"release phase=degraded ready=false"`), obwohl `gedefense-core`, XDP und `xdp_ingress` gesund weiterlaufen.
- **Ziel-Verhalten:**
  - Domänen sauber trennen (**XDR-Prozesskorrelation ≠ Kinetic-Netzwerkschutz ≠ L7-WAF**).
  - Bei `XDR is degraded` bleiben Userspace-XDR-Kills gesperrt (fail-closed), **aber Kinetic-XDP darf weiter neue Scan-/Flood-IPs bannen**, solange `core_connected == true`, `xdp_ingress` gesund ist und kein `EMERGENCY_STOP` gesetzt ist.
  - Erst wenn Kernel/XDP selbst betroffen ist, fällt Kinetic in den konservativen Kernel-Modus zurück.

### 3.2 P2P WireGuard Status- & Info-Dashboard (Desktop- & Mobile-App)
- Für den direkten Blick auf alle eigenen Nodes (Ampel + Live-Zahlen ohne Browser-Login):
  - **Transport:** Dediziertes WireGuard-Telemetrie-Overlay (`wg-telemetry`), auf dem der Server **ausschließlich ausgehend pusht** und **alle eingehenden Pakete auf dem Telemetrie-Port verwirft** (außer WireGuard-Handshake).
  - **Signierte Status-Frames (~1–2 KB):** Alle 60s (oder 5 Min) + sofort bei Event sendet GeDefense ein mit **`ML-DSA-87`** (bzw. Top-Secret-Kaskade `ML-DSA-87 + SLH-DSA`) signiertes Status-Paket an registrierte Desktop-/Admin-Peers.
  - **Dead-Man’s-Switch:** Bleiben in der Desktop-/Mobile-App 3 erwartete Heartbeats aus, schlägt die App lokal Alarm (*„Node stumm / möglicher Totalausfall“*).
  - **Mobilgeräte unter wechselndem NAT:** Handy-App hält entweder eine leichte WireGuard-Session oder liest ausschließlich von deinem eigenen Desktop-/Heim-Peer als Read-Only-Spiegel (weiterhin kein zentraler Server, weiterhin kein Rückkanal auf den Produktivserver).

---

## 4. Vorgeschlagene Umsetzungs-Reihenfolge

1. **Voraussetzung A (aktueller `6.4.x`-Hotfix in GeDefense):**
   - eBPF-Verifier-Fix für `gedefense_persistence_file_open` unter Linux 7.0 (`persistence/paths.rs`) + Startup-Baseline-Check (`xdr_baseline.go` / `preflight.go`) abschließen und sauber per A/B-Updater auf dem Server ausrollen.
2. **Voraussetzung (GaiaCom-Schnittstelle):**
   - GaiaCom stellt das Ziel-Postfach-/Ingest-Format auf reinem PQC (`ML-DSA-87` Standard bzw. `ML-DSA-87 + SLH-DSA` Top-Secret, harter Schnitt ohne `Ed25519`) bereit. *(Detailplanung separat im GaiaCom-Projekt.)*
3. **Phase 1 — GeDefense × GaiaCom One-Way Notifier:**
   - Notifier-Modul + Queue + Settings-UI/API in GeDefense (`control/`) + System-Alert-Ingest-Endpunkt + E2EE-Zustellung gegen das neue GaiaCom-PQC-Signaturformat (`ML-DSA-87` / `ML-DSA-87 + SLH-DSA`).
4. **Phase 2 — Blast-Radius-Isolation im Release-Gate:**
   - Kinetic-Gating entkoppeln von reinem XDR-Digest-/Observability-Drift (solange Core + XDP-Ingress gesund sind).
5. **Phase 3 — P2P WireGuard Telemetry + App/Desktop-Status-Widget:**
   - PQC-signierter WireGuard-Push-Stream (`ML-DSA-87` / `ML-DSA-87 + SLH-DSA`) inkl. Dead-Man’s-Switch-Überwachung in Desktop-/Mobile-Client.

---

## 5. Architekturentscheidung & Priorisierung (`2026-12-09`, CONFIRMED)

### 5.1 Aktueller Ausgangsstand (seit `6.4.1`/`6.4.2` erledigt)
- Die ehemals offene Voraussetzung aus Abschnitt 4.1 (`persistence/paths.rs` Linux-7.0-Fix + `xdr_baseline` Startup-Check) sowie **AS-S16 (`eBPF/LKM`)** und **AS-S17 (`io_uring`)** (`HardRed 1.3`: `96.0` Domain Score, `100 %` Det/Prev TPR, `0.0 %` FPR, `127.9 ms` Median TTFA) und der `6.4.2`-Incident-Hotfix (`systemd`-Cgroup-Schutz, Kernel-Only-Auto-Recovery, `PID 0`-Link-Tamper-Fix, IPv6 Pre-Conntrack) sind bereits umgesetzt und auf `prod-node.example.com` live verifiziert.

### 5.2 Bestätigter Härtungsfokus: `GeDefense × GaiaCom` als One-Way-Team
Für die nächste Härtungsphase von GeDefense Linux ist die enge, strikt einseitige Kopplung mit **GaiaCom** als primärer Ausbaupfad bestätigt (**kein Rückkanal**, nichts darf über diesen Kanal „umgedreht“ werden können):
1. **Modus A — Beliebige eigene GaiaCom-Adresse:** Administrator hinterlegt in GeDefense eine eigene GaiaCom-Adresse samt gepinntem Public Key und erhält darüber E2EE-verschlüsselte, PQC-signierte (`ML-DSA-87` bzw. Hybrid `ML-DSA-87 + SLH-DSA`) Statusupdates, Alerts (`degraded`, `XDR.SELF_TAMPER`, Kernel-/Botnet-Spitzen) und periodische Heartbeats (Dead-Man’s-Switch).
2. **Modus B — Direktintegration in das GaiaCom Security Center:** Wird **GaiaCom** selbst betrieben, liefert dasselbe ausgehende One-Way-Protokoll strukturierte Telemetrie-/Status-Frames direkt an das **in GaiaCom eingebaute Sicherheitscenter** (Server-Ampel, kompakte Lage-/Block-Daten, Incident-/Tamper-Sicht mit monotoner Sequenz/Nonce gegen Replay). **Wichtige Invariante:** Auch das GaiaCom Security Center darf niemals aktiv Daten aus GeDefense zurückpollen oder Aktionen rückwärts triggern — jede Admin-Aktion bleibt exklusiv bei PQC-SSH / `:9843`.
3. **Verbindliche Nebenbedingungen beim Bau:** Strikte SSRF-/Target-Validierung + StyX-/Egress-Freigabe für exakt das konfigurierte GaiaCom-Ziel sowie Blast-Radius-Entkopplung im Release-Gate (XDR-Degrade stoppt nicht blind XDP/Kinetic).

### 5.3 Bewusst zurückgestellt / außerhalb Linux `6.4.x`
- **`module.sig_enforce=1` / globales Kernel-Boot-Lockdown:** Explizit **nicht** für gemietete KVM-VPS-Umgebungen vorgesehen (Boot-Bruchrisiko durch Hoster-KVM-/VirtIO-Kernelmodule).
- **TPM2 / Measured Boot / `fs-verity`-Pflicht:** Kommt erst mit **AstraeaOS** (kontrollierte Bootkette & Hardware-Plattform).
- **Cluster-Mesh / P2P-Intel-Sync:** Bewusst zurückgestellt bis **AstraeaOS** (verbindet dort eigene Server, PCs und Heimgeräte für Threat-Intel-Austausch, ohne vorher auf Standalone-VPSs eine unnötige P2P-Angriffsfläche zu öffnen).
- **Upstream DDoS Absorption & Edge-Offload:** Gehört perspektivisch in einen eigenen Open-Source-, Security-by-Design-**GeDefense CDN-Service** (vor den Origin-Hosts), nicht in den Host-Daemon; gleiches gilt für **kein** MITM-TLS-Aufbrechen (stattdessen bei Bedarf passives JA4/ALPN/ECH/QUIC-Fingerprinting).
