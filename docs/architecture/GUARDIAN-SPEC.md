# GeDefense Guardian — Protokoll- & Architekturspezifikation (`v1`)

> **Status:** `DRAFT` / `ACTIVE` (Architektur-Spezifikation für GeDefense V7+, noch nicht implementiert)  
> **Prinzip:** Sovereign · Local-First · Zero Central Server · Read-Only · PQC-Only

---

## 1. Zweck & Topologie

**GeDefense Guardian** ist eine schlanke Companion-App für **Desktop (Simple PC UI / Tray)** und **Mobil (Android)**, die ausschließlich **Schutzstatus und Sicherheits-Alerts** von eigenen GeDefense-Instanzen empfängt und als lokale Benachrichtigungen anzeigt.

### Feste Verbindungsmatrix (bewusst asymmetrisch)

| Sender (Read-Only-Guardian-Endpunkt) | → | Empfänger (nur Client, **kein** Listening-Port) |
| --- | :---: | --- |
| GeDefense Linux V7 (Server / PC) | → | Simple PC UI / Desktop-Tray |
| GeDefense Linux V7 (Server / PC) | → | Guardian Mobile (Android) |
| GeDefense Windows (PC) | → | Simple PC UI / Desktop-Tray |
| GeDefense Windows (PC) | → | Guardian Mobile (Android) |
| *Später optional:* GeDefense WordPress | → | Simple PC UI / Guardian Mobile |

- **Kein zentraler Server**, keine Cloud-Telemetrie, kein Account-System, kein Google FCM.
- **Kein Handy-zu-Handy** und **kein eingehender Port auf dem Handy**.
- **Kein Rückkanal für Befehle:** Guardian kann **niemals** Schutzmodi ändern, Allowlists bearbeiten, Prozesse stoppen oder Updates auslösen.

---

## 2. Sicherheitsmodell & Transport (PQC-Only)

Wiederverwendung des bestehenden VGT-PQC-Tunnel-Musters (`vgt-pqc-tunnel`):

| Eigenschaft | Verbindliche Vorgabe (`v1`) |
| --- | --- |
| **Protokoll** | Reines **TLS 1.3** (`MinVersion = TLS 1.3`, kein Fallback) |
| **Schlüsselaustausch (KEX)** | **`MLKEM1024`**, **`SecP384r1MLKEM1024`**, *(Android-Interop nur falls nötig: `X25519MLKEM768`)* — **keine** klassisch-only Kurven |
| **Authentisierung** | Gegenseitiges **mTLS** mit **`ML-DSA-87` (FIPS 204)**-Identitätsschlüsseln (Sender **und** Empfänger) |
| **Pinning** | Konstantzeit-SHA-256-Pin auf beide Public Keys / Zertifikate (`server_key_sha256` & `client_key_sha256`); **keine** IP-Allowlist erforderlich (IP-Wechsel im WLAN/Mobilfunk erlaubt) |
| **Fail-Closed vor Parsing** | Unbekannte Client-Zertifikate werden **im TLS-Handshake** sofort verworfen — **null** Anwendungs-/JSON-Parsing vor erfolgreicher mTLS-Auth |
| **Richtung** | Streng unidirektional: Server → Client (NDJSON-Event-Stream über HTTP/2 oder reines Length-Prefixed-TLS). Jeder Client-Write außer Pairing/Keepalive-ACK führt zum sofortigen Verbindungsabbruch |
| **DoS-/Ressourcen-Grenzen** | Max. `16` gepaarte Clients (konfigurierbar), max. `2` gleichzeitige Handshakes/s je Quell-IP, max. `4096` Bytes pro Frame, Read-Timeout `10 s`, Idle-Heartbeat `30 s` |
| **Prozess-Trennung** | Auf Linux als eigener **unprivilegierter Read-Only-Sidecar** (`gedefense-guardian`, zero Capabilities) oder separater Listener, der ausschließlich den kuratierten Status-Snapshot liest — **kein** Zugriff auf Control-Plane-Write-Tokens oder Schlüssel |
| **Standardzustand** | **Default-Off** (`guardian.enabled = false`). Erst durch explizite Admin-Aktivierung wird der Listener gestartet |

> **Ehrliche Grenze zur Angriffsfläche:** Ein lauschender TCP-Port ist niemals „0 % Angriffsfläche“ (DoS-/TLS-Parser-Ebene). Durch PQC-mTLS-Pinning vor jedem Anwendungs-Parsing, Read-Only-Semantik, `4 KiB`-Frame-Limit und strenge Prozess-Trennung bleibt der Blast Radius jedoch auf reine Status-Beobachtung begrenzt.

---

## 3. Pairing-Ablauf (einmalig, ~3 Sekunden)

1. **Admin auf dem Sender (Dashboard / CLI):** Aktiviert ein zeitbegrenztes Pairing-Fenster (TTL **120 s**, genau **1** Einlösung).
2. **Pairing-Payload** (als **QR-Code** für Handy oder Kopier-String `vgtg1:<base64url>` für PC):

```json
{
  "schema": "vgt-guardian-pair-v1",
  "node_id": "vgt-prod-fra01",
  "endpoints": ["example.com:9846"],
  "server_key_sha256": "<64 hex sha256>",
  "pair_token": "<32 byte random base64url>",
  "expires_at": "2026-12-25T12:02:00Z"
}
```

3. **Empfänger (PC/Handy):**
   - Erzeugt lokal ein eigenes **`ML-DSA-87`-Schlüsselpaar** (Android: Keystore-geschützt bzw. verschlüsselter App-Speicher; Desktop: OS-Keyring / `0600`).
   - Verbindet sich per TLS 1.3 (`server_key_sha256` gepinnt) mit `POST /pair` (oder Pairing-Frame `0x01`) und sendet: `pair_token` + eigenen `client_label` + eigenen `client_public_key_b64` (`ML-DSA-87`, 2592 B).
4. **Sender:**
   - Prüft `pair_token` konstantzeitig + TTL + Einmaligkeit.
   - Invalidiert das Token sofort nach dem ersten Versuch (Erfolg **oder** Fehlversuch nach 3 Versuchen).
   - Speichert `{client_id, client_label, client_key_sha256, paired_at}` in seiner Whitelist (`0600`, max. 16 Einträge) — **kein** Private Key verlässt jemals sein Gerät.
5. **Widerruf (Revoke):** Jeder gepaarte Client kann im Dashboard einzeln mit einem Klick entfernt werden (sofortiger Trennung + Eintrag aus Whitelist gelöscht).

---

## 4. Nachrichtenformat (`vgt-guardian-msg-v1`)

Kompaktes UTF-8-JSON (`≤ 4096 Bytes` pro Nachricht, strenge Felder, **keine** Pfade zu Secrets, **keine** Tokens, **keine** vollständigen Request-Bodies).

### 4.1 Typen

- `snapshot` — vollständige aktuelle Schutzlage direkt nach Verbindungsaufbau & periodisch
- `alert` — sofortiges Ereignis bei relevanten Sicherheitsvorfällen (`high` / `critical` / `phase_change` / `tamper` / `lockdown`)
- `heartbeat` — Lebenszeichen alle `30 s` mit monotonem `seq`

### 4.2 Beispiel `snapshot`

```json
{
  "schema": "vgt-guardian-msg-v1",
  "type": "snapshot",
  "node_id": "vgt-prod-fra01",
  "product": "gedefense-linux",
  "version": "7.0.0",
  "seq": 4821,
  "sent_at": "2026-12-25T11:45:00Z",
  "level": "green",
  "phase": "enforce",
  "protection_level": "full",
  "modules_active": 18,
  "modules_total": 18,
  "blocked_24h": 37,
  "active_bans": 4,
  "hardening_score": 83,
  "open_critical": 0,
  "summary": "Alle Schutzmodule aktiv und verifiziert."
}
```

### 4.3 Beispiel `alert`

```json
{
  "schema": "vgt-guardian-msg-v1",
  "type": "alert",
  "node_id": "vgt-prod-fra01",
  "product": "gedefense-linux",
  "version": "7.0.0",
  "seq": 4822,
  "sent_at": "2026-12-25T11:46:12Z",
  "severity": "critical",
  "code": "XDR.RANSOM_ENTROPY_BURST",
  "mitigated": true,
  "action": "freeze",
  "summary": "Ransomware-Sensor hat Prozessgruppe eingefroren."
}
```

### 4.4 Anti-Replay & Vertrauensregeln (Empfänger)

- `seq` muss je `node_id` **streng monoton** steigen (nur Neustart mit neuer `boot_nonce` darf `seq` zurücksetzen).
- Veraltete Nachrichten (`|now - sent_at| > 5 min` beim Live-Alert) werden markiert, niemals still als „aktuell" angezeigt.
- Bricht der Stream ab, zeigt Guardian **ehrlich** `OFFLINE / Verbindung verloren (zuletzt gesehen vor X Min.)` — niemals still weiter „Grün".
- Keine **rohen** HTML-Inhalte aus `summary` rendern (nur Plaintext).

---

## 5. Datenschutz & erlaubte Datenfelder

Guardian überträgt bewusst **keine**:
- Passwörter, Tokens, API-Keys, TLS-Private-Keys oder Pairing-Secrets nach Abschluss des Pairings
- Vollständigen Kommandozeilen, Datei-Inhalte, HTTP-Bodies, Cookies oder User-Agent-Strings
- Sensiblen Dateipfade außerhalb kurzer Modul-/Regel-IDs
- Ungefilterten Logs

---

## 6. Netzwerk- & Plattform-Realität (ehrlich dokumentiert)

| Szenario | Erreichbarkeit |
| --- | --- |
| **Server (`example.com`) → PC / Handy** | **Direkt** über feste IP/Domain + dedizierten Port (z. B. `9846/tcp`) |
| **PC (zu Hause) → PC / Handy im selben WLAN** | **Direkt** im LAN (keine Portfreigabe nötig) |
| **PC (zu Hause) → Handy unterwegs (Mobilfunk)** | Ohne Zusatz nicht direkt durch NAT/CGNAT: benötigt **IPv6**, Portfreigabe, eigenes **VPN** (z. B. WireGuard) oder ein späteres optionales **Zero-Knowledge-Blind-Relay** auf dem eigenen VGT-Server |

### OS-Push-Grenzen ohne zentralen Server
- **Desktop (Linux / Windows):** Dauerhaft offener mTLS-Stream → sofortige System-Notifications, minimaler RAM-/CPU-Verbrauch.
- **Android:** Schlanker Foreground Service mit Reconnect + Backoff + Doze-Ausnahme → echte Live-Alerts **ohne** Google FCM.
- **iOS (nicht im MVP):** Ohne APNs beendet das OS Hintergrund-Sockets aggressiv; zuverlässig nur beim Öffnen / Background-Refresh.

---

## 7. Abnahmekriterien für MVP (Phase 1)

1. `guardian.enabled = false` öffnet **keinen** Port.
2. Unbekannte Clients werden **vor** jedem Anwendungs-Parsing im TLS-1.3-Handshake abgelehnt (klassische Clients ohne ML-KEM ebenfalls).
3. Pairing-Token verfällt nach `120 s` und nach dem ersten Einlösen; Revoke trennt den Client sofort.
4. Jeder Client-Versuch, einen Befehl oder unbekannten Frame zu senden, führt zum Verbindungsabbruch.
5. IP-Wechsel des Handys (WLAN ↔ Mobilfunk) funktioniert ohne Neukonfiguration weiter (rein PQC-Key-basiert).
6. Verlust des Streams erzeugt innerhalb von `60 s` einen sichtbaren `OFFLINE`-Status auf PC/Handy.
7. Einheitliches `vgt-guardian-msg-v1`-Schema funktioniert unverändert für GeDefense Linux V7 und GeDefense Windows.

---

## 8. Geplante Umsetzungsschritte

1. **Linux V7 (`gedefense-guardian`):** Kleiner Read-Only-Go-Sidecar (nutzt bestehenden Desktop-Status-Socket + `overview/situation` + `control/pqc` + `MLKEM1024`/`SecP384r1MLKEM1024` mTLS).
2. **Simple PC UI / Tray-App:** Schlanker Client (Windows + Linux) mit Multi-Node-Liste (`example.com`, `Home-PC`, …), Ampel-Übersicht und nativen OS-Notifications.
3. **Guardian Mobile (Android):** Zero-Dep-/Kotlin-App mit QR-Scanner, Keystore-Key, Node-Übersicht und Foreground-Notification-Service.
4. **GeDefense Windows:** Implementiert exakt denselben Read-Only-`vgt-guardian-msg-v1`-Endpunkt.
5. *Optional später:* WordPress-Plugin-Export + selbstgehostetes Zero-Knowledge-Blind-Relay für Heim-PC ↔ Handy unterwegs.
