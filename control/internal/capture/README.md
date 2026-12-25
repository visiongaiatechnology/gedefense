# `control/internal/capture` — Capture-Helper Wire/Client/Server (Welle 3B)

**Layer:** L3 (Domain Engine), Welle 3B. **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** ausschließlich Go-Standardbibliothek (`bufio`, `context`, `encoding/base64`, `encoding/json`, `errors`, `fmt`, `io`, `log`, `net`, `os`, `os/signal`, `os/user`, `path/filepath`, `strconv`, `strings`, `sync`, `syscall`, `time`). Keine Modul-Importe, keine L3-Querimporte (`flowguard`, `workerguard`), kein Root, keine externen Abhängigkeiten.

## Zweck

Der Read-only-Capture-Helper-Kern aus `control/capture_helper.go` (371 Z.) und `control/capture_helper_linux.go` (312 Z.) ist 1:1 nach `internal/capture` gehoben worden; Sicherheits-, Bound-, Peer-, Pfad-, Frame- und Protokoll-Logik sind unverändert. Die Aufteilung unter der 500-Zeilen-Regel:

| Datei | Inhalt |
| --- | --- |
| `capture.go` | Paketdoku, Konstanten, Sentinels `ErrTimeout`/`ErrUnsupported`/`ErrProcConnectorUnsupported`, `Config` + `Normalize`, `Packet`, `ExitRecord`, `PacketSource`, `Runtime` |
| `wire.go` | Wire-DTOs `Request`, `Ack`, `WirePacket`, `WireExit` mit unveränderten JSON-Tags/Feldreihenfolge; Paket-/Exit-Konvertierung; `readHelperLine` (16 KiB Zeilenbound, kein Error-Latch über Read-Timeouts); `writeHelperJSONLine` (5 s Write-Budget) |
| `validate.go` | `ValidateRequest`: geschlossenes Op-Vokabular (`capture`, `proc_exit`), ≤8 Interfaces (≤15 B, Charset), 1..8 Ports ≠ 0, Payload 512..2048 |
| `path.go` | `HelperSocketPath` (Env-Override nur gültig), `ValidSocketPath` (absolut, ≤256 B, sauber, kein `..`, kein NUL/CR/LF), `SocketPresent` (Lstat, nie Symlink) |
| `client.go` | Unprivilegierter Client: `Dial`, `OpenStream`, `Client.Read`/`Close`, `RunProcExitHelperStream`; 2 s Dial-, 5 s Ack-, 500 ms Read-Timeout, 1..2048 B Payload-Decode |
| `peer_linux.go` (`//go:build linux`) | `lookupControlUID`, `VerifyPeerCredentials`, `VerifyPeer` — `SO_PEERCRED` über `SyscallConn`/`GetsockoptUcred` |
| `server_linux.go` (`//go:build linux`) | `Serve`: Pfad-/Symlink-Refusal, 0660-Socket, Peer-Check, 4-Conn-Cap, `DisallowUnknownFields`, Request-/Ack-/Paket-/Proc-Exit-Sessions |
| `run_linux.go` (`//go:build linux`) | `Run`: SIGTERM/SIGINT-Kontext + `Runtime.Notify(ReadyMessage)` |

`control/capture_helper_other.go` (`//go:build !linux`, 10 Z.) bleibt unverändert im Root und liefert dort weiter `runCaptureHelper` mit der historischen Fehlermeldung.

## Vertrauensgrenze

- **Getrennter Helper-Prozess:** `gedefense-capture-helper.service` läuft als eigener Account (`gedefense-capture`), mit exakt `CAP_NET_RAW CAP_NET_ADMIN`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_PACKET`, `IPAddressDeny=any`, `NoNewPrivileges`, `ProtectSystem=strict`, `RuntimeDirectoryMode=0750`, `UMask=0077` und ohne Zugriff auf `/etc/vgt/gedefense`, `/var/lib/vgt/gedefense` oder `/run/vgt-gedefense`. Die Control Plane hält null Linux-Capabilities und kein AF_PACKET. Die Unit bleibt Root-/Packaging-Bestand und wurde nicht verändert.
- **Unix-Socket:** `net.Listen("unix", …)` auf dem validierten Pfad, anschließend `os.Chmod(socketPath, 0o660)`; der Root-Test und Audit-07 pinnen `0o660`. **Hinweis:** Der alte Dateikopf sprach von „0600“; tatsächlich galt im Code schon vor der Extraktion **0660** (Owner/Group, kein World-Zugriff), zusätzlich abgesichert durch den Peer-Check und den 0750-Runtime-Ordner. Es wurde nichts an den Rechten geändert.
- **Peer-Autorisierung (`SO_PEERCRED`):** `VerifyPeer` liest `syscall.GetsockoptUcred(fd, SOL_SOCKET, SO_PEERCRED)` über `SyscallConn().Control`. Erlaubt sind: root (`uid 0`), die Control-UID (`user.Lookup("gedefense")`, falls vorhanden) oder die eigene Helper-UID — letztere nur bei fehlender Control-UID oder wenn die Peer-PID die Helper-PID selbst ist (Same-Process-Testpeer). Jede andere UID/PID wird vor dem Lesen des Requests mit `peer uid … pid … is not permitted` abgewiesen; Nicht-Unix-Verbindungen werden abgelehnt.
- **Pfad-/Symlink-Schutz:** `ValidSocketPath` vor jedem `Dial`/`Serve`; `Serve` verlangt ein echtes Verzeichnis (`Lstat`, kein Symlink), verweigert Symlink oder Nicht-Socket am Socket-Pfad und entfernt nur einen verifizierten veralteten Socket (`os.ModeSocket`). Der Symlink-Refusal-Test belegt, dass das Ziel unangetastet bleibt.
- **Bounded Frames:** Request-Zeile 4096 B (`io.LimitReader(conn, 4097)` + `ReadBytes('\n')`), Stream-/Ack-Zeile 16 KiB, max. 4 gleichzeitige Verbindungen (`MaxConns`), Paket-Payload 1..2048 B (Base64, `StdEncoding`), Ports 1..8, Interfaces ≤8, `MaxPayloadBytes` 512..2048, Write-Budget 5 s, Ack-/Read-/Dial-Timeouts wie oben. `Normalize()` setzt Defaults 443/8443, 1536 B und kappt auf 8 Interfaces/Ports.
- **Protokoll:** newline-delimited JSON, exakt ein Request pro Verbindung; `DisallowUnknownFields`; Ack `{ok,error?}`; Paket `{peer,peer_port,port,payload_b64,udp?,at}`; Exit `{pid,signal,exit_code,at}`. `proc_exit`-Streams liefern erst nach `onReady`-Ack; `PID <= 0` und unparsebare Exit-Frames werden vom Client verworfen. Malformed JSON/Base64/leere oder >2048-B-Payloads im Paketstream mappen auf `ErrTimeout` (historisches Verhalten, Stream bleibt nutzbar); eine Zeile >16 KiB ist ein harter Fehler.
- **Kein AF_INET, kein `SCM_RIGHTS`/`socketpair`:** Der Transport ist ein Unix-Stream-Socket; `SCM_RIGHTS`/`ParseUnixRights` und manuelle `O_CLOEXEC`-Pfade gehören zu `internal/parsercells` bzw. anderen Paketen und kamen in den Capture-Dateien nicht vor. Es wurde keine solche Logik hinzugefügt oder entfernt.

## Injizierte L3-Abhängigkeiten (`Runtime`)

`internal/capture` kennt weder `flowguard` noch `workerguard` noch `sdNotify`:

```go
type Runtime struct {
    OpenCapture      func(Config) (PacketSource, error)
    RunProcConnector func(ctx context.Context, onReady func(), emit func(ExitRecord)) error
    Notify           func(string) error
}
```

| Ehemalige Root-/Peer-Abhängigkeit | Inversion in `internal/capture` | Root-Verdrahtung |
| --- | --- | --- |
| `flowguard.OpenCapture` | `Runtime.OpenCapture(Config) (PacketSource, error)` + neutrales `Config`/`Packet`/`PacketSource` | `capture_helper_compat_linux.go`: `runCaptureHelper` → `openLocalCapture`; `serveCaptureHelper`-Adapter mappt `flowguard.CaptureConfig` |
| `workerguard.RunProcConnector` | `Runtime.RunProcConnector(ctx, onReady, emit func(ExitRecord))` | `runCaptureHelper` + `serveCaptureHelper`-Adapter; `runProcExitSource`-Fallback bleibt Root |
| `sdNotify` | `Runtime.Notify(message)` | `runCaptureHelper` übergibt `sdNotify`; `Notify == nil` deaktiviert den READY-Datagram |
| `flowguard.ErrTimeout`/`ErrUnsupported`, `workerguard.ErrProcConnectorUnsupported` | neutrale Sentinels `ErrTimeout`, `ErrUnsupported`, `ErrProcConnectorUnsupported` | `mapCaptureError` (Root) hält beide Identitäten `errors.Is`-fähig; `captureHelperClient`/`rootPacketSource` mappen hin und zurück |

Neutrale Typen: `Config` (Interfaces, Ports, MaxPayloadBytes; `Normalize`), `Packet` (Peer, PeerPort, Port, Payload, UDP, At), `ExitRecord` (PID, Signal, ExitCode, At), `PacketSource` (`Read() (Packet, error)`, `Close() error`).

## Was im Root bleibt

- `control/capture_helper_compat.go` (291 Z.): Altnamen-Aliase (Konstanten, Wire-DTOs), `packetSource`, `captureHelperClient`, Wrapper `captureHelperSocketPath`, `validHelperSocketPath`, `helperSocketPresent`, `validateCaptureHelperRequest`, `dialCaptureHelper`, `openCaptureHelperStream`, `runProcExitHelperStream`; reine Feld-/Sentinel-Mapping-Funktionen; **Kompositionsentscheidung** `openPacketSource` (Helper-Socket bevorzugen, sonst lokaler `flowguard.OpenCapture`-Fallback mit historischem Fehlertext) und `runProcExitSource` (sonst `workerguard.RunProcConnector`).
- `control/capture_helper_compat_linux.go` (111 Z.): `captureOpener`/`procExitRunner`, `rootPacketSource`, `openLocalCapture`, `runCaptureHelper` (Runtime mit `flowguard.OpenCapture`, `workerguard.RunProcConnector`, `sdNotify`), `serveCaptureHelper` (Alt-Callback → `Runtime`), `verifyCaptureHelperPeerCredentials` (Delegation).
- `control/capture_helper_other.go`, `control/main.go` (`--capture-helper`, `--capture-helper-socket`), `control/tls_sensor.go` (`openPacketSource`), `control/worker_guard_sources.go` (`runProcExitSource`), `control/sdnotify.go`: **unverändert**.
- Root-`capture_helper_test.go`: **unverändert** (268 Z., 4 Tests inkl. Symlink-Refusal, Paket-/Proc-Exit-Streaming, Bounds, Peer-UID, Read-Timeout-Recovery, 4-Conn-Cap).
- `control/capture_helper_compat_test.go` (253 Z., neu): pinnt Sentinel-Identitäten, JSON-Parität der Alt-Aliase, Typ-Mapping-Roundtrips, Helper-Priorität in `openPacketSource` sowie den lokalen `flowguard.OpenCapture`-Fallback (übersprungen als root).

## Altname → neue Oberfläche

| Alt (Root) | Neu (`internal/capture`) |
| --- | --- |
| `defaultCaptureHelperSocket`, `captureHelperSocketEnv` | `DefaultHelperSocket`, `HelperSocketEnv` |
| `captureHelperMaxReqBytes`, `captureHelperMaxLineBytes` | `MaxRequestBytes`, `MaxLineBytes` |
| `captureHelperDialTimeout`, `captureHelperAckTimeout`, `captureHelperReadTimeout`, `captureHelperWriteBudget`, `maxCaptureHelperConns` | `DialTimeout`, `AckTimeout`, `ReadTimeout`, `WriteBudget`, `MaxConns` |
| `captureHelperRequest`, `captureHelperAck`, `captureHelperPacket`, `captureHelperExit` | `Request`, `Ack`, `WirePacket`, `WireExit` (Root: Aliase) |
| `packetSource`, `captureHelperClient` | `PacketSource`, `Client` (Root: `packetSource` + Wrapper `captureHelperClient`) |
| `captureHelperSocketPath`, `validHelperSocketPath`, `helperSocketPresent` | `HelperSocketPath`, `ValidSocketPath`, `SocketPresent` |
| `validateCaptureHelperRequest`, `dialCaptureHelper`, `openCaptureHelperStream`, `runProcExitHelperStream` | `ValidateRequest`, `Dial`, `OpenStream`, `RunProcExitHelperStream` |
| `serveCaptureHelper`, `runCaptureHelper`, `captureOpener`, `procExitRunner` | `Serve`, `Run`, `Runtime`-Callbacks (Root-Adapter) |
| `verifyCaptureHelperPeerCredentials`, `verifyCaptureHelperPeer`, `lookupControlUID` | `VerifyPeerCredentials`, `VerifyPeer`, `lookupControlUID` |

## Audit-Anker (Welle 3B)

Die Audit-Skripte lesen `capture_helper*` über ihren `read()`-Fallback als Konkatenation aller nicht-Test-`.go`-Dateien in `control/internal/capture/` (Fallback in `scripts/audit/*` vom Lead; nicht Teil dieses Pakets). Die verschobenen Anker liegen jetzt hier:

| Anker | Ort |
| --- | --- |
| `SO_PEERCRED` | `peer_linux.go`: `syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)` |
| `0o660` | `server_linux.go`: `os.Chmod(socketPath, 0o660)`; Log `mode=0660` |
| `verifyCaptureHelperPeerCredentials` | `peer_linux.go`: `VerifyPeerCredentials` (Root-Wrapper hält Altnamen) |
| `verifyCaptureHelperPeer` | `peer_linux.go`: `VerifyPeer` |
| `validHelperSocketPath` | `path.go`: `ValidSocketPath` |
| `helperSocketPresent` | `path.go`: `SocketPresent` |
| `maxCaptureHelperConns` | `capture.go`: `MaxConns` (Root-Alias) |
| `captureHelperMaxReqBytes`, `captureHelperMaxLineBytes` | `capture.go`: `MaxRequestBytes`, `MaxLineBytes` |
| `captureHelperWriteBudget` | `capture.go`: `WriteBudget` |
| `captureHelperDialTimeout`, `captureHelperAckTimeout`, `captureHelperReadTimeout` | `capture.go`: `DialTimeout`, `AckTimeout`, `ReadTimeout` |
| `captureHelperSocketPath` | `path.go`: `HelperSocketPath` |
| `captureHelperRequest/Ack/Packet/Exit`, `captureHelperClient` | `wire.go` (`Request`, `Ack`, `WirePacket`, `WireExit`), `client.go` (`Client`); Root-Aliase/-Wrapper |
| `runCaptureHelper`, `serveCaptureHelper` | `run_linux.go` (`Run`), `server_linux.go` (`Serve`); Root-Adapter |
| `IPAddressDeny=any`, `CAP_NET_RAW CAP_NET_ADMIN`, `RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_PACKET`, `RuntimeDirectoryMode=0750`, `UMask=0077`, `--capture-helper`, `--capture-helper-socket=…` | **nicht verschoben**: `packaging/systemd/gedefense-capture-helper.service` |
| `SCM_RIGHTS`, `ParseUnixRights`, `O_CLOEXEC`, `socketpair` | **nicht Teil des Capture-Helpers** (gehören zu `internal/parsercells` bzw. anderen Pfaden; in den alten Capture-Dateien nicht vorhanden) |

## Tests

```bash
cd control
gofmt -l internal/capture capture_helper*.go
go test -count=1 ./internal/capture
go test -race -count=1 ./internal/capture
go test -count=1 -run 'Capture' .
go test -count=1 .
go vet ./...
go build ./...
```

- `capture_test.go`: Sentinel-Texte, `Config.Normalize` (Defaults/Truncation/Payload-Grenzen, Input unmutiert), `ValidateRequest` (alle Op-/Bound-/Charset-Fälle).
- `path_test.go`: `ValidSocketPath` (256/257 B, `..`, Doppelslash, Steuerzeichen), `HelperSocketPath` (Env gültig/ungültig/leer), `SocketPresent` (Datei, Symlink, echter Socket).
- `wire_test.go`: JSON-Feldvertrag der vier Frames (Tags, `omitempty`, Reihenfolge, Zeitformat), Paket-Roundtrip inkl. 2048-B-Grenze und 2049-B-Refusal, Exit-Roundtrip/`PID<=0`-Filter, `readHelperLine` (exakt 16 KiB ok, 16 KiB+1 abgelehnt, Partial-EOF, Clean-EOF, Timeout), `writeHelperJSONLine`.
- `client_test.go`: Paket-/Fehlerframe-Roundtrip, Malformed-/Oversize-Frames → `ErrTimeout`, harter Zeilenbound, kein Fehler-Latch nach Malformed/Timeout, Nil-/Close-Semantik, `Dial`-/`OpenStream`-/`RunProcExitHelperStream`-Fehlerpfade inkl. `nil`-Context.
- `server_linux_test.go`: Symlink-/Nicht-Socket-/Symlink-Dir-/Pfad-Refusal; Paket-Roundtrip inkl. 2048-B-Payload, UDP, 0660-Modus, Socket-Cleanup, `OpenCapture`-Scope; Default-Normalisierung + Idle-Timeout-Recovery; Proc-Exit-Stream inkl. `PID<=0`-Drop und `context.Canceled`.
- `server_bounds_linux_test.go`: 12 feindliche Requests (unbekanntes Op, Malformed, Unknown-Field, Validierungsfehler, leerer/4096-B-/4097-B-Request) mit Ack-Text und Nachweis, dass keine Runtime-Callback lief; 4-Conn-Cap + 5. Verbindung abgelehnt.
- `peer_linux_test.go`: `VerifyPeerCredentials` erlaubte/abgelehnte UID/PID-Kombinationen inkl. exakter Mismatch-Meldung; `VerifyPeer` lehnt `net.Pipe` ab und akzeptiert einen echten Same-Process-Unix-Socket über den `SO_PEERCRED`-Syscall.
- Root: unveränderte `capture_helper_test.go` plus `capture_helper_compat_test.go`.

**Nicht-Linux-Build:** `internal/capture` kompiliert ohne Linux-Dateien (`capture.go`, `wire.go`, `validate.go`, `path.go`, `client.go`); `Serve`/`Run`/`VerifyPeer*` sind Linux-only. Root `capture_helper_other.go` bleibt für `!linux` zuständig. `GOOS=darwin go build ./internal/capture` (und `GOOS=windows`) wird geprüft. Ein voller `GOOS=darwin go build ./...` scheitert auf HEAD 1026c52 bereits vor dieser Welle in `internal/parsercells`, `internal/coreipc` und `internal/policy` (Linux-Syscall-Konstanten); das ist ein dokumentierter Vorzustand außerhalb dieses Scopes.

## Restrisiken / offene Punkte

- **Socket-Modus:** 0660, nicht 0600 (siehe oben). Eine Änderung auf 0600 wäre eine Verhaltens-/Security-Änderung und unterblieb; der Root-Test erwartet 0660.
- **Peer-UID-Mismatch im Integrationstest:** Der echte `SO_PEERCRED`-Pfad wird für einen Same-Process-Socket getestet; ein Peer mit fremder UID erfordert einen zweiten Systemaccount/Prozess und wird über die reine `VerifyPeerCredentials`-Tabelle (inkl. Mismatch-Fall) abgedeckt, nicht über einen privilegierten Multi-UID-Lauf.
- **Signal-/Ready-Pfad:** `Run` (SIGTERM/SIGINT, `Runtime.Notify`) ist nicht als Subprozess-Integrationstest abgedeckt; `Serve` + `Runtime` + `serveCaptureHelper`-Wiring sind getestet.
- **Vollständiger Nicht-Linux-Root-Build:** siehe Vorzustand oben; nur `internal/capture` wurde gezielt cross-kompiliert.
- **Audit-07:** hängt am `capture_helper*`-Fallback des `read()`-Helpers; die Anker `SO_PEERCRED` und `0o660` sind in `peer_linux.go` bzw. `server_linux.go` vorhanden.
