# ADR 0002 — VGT4-Privilegienschichtung: Control Plane ↔ Core über Unix-Socket/HMAC

- **Status:** akzeptiert, umgesetzt; Welle-6-Dokumentation
- **Kontext:** `gedefense-control` (Go, Userland) darf keine Kernel-/XDP-/BPF-LSM-Rechte halten. Der privilegierte Rust-Core (`gedefense-core`) besitzt Map-/Hook-Zugriff; ein kompromittierter Control-Prozess soll den Core nicht frei steuern können.
- **Entscheidung:** Schmale, authentisierte IPC-Grenze:
  - VGT4-Nachrichten über Unix-Socket, MAC-geschützt, mit Nonce/Zeitstempel, strikter Feld-/Längenprüfung und konstantem Zeitvergleich; Antworten werden vor dem Parsen authentifiziert. Ein VGT3-Peer wird als Protokoll-Mismatch abgelehnt, nie mit einem Legacy-Verifier akzeptiert.
  - Nur explizit implementierte Kommandos mit kanonischen Feldern; `coreipc` dekodiert in reine Wire-DTOs, Domänenvalidatoren werden vom Root fail-closed injiziert (Quarantine-Pfad, Hardening-Katalog, TitanExec-Pfad).
  - Der Core erzwingt eigene Grenzen (Allowlist, Broad-Sector, Größen-/Mengenlimits, Private-Path-Policy) und verweigert unerwartete Ziele; der Control-Prozess ist nicht die einzige Authorisierungsschicht.
  - Kritische Schreibpfade (Policy/State) sind zusätzlich signiert/verschlüsselt; „unverified“ wird nie als Enforcement ausgegeben.
- **Konsequenzen:** Klare Angriffsfläche, testbare Wire-Vektoren und unabhängige Verifikation; Preis ist doppelte Validierung und ein sorgfältig gepflegtes Kommando-Schema (in `internal/coreipc` zentralisiert).
- **Belege:** `control/internal/coreipc/`, `rust/gedefense-core/src/main.rs`, `docs/POINT1-TITAN-EXEC-GATE.md`, `control/coreipc_compat_contract_test.go`.
