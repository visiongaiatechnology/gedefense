# Features & Point-Dokus

**Zweck:** Einstieg in die Feature- und Point-1–5-Dokumente. Die Feature-Dokus liegen im `docs/`-Wurzelbaum; dieses Portal bündelt sie, ohne Inhalte zu duplizieren.

| Dokument | Inhalt |
| --- | --- |
| [`POINT1-TITAN-EXEC-GATE.md`](../POINT1-TITAN-EXEC-GATE.md) | Titan + eBPF-LSM Exec-/Library-Gate: Vertrag, Aktivierungsprüfung, Status-Ehrlichkeit und Grenzen. |
| [`POINT2-PARSER-CELLS.md`](../POINT2-PARSER-CELLS.md) | Ephemere Parser-Gaia-Cells („Qubes-light“) mit isoliertem, privilegiertem `gedefense-cell-helper`. |
| [`POINT3-EGRESS-BEACON.md`](../POINT3-EGRESS-BEACON.md) | Per-Cgroup-Egress-Enforcement und C2-Beacon-/Exfiltrations-Erkennung (StyX). |
| [`POINT4-WITNESS.md`](../POINT4-WITNESS.md) | Out-of-Band-Witness-Attestation für Ledger-Head- und Boot-Posture-Checkpoints. |
| [`POINT5-LOCKDOWN.md`](../POINT5-LOCKDOWN.md) | Anti-Physical-Extraction / Emergency Lockdown mit Latch, Freigabe und ehrlichen Fähigkeitsgrenzen. |
| [`ANTISPYWARE.md`](../ANTISPYWARE.md) | Anti-Spyware-/Anti-Rootkit-Spezifikation `AP-0`–`AP-9`, Bedrohungsmodell, Erkennung und Verifikation. |
| [`L7-INLINE-PRODUCER.md`](../L7-INLINE-PRODUCER.md) | L7-Inline-Producer über Unix-Socket: HTTP-Inspektion, Blocking und Upstream-Weiterleitung ohne Webserver-Plugin. |
| [`WORKER-GUARD-SHARED-CGROUPS.md`](../WORKER-GUARD-SHARED-CGROUPS.md) | Worker Guard & LPE Guard auf geteilten systemd-Cgroups: Verhalten, Schutzlast und empfohlene Betriebswege. |
| [`CONFIGURATION.md`](../CONFIGURATION.md) | Konfiguration und operativer Lebenszyklus: Promotion-Gates, FIM, StyX, Settings und Betriebsregeln. |

**Angrenzend:** [`../API-REFERENCE.md`](../API-REFERENCE.md) · [`../architecture/README.md`](../architecture/README.md) · [`../README.md`](../README.md)
