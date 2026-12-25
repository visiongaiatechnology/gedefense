# Worker Guard & LPE Guard auf Standard-Debian/Ubuntu (geteilte systemd-Cgroups)

**Status:** Architektur-/Betriebsentscheidung (Welle 7, 2026-12-23). Kein Opt-in wurde neu eingeführt; das Verhalten ist fail-safe und wird hier transparent dokumentiert.

## 1. Beobachtung

Auf Standard-Debian/Ubuntu laufen Nginx und PHP-FPM als systemd-Services. systemd legt Master und alle Worker eines Dienstes in **dieselbe** Cgroup, z. B. `/system.slice/nginx.service` und `/system.slice/php8.2-fpm.service`.

`worker_guard` erkennt Worker über `comms`/`uids` und trennt Master/Control-Prozesse über die Kommandozeile (`exclude_units`, z. B. `nginx: master process`, `php-fpm: master process`). Weil eine Cgroup nur als Ganzes in einen **strict Titan-Scope** aufgenommen werden kann, wird eine Cgroup, die zusätzlich einen ausgeschlossenen Master enthält, bewusst komplett übersprungen:

- `worker_guard`: `skipped_cgroups[]` nennt Cgroup-ID, Pfad, Comm und Grund; ein Event `worker_guard.strict_scope_skipped` weist darauf hin.
- `lpe_guard`: Der Socket-Policy-Plan wird aus denselben klassifizierten Worker-Cgroups gebaut. Sind keine Worker-Cgroups übrig, bleibt `socket_policy` leer und `lpe_guard` bleibt im beobachtenden Modus. `POST /api/v1/lpe-guard/apply` erzwingt keine leere Policy und meldet den Zustand ehrlich.

Das ist **kein vergessener Bug**, sondern eine Availability-Entscheidung: Ein Master im strict exec/mmap-Scope könnte beim Reload/Upgrade oder durch eine fehlklassifizierte Regel den gesamten Webdienst mitnehmen. Ein Cgroup-weiter LPE-Socket-Deny würde zudem auch den Master treffen.

## 2. Was trotzdem schützt

- **L7-Inline-WAF** und **Kinetic/XDR** arbeiten unabhängig von Worker-Cgroups.
- **Titan-Exec** bleibt als globales Gate mit seiner Allowlist aktiv; der übersprungene strict Titan-Scope ist eine zusätzliche Verschärfung für die Worker, kein Ersatz für das globale Gate.
- **StyX** kann für die geteilte Nginx-Cgroup per `per_cell` mit `mode:"enforce"` und einer expliziten Allowlist betrieben werden (siehe `docs/POINT3-EGRESS-BEACON.md`, `docs/CONFIGURATION.md`). Die Cgroup wird dabei als Ganzes betrachtet; die Allowlist muss deshalb den tatsächlichen Upstream-/DNS-Traffic abdecken.
- **Crash-Erkennung** ist für Worker in übersprungenen Cgroups nicht über den Worker-Guard-Scope verfügbar; systemd-/journald-Meldungen und XDR bleiben die Evidenzquelle. Das ist im Status (`skipped_cgroups`/`reason`) sichtbar.

## 3. Empfohlene Betriebswege

1. **Standard-Deployment (empfohlen für schnelle Inbetriebnahme):** Geteilte systemd-Cgroups akzeptieren, `worker_guard`/`lpe_guard`-Status lesen und die Lücke dokumentieren. L7, Kinetic/XDR, Titan-Exec (global), StyX-Per-Cell und Hardening tragen die Schutzlast. Keine Cgroup „erzwingen“, die den Master enthält.
2. **Vollständiger Worker-Scope:** Nur in einer Umgebung, in der Master und Worker **getrennte Cgroups** haben (z. B. dedizierte Containment-/Sandbox-Slices oder ein Betreiber-Orchestrator, der Worker in eigene Scopes startet). Danach `worker_guard`-Scan prüfen: `workers[]` nicht leer, `skipped_cgroups[]` leer; erst dann `lpe_guard`-Apply mit nicht-leerer `socket_policy[]`.
3. **Kein stilles Aufweichen:** Eine spätere Option „shared service cgroups trotzdem in den strict Scope“ müsste mindestens Master-PID/Unit-Verifikation, einen expliziten Opt-in, Reload-/Upgrade-Risiko und eine Allowlist für Master-Execs enthalten. Sie ist **nicht** Teil von 6.4.5/7.0-Welle 7 und darf nicht als versteckte Default-Änderung eingeführt werden.

## 4. Diagnose

```bash
# Service-Cgroup anzeigen (Platzhalter-Unit)
systemctl show -p ControlGroup nginx php8.2-fpm
# Worker-/LPE-Status
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/worker-guard/status" | jq '{workers, skipped_cgroups, strict_reason}'
curl -sS -H "Authorization: Bearer $TOKEN" "$API/api/v1/lpe-guard/status" | jq '{mode, capability, reason, socket_policy}'
```

Wenn `skipped_cgroups` leer ist, `workers` aber leer bleiben: `comms`/`uids`/`exclude_units` prüfen. Wenn `skipped_cgroups` gefüllt ist: das ist der erwartete geteilte-systemd-Fall; nicht die Allowlist erweitern und nicht `apply` erzwingen.

## 5. Grenzen

- Die Erkennung ist kommandozeilen-/comm-basiert; abweichende Distribution-Paketnamen müssen in `comms` gepflegt werden.
- Der Labornachweis (Datasheet 6.4.5) zeigt diesen Zustand auf Ubuntu 24.04 mit Nginx 1.22 und PHP-FPM 8.2; andere Init-Systeme/Container-Runtimes können abweichende Cgroup-Layouts haben.
- `lpe_guard`-Socket-Policy und StyX sind Cgroup-weit; bei geteilten Cgroups gibt es keine per-PID-Ausnahme.
