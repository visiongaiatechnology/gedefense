# Link-Pin-Handoff über Core-Neustarts (AP 6.4, v6.4.0)

Status: **implementiert + Pure-Logik-Tests grün; Live-BPF-/Real-Host-Verhalten NOT_TESTED**
(CI hat keine BPF-Rechte und kein bpffs). Dieses Dokument beschreibt Pin-Layout,
Adopt-/Update-Sequenz, Fallback-Politik, Crash-Fenster, Statusfelder und die
Testmatrix. Es behauptet keine auf echter Hardware gemessene Kontinuität.

## 1. Ziel

Beim A/B-Update oder einem Core-Neustart soll `titan-exec`/XDP nicht kurzzeitig
„offen“ zurückfallen: Die Kernel-Anhaftung überlebt den Prozesswechsel über
bpffs-Pins, und das neue Programm übernimmt die bestehende Link-Identität
atomar (`BPF_LINK_UPDATE`), statt zuerst zu detachen. Wo der Kernel das nicht
unterstützt, wird das neue Programm **zuerst** angehängt und die alte Anhaftung
erst danach gelöst (fail-safe Überlappung statt Lücke).

## 2. Pin-Layout

```
<--bpf-pin-root>/                      (Default /sys/fs/bpf/gedefense)
├── EXEC_EVENTS …                      AP-0 Map-Pins (unverändert, self_defense)
├── .<map>.tmp                         temporärer Map-Pin während atomarem Ersatz
└── links/
    ├── xdp-<iface>                    XDP-Link (z. B. xdp-eth0)
    ├── lsm-<hook>                     LSM-Link (z. B. lsm-bprm_check_security)
    └── <name>.tmp.<pid>               Install-Temp-Pin während eines Handovers
```

- Der Scope (Interface-Name bzw. LSM-Hook) wird strikt validiert: 1–32 Zeichen,
  `[A-Za-z0-9._@-]`, kein `/`, kein `..`, kein führender Punkt/Bindestrich.
  Ungültiger Scope ⇒ **keine Pin-Kontinuität** (Status `legacy`), niemals ein
  umgeschriebener anderer Pfad.
- `<pin-root>` muss absolut, nicht `/` und ein echtes bpffs sein
  (`statfs`-Magic `0xcafe4a11`); sonst wird kein `links/` angelegt.
- Fremde/unerwartete Knoten (Symlink, Verzeichnis) an einem Pin-Pfad werden
  **nie** adoptiert und **nie** gelöscht – der Handoff degradiert und meldet
  ehrlich.
- Temp-Pins eines abgestürzten Vorgängers werden beim Start erkannt
  (`<name>.tmp.<pid>`), als einzige Altquelle adoptiert und nach dem Handover
  entfernt; mehrere/verwaiste Temp-Pins werden bounded (≤ 64 Verzeichniseinträge)
  aufgeräumt.

## 3. Sequenzen

### 3.1 XDP mit BPF_LINK_UPDATE (Normalfall, Kernel ≥ 5.7 mit XDP-Links)

```
Start
  ├─ gepinnter Link vorhanden?
  │    ├─ ja  → PinnedLink::from_pin → FdLink → XdpLink
  │    │        → Xdp::attach_to_link  (BPF_LINK_UPDATE, atomar)
  │    │        → Pin bleibt gültig, kein Detach-Fenster   ⇒ xdp=updated
  │    └─ nein → attach (driver → skb) → take_link → FdLink::pin
  │               ⇒ xdp=pinned
  └─ Update nicht unterstützt/fehlgeschlagen:
       attach neues Programm (alter Link bleibt aktiv!) → Pin-Temp
       → alten Pin lösen → Pin canonical → Temp löschen      ⇒ xdp=adopted
```

Fehlerregel: Bei jedem Fehler bleibt der alte gepinnte Link aktiv; es wird nie
vorzeitig unpin/detach ausgeführt. Schlägt auch der Ersatz-Attach fehl, fällt
der Loader wie bisher auf generic XDP und danach TC-Ingress zurück; der Zustand
meldet `xdp=legacy` (alte Anhaftung kann weiter bestehen, aber der neue Core
übernimmt sie nicht).

### 3.2 LSM (kein BPF_LINK_UPDATE im Kernel)

LSM-Programme sind additiv (mehrere Hooks dürfen gleichzeitig laufen), deshalb:

```
attach neues LSM-Programm      (altes gepinntes Programm bleibt aktiv)
→ take_link → FdLink → Pin nach <name>.tmp.<pid>
→ alten Pin entfernen          (erst nach erfolgreichem Attach + Temp-Pin!)
→ Pin canonical erzeugen
→ Temp-Pin entfernen                                        ⇒ lsm=adopted
```

Ohne Alt-Pin: `attach → take_link → pin` ⇒ `lsm=pinned`. Schlägt das Pinning
fehl, wird der frische Link erneut in-process attached (kein Hook ohne Programm)
und `lsm=legacy` gemeldet; eine über den Temp-Pin gesicherte Verbindung bleibt
bis zur Reparatur beim nächsten Start bestehen.

### 3.3 cgroup_skb

cgroup-Attach bleibt auf dem bestehenden **AllowOverride**-Pfad: ein Restart
ersetzt die vorherige Anhaftung, es entstehen keine Duplikate. aya 0.14 liefert
je nach Kernel entweder eine `bpf_link`- oder eine `BPF_PROG_ATTACH`-Variante
für denselben Programmtyp; ein unbedingtes `take_link`/Pin könnte auf der
Legacy-Variante das gerade angehängte Programm wieder detachen. Es gibt zudem
keine `attach_to_link`-API für cgroup-Links. Der Status ist daher ehrlich
`cgroup=legacy`: die Kernel-Anhaftung ist netlink-persistent/idempotent, aber es
wird keine bpffs-Pin-Kontinuität behauptet. Ein Ausbau ist an eine aya-Version
mit stabiler cgroup-Link-Update-API gebunden (Vendor wird nicht gepatcht).

## 4. Map-Pin-Neustart (AP-0-Härtung)

`self_defense::SelfDefenseCore::load` pinnt die 23 kritischen Maps. Beim
zweiten Start existieren die Pins des Vorgängers:

1. Klassifikation: fehlt → `Fresh` (`BPF_OBJ_PIN`); reguläre Datei → `Replace`;
   Symlink/Verzeichnis → **Refuse** (kein Löschen, kein Adoptieren).
2. `Replace` läuft atomar: erst `pin(temp)` (`.NAME.tmp`), dann
   `rename(temp, canonical)`. Unterstützt die bpffs-Version kein `rename`
   (`EPERM`), folgt der explizite Fallback: alten Pin löschen, dasselbe
   Map-Objekt erneut pinnen, Temp entfernen. Der Fallback ist ein kurzes,
   dokumentiertes Fenster – kein stiller Fehlschlag.
3. Das Manifest wird mit der **neuen** Datei-Identität (dev/ino) aufgenommen.
   Ein Pin des Vorgängers ist damit **kein** Tamper: der erste Poll erzeugt
   keinen falschen `XDR.SELF_TAMPER`-Record. `XDR.SELF_TAMPER` bleibt für
   fehlende/ersetzte Pins **nach** dem Start unverändert (bounded Queue,
   max. 8 Records/2 KiB pro Drain).
4. Temp-Reste eines Crashes werden beim Start nur entfernt, wenn sie regulär
   sind; fremde Knoten bleiben unangetastet.

## 5. Statusfelder (additiv, PING-Suffix)

Der Core hängt zwei additiv-bounded Suffixe an die PING-Mode-Zeichenkette an
(kein neuer IPC-Befehl, kein Formatbruch); `+link-handoff:` ist der
Start-Handoff, `+map-pins:` wird bei **jedem** PING aus dem aktuellen
SelfDefenseCore-Zustand neu komponiert (siehe §9.3):

```
+link-handoff:xdp_link=<updated|adopted|pinned|legacy|unavailable>,
              lsm_link=<…>,cgroup_link=legacy,link_replace_ok=<u64>,
              link_replace_fail=<u64>,link_pin_ok=<u64>,link_pin_fail=<u64>
+map-pins:map_pins=<fresh|adopted|degraded|unavailable>,map_pin_fresh=<u64>,
          map_pin_adopt_ok=<u64>,map_pin_adopt_fail=<u64>
```

- `<updated>` = bestehender Link atomar per BPF_LINK_UPDATE übernommen.
- `<adopted>` = alter Pin vorhanden, neues Programm per Attach-first/Pin ersetzt.
- `<pinned>` = frisch angehängt und für den nächsten Start gepinnt.
- `<legacy>` = Anhaftung ohne Pin-Kontinuität (kein bpffs, Pin-Fehler,
  cgroup-Pfad); keine falsche Kontinuitätsbehauptung.
- `<unavailable>` = nichts angehängt/gepinnt.
- LSM aggregiert Zell-Socket- und Titan-Hooks mit dem *schlechtesten* Token.
- Der bestehende `+titan-exec:`-Rewriter der Control Plane lässt unbekannte
  Suffixe unverändert stehen; ältere Control Planes behandeln `core_mode` als
  opaken String. `SELF_GUARD_STATUS` bleibt bewusst bei den neun eingefrorenen
  Feldern, damit der strenge Parser einer älteren Control Plane weiter läuft.

Ein zusätzlicher Startup-Log (stderr, bounded, ohne Pfade/Secrets) meldet
`pin handoff: xdp_link=… lsm_link=… cgroup_link=… link_replace_ok=… …`.

## 6. Crash-Fenster

| Zeitpunkt des Crashes | Zustand danach | Nächster Start |
|---|---|---|
| vor jedem Attach | alter gepinnter Link unverändert aktiv | Update über Alt-Pin |
| nach neuem Attach, vor Temp-Pin | alter Link aktiv, neuer weg | Update über Alt-Pin |
| nach Temp-Pin, vor Alt-Pin-Löschung | alter Link + Temp-Pin (neu) | Alt-Pin gewinnt, Temp wird aufgeräumt |
| nach Alt-Pin-Löschung, vor Canonical-Pin | nur Temp-Pin (neu) | Temp wird als Altquelle adoptiert und canonical gepinnt |
| nach Canonical-Pin | Canonical-Pin (neu) | Update/Adopt normal |

## 7. Voraussetzungen und Grenzen

- bpffs muss gemountet sein (typisch `/sys/fs/bpf`); sonst `legacy`/`unavailable`.
- Kernel mit `BPF_LINK_UPDATE` für XDP: Update-Pfad; ohne: Attach-first-Fallback.
- LSM benötigt aktives BPF-LSM (`lsm=...,bpf`) und BTF – unverändert.
- cgroup-Pin-Kontinuität: nicht in diesem Baustein (siehe 3.3).
- Keine neuen Cargo-Abhängigkeiten, keine Änderung an `rust/vendor/aya/**`.
- Live-Verhalten (echte Links/adopt/update/rename auf bpffs) ist
  **NOT_TESTED**; die Testmatrix unten deckt Pfad-/Sequenz-/Statuslogik und die
  Map-Pin-Entscheidung mit Temp-Verzeichnissen ab.

## 8. Testmatrix (lokal, WSL Ubuntu 24.04, Rust 1.97.1)

| Test | Prüft |
|---|---|
| `link_handoff::tests::scope_validation_*` | Pfad-/Namens-Sicherheit (kein `..`, kein `/`, Länge) |
| `pin_paths_are_scope_and_kind_specific_*` | program-/scope-spezifische Pfade, Temp-Sibling |
| `handoff_sequences_never_release_the_old_pin_*` | Reihenfolge: Attach vor Release, Canonical-Pin nach Release |
| `states_aggregate_to_the_worst_outcome` | Status-Aggregation |
| `counters_saturate_*` | bounded Zähler |
| `ping_suffix_is_bounded_and_carries_*` | PING-Suffix-Inhalt und Länge |
| `old_pin_discovery_prefers_the_canonical_pin` | Temp-Erkennung/Reparatur |
| `irregular_canonical_nodes_are_reported_not_deleted` | Symlink wird nicht gelöscht/adoptiert |
| `map_pin_targets_never_treat_previous_pins_as_tamper` | Missing/Regular/NotRegular ⇒ Fresh/Replace/Refuse |
| `atomic_pin_replacement_keeps_one_canonical_node_*` | rename-Pfad, Temp-Cleanup |
| `atomic_pin_replacement_falls_back_when_rename_*` | Fallback ohne rename-Support |
| `map_pin_state_reflects_the_restart_outcome` | fresh/adopted/degraded/unavailable |
| `map_pin_ping_suffix_is_bounded_and_truthful` | Map-Pin-Statusfeld |

Nachweise: `cargo +1.97.1 test --locked -p gedefense-core` →
**289 passed, 0 failed, 5 ignored**; `cargo +1.97.1 check --locked -p gedefense-core`
→ Exit 0; `cargo +nightly-2026-07-16 check --locked -p gedefense-ebpf --target
bpfel-unknown-none -Z build-std=core` → Exit 0; `rustfmt --check` auf den
geänderten Dateien leer (bestehender Repo-Drift unverändert).

---

## 9. AP 6.4 Betriebsdetails: Selfhealing, FD-Limit und Dashboard-Projektion

### 9.1 Punktfreie Temp-Namen und Scope-Encoding

- Map-Pin-Ersatz nutzt ausschließlich **punktfreie Temp-Siblings** im Pin-Root:
  `<map>.tmp` (Map-Pin) bzw. `<name>.tmp.<pid>` (Install-Temp-Pin während eines
  Handovers). Der Name wird aus dem bereits validierten Map-/Scope-Namen
  abgeleitet; eine punktfreie Form verhindert, dass ein Temp-Pin von einem
  späteren `?`-/Glob-/Manifest-Scan als regulärer Pin fehlklassifiziert wird.
- Der **Scope** (Interface-Name oder LSM-Hook) wird strikt encodiert/validiert:
  1–32 Zeichen, nur `[A-Za-z0-9._-]`, kein `/`, kein `..`, kein leerer Wert.
  Ungültiger Scope ⇒ **keine Pin-Kontinuität** (Status `legacy`), niemals ein
  Pin außerhalb des Scope-Verzeichnisses. Program-/Kind-Anteile bleiben getrennt
  (`xdp`, `lsm`, `cgroup`), damit ein Programm nicht den Pin eines anderen
  Handoff-Typs adoptiert.

### 9.2 Selfhealing-Semantik (event-first, Replaced ist Tamper)

1. **Missing**: `inspect_pin` meldet `ENOENT` ⇒ genau ein
   `KIND_PIN_MISSING`-Event (`detail` = Map-Name) mit Rate-Limit/Dedupe; der
   Go-Control-Client erzeugt daraus ein `XDR.SELF_TAMPER`-Incident
   (`SBC-EVID-08`, observe-only, **keine** aktive Response).
2. **Wiederherstellung**: der Core versucht bounded/rate-limitiert ein erneutes
   Pinning. Erfolg ⇒ das nächste Verify beobachtet `Healthy` und emittiert
   `KIND_PIN_RESTORED` (`detail` = Map-Name). Ein wiederhergestellter Pin wird
   damit als **eigene Evidenz** sichtbar; das historische Missing-Event/Incident
   bleibt unverändert erhalten.
3. **Replaced = Tamper**: ein vorhandener Pin mit fremdem Inode/Typ wird **nie**
   automatisch überschrieben oder „repariert“; er erzeugt
   `KIND_PIN_REPLACED` und bleibt bis zur expliziten Operator-Entscheidung ein
   Tamper-Befund. Kein Auto-Overwrite, keine stillen Status-Reparatur.
4. **Status-Heilung ohne Evidenz-Löschung**: `SelfGuardReport` darf nach einer
   glaubwürdigen Recovery wieder `state="active"` melden (Pins verfügbar, keine
   aktuellen Missing-/Replaced-Evidenz, Canary gesund). Historische
   `XDR.SELF_TAMPER`-Incidents und Evidence-Roots bleiben unverändert
   nachweisbar; ein Statusfeld überschreibt nie die Audit-Historie.

### 9.3 PING-Suffix `+map-pins:` und Go-Projektion

Der Core komponiert das Segment **bei jedem PING dynamisch** aus dem aktuellen
SelfDefenseCore-Zustand (`poller.rs::compose_ping_mode`, stale/doppelte
Start-Segmente werden ersetzt, bounded) — ein nach dem Start geheilter Pin
erscheint daher im nächsten PING als `adopted`/`fresh`, nicht mehr als
eingefrorenes `unavailable`:

```text
+map-pins:map_pins=<fresh|adopted|degraded|unavailable>,
           map_pin_fresh=<u64>,map_pin_adopt_ok=<u64>,map_pin_adopt_fail=<u64>
```

`SELF_GUARD_STATUS` meldet `missing`/`replaced` als **aktuelle** Zählung der
Manifest-Einträge (nicht kumulativ); die historische Event-/Queue-Evidenz
(`KIND_PIN_MISSING`/`KIND_PIN_REPLACED`) bleibt davon unberührt. Der Go-Client
parst das PING-Segment **streng und additiv** (unbekannte künftige Felder
werden ignoriert, doppelte/malformed Felder ⇒ `invalid`), projiziert es in
additive `map_pins`/`map_pin_*`-Felder des Antispyware-Status und nutzt es
**nur defensiv**: `map_pins=unavailable`/`degraded` oder ein malformed Suffix
kann den Status nur verschlechtern, niemals „active“ erfinden. Ein unbekanntes
Zustands-Token wird angezeigt, aber nicht als bekannt gewertet. Die
SELF_GUARD_STATUS-Neun-Feld-Form bleibt unverändert (Kompatibilität alter
Control-Planes).

### 9.4 FD-Limit der Core-Unit

`packaging/systemd/gedefense-core.service` setzt `LimitNOFILE=65536`. Die
on-write-/Fanotify-Sensoren halten einen Filedescriptor pro beobachtetem
Drop-Pfad plus fd-verankerte Quarantäne-Handles; das Kernel-Soft-Limit von 1024
führte unter Last (~350 FDs) zu `Too many open files (os error 24)` und
verlorenen Sensor-Events. Die Anhebung ist eine reine Rlimit-Änderung ohne
Capability-/Sandbox-/Address-Family-Ausweitung und ist in Install-Smoke,
Installer-Template-Gate und Security-Audit als positiver Anker gepinnt.

### 9.5 Dashboard-Rückkehr nach Recovery

Nach einer erfolgreichen Wiederherstellung (Pins vorhanden/adopted, keine
aktuelle Degradation, Canary gesund) liefert `GET /api/v1/antispyware/status`
wieder ehrlich `state="active"`, `bpffs_ok=true`, `pins_ok=true` und die
additiven `map_pins`-Felder; die historischen `XDR.SELF_TAMPER`-Incidents bleiben
in der Liste. Bei `pins=unavailable`, `missing>0`/`replaced>0` oder
malformed/PIN-degraded PING-Suffix bleibt der Status `degraded`.

**Ehrliche Grenze:** Die echte bpffs-/Kernel-Verifikation auf einem Live-Host
(Attach/Detach, Crash-Fenster, echter Fanotify-FD-Druck, Dashboard-Rendering)
ist in diesem Repository **NOT_TESTED**; sie gehört zum unabhängigen
Real-Host-Gate (Lead/Verifier). Die Testmatrix oben deckt Pfad-, Sequenz-,
Parser- und Projektionslogik ab.
