# Security-Audit-Exec-Allowlist (AP 6 Release-Gate, v6.4.0)

Dieses Dokument begrenzt und begründet die **einzige** Ausnahme von der
Exec-Sperre des statischen Security-Audits. Es ist bewusst kurz und technisch:
Die Ausnahme ist engmaschig statisch geprüft; jede Erweiterung ist eine
Audit-Änderung, keine Konfigurationsfrage.

## 1. Warum die Ausnahme existiert

`scripts/security-audit.sh` (Stage
`scripts/audit/01_shell_and_secret_hygiene.sh`) verbietet Laufzeit-
Kommandoausführung (`os/exec`, `exec.Command`, `syscall.Exec`) in Go-Diensten
unter `control/**` und `gateway/**`. Der Grund ist der Netzwerk-Angriffsfläche
dieser Dienste: Ein kompromittierter Netzwerk-Pfad darf keinen Prozessstart
erreichen.

Der privilegierte Offline-Updater-Worker `control/cmd/gedefense-updater/` ist
**kein netzwerkseitiger Dienst**: Er ist ein lokaler Root-oneshot-Worker, der
genau einen signierten Offline-Update-Job anwendet, über die Loopback-Status-URL
nur liest und keine eingehenden Verbindungen annimmt. Für den Pre-Commit-
Preflight **muss** er kontrolliert zwei lokale Programme starten:

1. den frisch entpackten, aus dem signierten Bundle verifizierten Kandidaten
   `releaseTree/bin/gedefense-control --preflight --config …` (Konfigurations-
   und ABI-Vorprüfung vor dem Commit), und
2. optional `bpftool prog load` für eine Live-eBPF-Verifierprobe
   (opt-in `--ebpf-live-probe`, Root + bpffs erforderlich, sonst SKIP).

Ein Verbot ohne Ausnahme würde den Updater funktionsunfähig machen; eine
pauschale Lockerung wäre eine echte Abschwächung. Daher: eine benannte,
statisch geprüfte Ausnahme für genau ein Verzeichnis.

## 2. Exakte Grenze

| Erlaubt | Verboten |
|---|---|
| `control/cmd/gedefense-updater/preflight.go` (einzige Datei mit `os/exec`) | jede `os/exec`-Nutzung in jeder anderen Datei, Testdateien ausgenommen |
| genau **1×** `exec.CommandContext` | `exec.Command`, `os.StartProcess`, `syscall.Exec`, `syscall.ForkExec` |
| absolute, validierte Programmpfade (`validateCandidateExecutable`, feste bpftool-Kandidatenliste) | `exec.LookPath`/PATH-Suche, Shell (`sh -c`, `bash -c`, `/bin/sh`), `SysProcAttr`-Tricks |
| feste Umgebung `PATH=…`, `LC_ALL=C` | geerbte/ambient Environment-Variablen |
| Timeout aus `opts.preflightTimeout`, geclampt auf 1 s … 2 min, Output-Cap 64 KiB | unbounded Laufzeit/Ausgabe, String-Konkatenation von Programmpfaden mit Nutzereingabe |

Die Worker-Härtung im Code:

- **Kandidaten-Binary:** `validateCandidateExecutable` verlangt absoluten
  Slot-Root, Clean-Pfad ohne Escape (`filepath.Rel`), reguläre Datei ohne
  Symlink (`os.Lstat`), Ausführbar-Bit; sonst Preflight-**Fail** (fail-closed,
  Check `control-candidate-path`).
- **bpftool:** nie PATH. Feste absolute Kandidatenliste
  `/usr/sbin/bpftool`, `/usr/bin/bpftool`, `/sbin/bpftool`, `/bin/bpftool`,
  jeweils per `Lstat` geprüft: regulär, kein Symlink, root-owned, nicht
  group/world-writable, ausführbar. Kein Kandidat ⇒ ehrlicher **SKIP**; ein
  explizites `--bpftool` muss absolut, regulär, kein Symlink und ausführbar
  sein, sonst Fail (keine stille PATH-Suche).
- **Ausführung:** `exec.CommandContext` mit Argumentliste, minimalem `Env`,
  ohne Shell/SysProcAttr; Timeout geclampt; kombinierter Output über
  `limitedBuffer` begrenzt.

## 3. Statische Nachweise (Audit-Assertions)

Die Stage führt nach der allgemeinen Go-Exec-Sperre eine zweite, strenge
Python-Prüfung ausschließlich für `control/cmd/gedefense-updater/` aus. Sie
schlägt fehl, sobald eine der folgenden Assertions verletzt ist:

1. exakte Dateiliste: **nur** `preflight.go` enthält `"os/exec"` (keine
   Testdateien);
2. `exec.CommandContext(` genau 1×, und zwar in der exakten gehärteten Form
   `command := exec.CommandContext(ctx, name, args...)`;
3. `exec.Command(` = 0, `exec.LookPath(` = 0, `os.StartProcess(` = 0,
   `syscall.Exec(` = 0, `syscall.ForkExec(` = 0;
4. keine Shell-Muster (`sh -c`, `bash -c`, `"/bin/sh"`, `"/bin/bash"`) und kein
   `SysProcAttr`;
5. genau eine feste Env-Zuweisung (`command.Env = []string{…}`) mit dem
   dokumentierten `PATH`-Literal und `"LC_ALL=C"`;
6. bounded: `context.WithTimeout(`, `boundedPreflightTimeout(`,
   `preflightOutputLimit`, `limitedBuffer`;
7. Pfadvalidierung: `validateCandidateExecutable(`, `filepath.IsAbs(`,
   mindestens 2× `os.Lstat`, `syscall.Stat_t` + `rootOwnedNotWritable(`;
8. die vier festen bpftool-Kandidatenpfade sind im Quelltext vorhanden.

Zusätzlich gilt weiterhin: jede Exec-Primitive **außerhalb** von
`control/cmd/gedefense-updater/` führt zum Gate-Fail; die Rust-/eBPF-Sperre
bleibt unverändert scharf. PASS-Zeilen der Stage:
`no runtime command execution primitive outside control/cmd/gedefense-updater`
und `updater worker: bounded exec allowlisted (…)`.

Nachweis (Release-Gate): `bash scripts/security-audit.sh` ⇒ `SECURITY AUDIT PASS`,
Exit 0; zusätzlich `go test ./cmd/gedefense-updater` (Pfad-/Symlink-/bpftool-/
Env-/Timeout-Tests) und `go vet ./cmd/gedefense-updater`.

## 4. Review-Regel

Die Allowlist darf **nur zusammen** mit einer Änderung dieser drei Artefakte
wachsen:

1. `scripts/audit/01_shell_and_secret_hygiene.sh` (hier: zusätzliche Assertion,
   nicht Lockerung der bestehenden),
2. `control/cmd/gedefense-updater/**` (gehärtete Implementierung + Tests),
3. dieses Dokument (`docs/SECURITY-AUDIT-EXEC-ALLOWLIST.md`).

Nicht erlaubt: neue `os/exec`-Dateien im Worker-Verzeichnis, zusätzliche
Exec-Aufrufe, PATH-Suche, Shell, Env-Vererbung, unbounded Laufzeit/Ausgabe,
oder die Ausweitung auf ein anderes Verzeichnis/Dienst. Jede solche Änderung
bricht den Gate absichtlich, bis sie als Audit-Änderung reviewt ist.

## 5. Restrisiko

- Ein Root-Worker, der ein Programm aus einem signierten Bundle ausführt, bleibt
  ein bewusstes Ausführungsrecht: Kompromittierung des Release-Signaturschlüssels
  oder des Kandidaten-Binaries liegt außerhalb dieser Ausnahme. Der Kandidat ist
  aber durch die bestehende Bundle-Verifikation (Signatur, Hashes,
  Anti-Rollback, Hybrid-Policy) und den Slot-Pin gebunden; der Worker führt nur
  den **im Slot gepinnten** Pfad aus, nie einen frei wählbaren.
- `bpftool` kann in einer kompromittierten Root-Umgebung ersetzt werden; die
  Lstat-/Owner-/Mode-Prüfung verhindert PATH-Hijack durch unprivilegierte
  Nutzer, nicht Root-Kompromittierung (dafür ist die Signatur-/Integritätskette
  des Hosts zuständig).
- Die Ausnahme ist statisch geprüft, nicht formal verifiziert; die Tests decken
  Symlink-/Traversal-/nicht-regular-/fehlende-Kandidaten-/Env-/Timeout-Fälle ab.
