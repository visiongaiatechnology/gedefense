// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package preconfig

import (
	"fmt"
	"strings"
)

// AgentPromptResponse holds the tailored zero-MCP AGENTS.md prompt & notes.
type AgentPromptResponse struct {
	ProfileID      string `json:"profile_id"`
	ProfileName    string `json:"profile_name"`
	Target         string `json:"target"`
	OSHint         string `json:"os_hint"`
	ActivationMode string `json:"activation_mode"`
	Lang           string `json:"lang"`
	NoMCPNotice    string `json:"no_mcp_notice"`
	Prompt         string `json:"prompt"`
}

// NormalizeLang clamps UI/prompt language to de, en, ru, or zh-CN.
func NormalizeLang(lang string) string {
	norm := strings.ToLower(strings.TrimSpace(lang))
	switch {
	case strings.HasPrefix(norm, "en"):
		return "en"
	case strings.HasPrefix(norm, "ru"):
		return "ru"
	case strings.HasPrefix(norm, "zh"):
		return "zh-CN"
	default:
		return "de"
	}
}

// BuildAgentPrompt keeps backwards compatibility (defaults to German).
func BuildAgentPrompt(profile Profile, osHint, activationMode string) AgentPromptResponse {
	return BuildAgentPromptWithLang(profile, osHint, activationMode, "de")
}

// BuildAgentPromptWithLang creates a localized, copy-ready AGENTS.md prompt
// strictly WITHOUT any MCP server or remote AI control surface.
func BuildAgentPromptWithLang(profile Profile, osHint, activationMode, lang string) AgentPromptResponse {
	normLang := NormalizeLang(lang)
	normOS := NormalizeOSHint(osHint)
	mode := ModeStagedObserve
	if activationMode == ModeDirectEnforce {
		mode = ModeDirectEnforce
	}

	var notice, header, noMcpBody, lblProfile, lblOS, lblMode, modeDesc string
	var h1, h2, h3, h4, h5 string
	var apiLines, guardLines []string

	switch normLang {
	case "en":
		notice = "No MCP server / no remote AI API: strictly for local operator/sudo sessions."
		header = fmt.Sprintf("# GeDefense V7.0.0 — Tailored AGENTS.md Review Prompt (%s)\n\n", profile.Name)
		noMcpBody = "> **Security Model (NO MCP!):** GeDefense deliberately exposes **no** MCP server and **no** remote AI API,\n> to avoid adding extra attack surface. Use this prompt only locally or over an existing\n> admin/SSH session where you already hold authorized operator (`sudo`/root) access.\n\n"
		lblProfile, lblOS, lblMode = "Profile", "OS hint", "Activation mode"
		if mode == ModeDirectEnforce {
			modeDesc = "Direct Enforce with armed dead-man's switch (2–5 min). Verify SSH/PQC-SSH, GUI and apps first — confirm only if everything works; otherwise wait for automatic rollback."
		} else {
			modeDesc = "Staged launch (`observe` -> `canary` -> `enforce`). Inspect logs and blocks after each step before promoting."
		}
		h1, h2, h3, h4, h5 = "## 1. Read-Only Discovery (NO changes before analysis!)\n", "## 2. Check Live GeDefense State (local, authenticated)\n", "## 3. Profile-Specific Checks\n", "\n## 4. OS-Specific Notes\n", "\n## 5. Mandatory Guardrails for Changes\n"
		apiLines = []string{
			"`GET /api/v1/status` (release phase, protection level, gaps, blocks)",
			"`GET /api/v1/preconfig/profiles` (active dead-man's switch / staged plan)",
			"`GET /api/v1/overview/situation` (correlated posture & open findings)",
			"`GET /api/v1/settings/titan_exec`, `GET /api/v1/settings/styx`, `GET /api/v1/settings/lpe_guard`",
			"`GET /api/v1/fim` (`health`, `roots`, `last_scan`)",
		}
		guardLines = []string{
			"**No blanket allowlists:** Never globally disable `python`, `bash`, `/tmp` or whole protection modules.",
			"**Tightly bound exceptions only:** Propose exact paths + SHA-256/inode + systemd unit/cgroup + UID with rationale for admin password/step-up approval.",
			"**Preview first:** Always check `POST /api/v1/settings/{module}/preview` before applying after admin approval.",
			"**Verify after changes:** Re-check `/api/v1/status`, `/api/v1/fim`, SSH/app reachability and `journalctl`.",
			"**Never print secrets:** Never output tokens, private keys, seeds or passwords.",
		}
	case "ru":
		notice = "Без MCP-сервера и удалённого ИИ-API: только для локальных сессий оператора/sudo."
		header = fmt.Sprintf("# GeDefense V7.0.0 — Индивидуальный промпт проверки AGENTS.md (%s)\n\n", profile.Name)
		noMcpBody = "> **Модель безопасности (БЕЗ MCP!):** GeDefense намеренно не предоставляет **никакого** MCP-сервера и **никакого** удалённого ИИ-API,\n> чтобы не расширять поверхность атаки. Используйте этот промпт только локально или через существующую\n> сессию администратора/SSH с авторизованными правами (`sudo`/root).\n\n"
		lblProfile, lblOS, lblMode = "Профиль", "ОС / подсказка", "Режим активации"
		if mode == ModeDirectEnforce {
			modeDesc = "Direct Enforce с активным таймером отката (2–5 мин). Сначала проверьте доступность SSH/PQC-SSH, GUI и приложений — подтверждайте только при штатной работе; иначе дождитесь автоотката."
		} else {
			modeDesc = "Поэтапный запуск (`observe` -> `canary` -> `enforce`). Проверяйте журналы и блокировки после каждого шага перед повышением."
		}
		h1, h2, h3, h4, h5 = "## 1. Диагностика только для чтения (БЕЗ изменений до анализа!)\n", "## 2. Проверка живого состояния GeDefense (локально, с авторизацией)\n", "## 3. Проверки для выбранного профиля\n", "\n## 4. Заметки для ОС\n", "\n## 5. Обязательные ограничения для правок\n"
		apiLines = []string{
			"`GET /api/v1/status` (фаза релиза, уровень защиты, пробелы, блокировки)",
			"`GET /api/v1/preconfig/profiles` (таймер автоотката / поэтапный план)",
			"`GET /api/v1/overview/situation` (сводная оценка и открытые находки)",
			"`GET /api/v1/settings/titan_exec`, `GET /api/v1/settings/styx`, `GET /api/v1/settings/lpe_guard`",
			"`GET /api/v1/fim` (`health`, `roots`, `last_scan`)",
		}
		guardLines = []string{
			"**Без широких исключений:** никогда не отключайте глобально `python`, `bash`, `/tmp` или целые модули защиты.",
			"**Только строгие привязки:** предлагайте точные пути + SHA-256/inode + systemd-юнит/cgroup + UID с обоснованием для подтверждения администратором (пароль/step-up).",
			"**Сначала предпросмотр:** проверяйте `POST /api/v1/settings/{module}/preview` перед применением.",
			"**Проверка после изменений:** перепроверьте `/api/v1/status`, `/api/v1/fim`, SSH/приложения и `journalctl`.",
			"**Не раскрывать секреты:** никогда не выводите токены, приватные ключи, сиды или пароли.",
		}
	case "zh-CN":
		notice = "无 MCP 服务器 / 无远程 AI API：仅适用于本地管理员/sudo 会话。"
		header = fmt.Sprintf("# GeDefense V7.0.0 — 定制 AGENTS.md 核查提示词（%s）\n\n", profile.Name)
		noMcpBody = "> **安全模型（无 MCP！）：** GeDefense 刻意不提供**任何** MCP 服务器和**任何**远程 AI API，\n> 以避免增加攻击面。请仅在本地或已授权的管理员/SSH（`sudo`/root）会话中使用此提示词。\n\n"
		lblProfile, lblOS, lblMode = "配置方案", "操作系统提示", "启用模式"
		if mode == ModeDirectEnforce {
			modeDesc = "Direct Enforce（已武装 2–5 分钟自动回滚）。请先验证 SSH/PQC-SSH、界面与业务正常——仅在完全确认后再解除回滚，否则等待自动恢复。"
		} else {
			modeDesc = "分阶段启用（`observe` -> `canary` -> `enforce`）。每阶段后检查日志与拦截记录，再提升至下一阶段。"
		}
		h1, h2, h3, h4, h5 = "## 1. 只读盘点（分析前不要修改任何配置！）\n", "## 2. 检查 GeDefense 实时状态（本地认证）\n", "## 3. 方案专属检查项\n", "\n## 4. 操作系统说明\n", "\n## 5. 修改必须遵守的安全护栏\n"
		apiLines = []string{
			"`GET /api/v1/status`（发布阶段、防护级别、缺口、封禁列表）",
			"`GET /api/v1/preconfig/profiles`（自动回滚计时器 / 分阶段计划）",
			"`GET /api/v1/overview/situation`（关联态势与未处理发现）",
			"`GET /api/v1/settings/titan_exec`、`GET /api/v1/settings/styx`、`GET /api/v1/settings/lpe_guard`",
			"`GET /api/v1/fim`（`health`、`roots`、`last_scan`）",
		}
		guardLines = []string{
			"**禁止宽泛放行：** 切勿全局禁用 `python`、`bash`、`/tmp` 或整个防护模块。",
			"**仅限强绑定例外：** 建议精确路径 + SHA-256/inode + systemd 单元/cgroup + UID，并附理由交由管理员密码/Step-Up 确认。",
			"**先预览后应用：** 每次修改前先执行 `POST /api/v1/settings/{module}/preview`。",
			"**修改后复核：** 重新验证 `/api/v1/status`、`/api/v1/fim`、SSH/应用可达性与 `journalctl`。",
			"**严禁输出密钥：** 禁止打印令牌、私钥、种子或密码。",
		}
	default:
		notice = "Kein MCP-Server / keine Remote-KI-API: ausschließlich für lokale Operator-/sudo-Sitzungen gedacht."
		header = fmt.Sprintf("# GeDefense V7.0.0 — Individueller AGENTS.md-Prüfauftrag (%s)\n\n", profile.Name)
		noMcpBody = "> **Sicherheitsmodell (KEIN MCP!):** GeDefense stellt bewusst **keinen** MCP-Server und **keine** Remote-KI-API bereit,\n> um keine zusätzliche Angriffsfläche zu schaffen. Nutze diesen Prompt ausschließlich lokal oder per bestehender\n> Admin-/SSH-Sitzung, in der du als autorisierter Operator (`sudo`/root) bereits Zugriff hast.\n\n"
		lblProfile, lblOS, lblMode = "Profil", "OS-Hinweis", "Aktivierungsmodus"
		if mode == ModeDirectEnforce {
			modeDesc = "Direct Enforce mit aktivem Dead-Man's-Switch (2–5 Min.). Prüfe zuerst Erreichbarkeit (SSH/PQC-SSH, GUI, App) — nur bestätigen, wenn alles fehlerfrei läuft; sonst automatischen Rollback abwarten."
		} else {
			modeDesc = "Stufenweiser Start (`observe` -> `canary` -> `enforce`). Prüfe nach jeder Stufe Logs und Blocks, bevor die nächste Stufe scharf geschaltet wird."
		}
		h1, h2, h3, h4, h5 = "## 1. Read-Only-Bestandsaufnahme (KEINE Änderungen vor Analyse!)\n", "## 2. GeDefense-Live-Status prüfen (lokal, authentifiziert)\n", "## 3. Profil-spezifische Prüfpunkte\n", "\n## 4. OS-spezifische Hinweise\n", "\n## 5. Verbindliche Leitplanken für Nachbesserungen\n"
		apiLines = []string{
			"`GET /api/v1/status` (Release-Phase, Protection-Level, Gaps, Blocks)",
			"`GET /api/v1/preconfig/profiles` (aktiver Dead-Man's-Switch / Stufenplan)",
			"`GET /api/v1/overview/situation` (korrelierte Lage & offene Findings)",
			"`GET /api/v1/settings/titan_exec`, `GET /api/v1/settings/styx`, `GET /api/v1/settings/lpe_guard`",
			"`GET /api/v1/fim` (`health`, `roots`, `last_scan`)",
		}
		guardLines = []string{
			"**Keine pauschalen Freigaben:** Niemals einfach `python`, `bash`, `/tmp` oder ganze Schutzmodule global deaktivieren.",
			"**Eng gebundene Ausnahmen vorschlagen:** Nur exakte Pfade + SHA-256/Inode + systemd-Unit/Cgroup + UID, **mit Begründung** für die Admin-Freigabe (Passwort/Step-Up).",
			"**Vor jeder Änderung:** `POST /api/v1/settings/{module}/preview` prüfen, dann erst nach Admin-OK anwenden.",
			"**Nach jeder Änderung:** `/api/v1/status`, `/api/v1/fim`, SSH-/App-Erreichbarkeit und `journalctl` verifizieren.",
			"**Keine Secrets ausgeben:** Keine Tokens, Private Keys, Seeds oder Passwörter in Ausgaben oder Dateien schreiben.",
		}
	}

	var b strings.Builder
	b.WriteString(header)
	b.WriteString(noMcpBody)
	fmt.Fprintf(&b, "- **%s:** `%s` (`%s`, target: `%s`, risk: `%s`)\n", lblProfile, profile.Name, profile.ID, profile.Target, profile.RiskLevel)
	fmt.Fprintf(&b, "- **%s:** `%s`\n", lblOS, normOS)
	fmt.Fprintf(&b, "- **%s:** `%s` — %s\n\n", lblMode, mode, modeDesc)

	b.WriteString(h1)
	b.WriteString("```bash\n")
	b.WriteString("uname -a\n")
	b.WriteString("cat /etc/os-release 2>/dev/null || true\n")
	b.WriteString("systemctl is-active gedefense-core gedefense-control gedefense-access gedefense-cell-helper gedefense-capture-helper\n")
	b.WriteString("journalctl -u gedefense-core -u gedefense-control -n 80 --no-pager\n")
	b.WriteString("ss -tulpn\n")
	b.WriteString("```\n\n")

	b.WriteString(h2)
	for _, line := range apiLines {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	b.WriteString("\n" + h3)
	for _, line := range profileSpecificNotesLang(profile, normLang) {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	b.WriteString(h4)
	for _, line := range osSpecificNotesLang(normOS, normLang) {
		fmt.Fprintf(&b, "- %s\n", line)
	}
	b.WriteString(h5)
	for _, line := range guardLines {
		fmt.Fprintf(&b, "- %s\n", line)
	}

	return AgentPromptResponse{
		ProfileID:      profile.ID,
		ProfileName:    profile.Name,
		Target:         profile.Target,
		OSHint:         normOS,
		ActivationMode: mode,
		Lang:           normLang,
		NoMCPNotice:    notice,
		Prompt:         b.String(),
	}
}

func profileSpecificNotesLang(p Profile, lang string) []string {
	switch lang {
	case "en":
		switch p.ID {
		case ProfileDesktopGamer:
			return []string{
				"Verify Steam/Proton paths (`~/.local/share/Steam`, `~/.steam/root/compatibilitytools.d`, `compatdata/*/pfx`, shader caches).",
				"Keep `kernel.yama.ptrace_scope = 1` (never `3`) for Wine/Proton debuggers and crash handlers.",
				"Check `/dev/ntsync` (Linux >= 6.14 improves frame pacing with modern GE-Proton / `PROTON_USE_NTSYNC=1`).",
				"Review egress logs for Steam (`TCP 27014-27050`, `UDP 27000-27015`) and multiplayer launchers.",
				"Note: Windows ring-0 anti-cheats (Vanguard/RICOCHET) remain unsupported on Linux regardless of policy.",
			}
		case ProfileDesktopOffice:
			return []string{
				"Verify smartcard/PC-SC (`pcscd.service`/`pcscd.socket`), `sssd.service` and Kerberos (`/etc/krb5.conf`).",
				"Verify CUPS is loopback-only (`Listen 127.0.0.1:631`, `WebInterface no`) or disabled if unused.",
				"Check LibreOffice macro policy, browser enterprise policies and Flatpak/Bubblewrap sandboxing.",
				"Record VPN/LDAPS/Kerberos/proxy/update destinations as explicit allow rules before switching StyX to `enforce`.",
			}
		case ProfileDesktopSovereign:
			return []string{
				"Check Wayland/X11, PipeWire/PulseAudio, NetworkManager, D-Bus and package managers (`pacman`/`yay`/`apt`/`dnf`).",
				"For dev builds (`cargo`, `npm`, `go`, `python -m venv`), propose concrete `dev_roots` instead of disabling shields.",
				"Promote to `titan_exec=untrusted` only after a clean `observe` run.",
			}
		case ProfileServerSovereign:
			return []string{
				"Verify management allowlist (SSH / PQC-SSH port) before every enforce change.",
				"Test reverse-proxy / L7 integration, PHP-FPM, DB (`127.0.0.1`) and ACME (`/.well-known/acme-challenge/`).",
				"Check hosting-panel maintenance chains (`btpanel.service` / Plesk / cPanel) for `XDR.RANSOM_RENAME_STORM` in `journalctl`.",
				"Switch StyX to `enforce` per cell only after DNS, SMTP (25/465/587), OS mirrors and feed syncs are allowlisted.",
			}
		case ProfileServerOffice:
			return []string{
				"Inventory internal services (LDAP/LDAPS, Kerberos, SMTP relay, groupware/ERP, backups) before `styx.mode=enforce`.",
				"Verify FIM baseline covers only stable system/binary paths (no dynamic webroots like `/var/www`).",
				"Audit SSH (`PermitRootLogin no`, `PasswordAuthentication no`), DB bind (`127.0.0.1`), PHP `disable_functions` and non-root ACME.",
			}
		case ProfileServerFortress:
			return []string{
				"Keep your provider console (VNC/Serial) ready before confirming the dead-man's switch.",
				"Immediately verify DNS, SSH admin session, package mirrors and monitoring endpoints under `styx.mode=enforce`.",
				"If anything looks wrong, let the rollback timer expire or call `POST /api/v1/preconfig/cancel` immediately.",
			}
		}
	case "ru":
		switch p.ID {
		case ProfileDesktopGamer:
			return []string{
				"Проверьте пути Steam/Proton (`~/.local/share/Steam`, `~/.steam/root/compatibilitytools.d`, `compatdata/*/pfx`, кэш шейдеров).",
				"Сохраняйте `kernel.yama.ptrace_scope = 1` (не `3`) для отладчиков и обработчиков сбоев Wine/Proton.",
				"Проверьте `/dev/ntsync` (Linux >= 6.14 улучшает frame pacing в современных GE-Proton / `PROTON_USE_NTSYNC=1`).",
				"Проверьте журналы исходящих соединений Steam (`TCP 27014-27050`, `UDP 27000-27015`) и лаунчеров.",
				"Примечание: античиты уровня ядра Windows (Vanguard/RICOCHET) не поддерживаются в Linux.",
			}
		case ProfileDesktopOffice:
			return []string{
				"Проверьте работу смарт-карт/PC-SC (`pcscd.service`/`pcscd.socket`), `sssd.service` и Kerberos (`/etc/krb5.conf`).",
				"Убедитесь, что CUPS слушает только loopback (`Listen 127.0.0.1:631`, `WebInterface no`) или отключён.",
				"Проверьте политику макросов LibreOffice, политики браузера и песочницы Flatpak/Bubblewrap.",
				"Перед переводом StyX в `enforce` добавьте явные разрешения для VPN, LDAPS, Kerberos, прокси и обновлений.",
			}
		case ProfileDesktopSovereign:
			return []string{
				"Проверьте Wayland/X11, PipeWire/PulseAudio, NetworkManager, D-Bus и пакетные менеджеры (`pacman`/`yay`/`apt`/`dnf`).",
				"Для сборок (`cargo`, `npm`, `go`, `python -m venv`) предлагайте точные `dev_roots`, не отключая защиту.",
				"Переходите на `titan_exec=untrusted` только после чистого прогона в `observe`.",
			}
		case ProfileServerSovereign:
			return []string{
				"Обязательно проверьте management allowlist (порт SSH / PQC-SSH) перед любым переключением в `enforce`.",
				"Проверьте интеграцию reverse-proxy / L7, PHP-FPM, БД (`127.0.0.1`) и ACME (`/.well-known/acme-challenge/`).",
				"Проверьте цепочки обслуживания панелей (`btpanel.service` / Plesk / cPanel) в `journalctl` на `XDR.RANSOM_RENAME_STORM`.",
				"Переводите StyX в `enforce` по ячейкам только после проверки DNS, SMTP (25/465/587), зеркал ОС и фидов.",
			}
		case ProfileServerOffice:
			return []string{
				"Опишите внутренние сервисы (LDAP/LDAPS, Kerberos, SMTP-релей, ERP/групповую работу, бэкапы) до `styx.mode=enforce`.",
				"Проверьте, что FIM-база покрывает только стабильные системные/бинарные пути (без динамических `/var/www`).",
				"Проверьте SSH (`PermitRootLogin no`, `PasswordAuthentication no`), bind БД (`127.0.0.1`), PHP `disable_functions` и ACME без root.",
			}
		case ProfileServerFortress:
			return []string{
				"Держите открытой консоль провайдера (VNC/Serial) до подтверждения таймера отката.",
				"Сразу проверьте DNS, SSH-сессию, зеркала пакетов и мониторинг при `styx.mode=enforce`.",
				"При малейшем сомнении дайте таймеру откатить настройки или вызовите `POST /api/v1/preconfig/cancel`.",
			}
		}
	case "zh-CN":
		switch p.ID {
		case ProfileDesktopGamer:
			return []string{
				"核查 Steam/Proton 路径（`~/.local/share/Steam`、`~/.steam/root/compatibilitytools.d`、`compatdata/*/pfx`、着色器缓存）。",
				"保持 `kernel.yama.ptrace_scope = 1`（勿设为 `3`），以免影响 Wine/Proton 调试与崩溃处理器。",
				"检查 `/dev/ntsync`（Linux >= 6.14 可配合新版 GE-Proton / `PROTON_USE_NTSYNC=1` 改善帧节奏）。",
				"检查 Steam（`TCP 27014-27050`、`UDP 27000-27015`）及联机启动器的出站日志。",
				"说明：Windows 内核级反作弊（如 Vanguard/RICOCHET）在 Linux 上本身不受支持。",
			}
		case ProfileDesktopOffice:
			return []string{
				"验证智能卡/PC-SC（`pcscd.service`/`pcscd.socket`）、`sssd.service` 与 Kerberos（`/etc/krb5.conf`）。",
				"确认 CUPS 仅监听回环地址（`Listen 127.0.0.1:631`、`WebInterface no`），不用则禁用。",
				"检查 LibreOffice 宏策略、浏览器企业策略及 Flatpak/Bubblewrap 沙箱。",
				"将 StyX 切换为 `enforce` 前，请显式放行 VPN、LDAPS、Kerberos、代理与更新地址。",
			}
		case ProfileDesktopSovereign:
			return []string{
				"检查 Wayland/X11、PipeWire/PulseAudio、NetworkManager、D-Bus 与包管理器（`pacman`/`yay`/`apt`/`dnf`）。",
				"如运行开发构建（`cargo`、`npm`、`go`、`python -m venv`），请建议精确 `dev_roots` 而非关闭防护。",
				"仅在 `observe` 稳定运行后再升级至 `titan_exec=untrusted`。",
			}
		case ProfileServerSovereign:
			return []string{
				"每次切换 enforce 前务必检查管理白名单（SSH / PQC-SSH 端口）。",
				"测试反向代理 / L7 集成、PHP-FPM、数据库（`127.0.0.1`）与 ACME（`/.well-known/acme-challenge/`）。",
				"在 `journalctl` 检查面板维护链（`btpanel.service` / Plesk / cPanel）的 `XDR.RANSOM_RENAME_STORM` 日志。",
				"待 DNS、SMTP（25/465/587）、系统镜像与情报源放行后，再按单元开启 StyX `enforce`。",
			}
		case ProfileServerOffice:
			return []string{
				"在 `styx.mode=enforce` 前清点内部服务（LDAP/LDAPS、Kerberos、SMTP 中继、ERP/协作与备份）。",
				"确认 FIM 基线仅涵盖稳定系统/二进制路径（不含动态 `/var/www`）。",
				"核查 SSH（`PermitRootLogin no`、`PasswordAuthentication no`）、数据库 `127.0.0.1` 绑定、PHP `disable_functions` 及非 root ACME。",
			}
		case ProfileServerFortress:
			return []string{
				"解除自动回滚前请保持云商控制台（VNC/Serial）随时可用。",
				"在 `styx.mode=enforce` 下立即验证 DNS、SSH 管理会话、软件源与监控端点。",
				"如有任何异常，请等待自动回滚或立即调用 `POST /api/v1/preconfig/cancel`。",
			}
		}
	}
	return profileSpecificNotesDE(p)
}

func profileSpecificNotesDE(p Profile) []string {
	switch p.ID {
	case ProfileDesktopGamer:
		return []string{
			"Steam-/Proton-Pfade prüfen (`~/.local/share/Steam`, `~/.steam/root/compatibilitytools.d`, `compatdata/*/pfx`, Shader-Caches).",
			"`kernel.yama.ptrace_scope` prüfen: für Wine/Proton-Debugger/Crash-Handler `1` belassen (nicht `3`).",
			"`/dev/ntsync` prüfen (Linux ≥ 6.14 verbessert Frame-Pacing mit modernem GE-Proton / `PROTON_USE_NTSYNC=1`).",
			"Egress-Beobachtungen für Steam (`TCP 27014-27050`, `UDP 27000-27015`) und Multiplayer-Launcher kontrollieren.",
			"Hinweis: Windows-Kernel-Anti-Cheats (Vanguard/RICOCHET) werden unter Linux nicht durch GeDefense-Ausnahmen lauffähig.",
		}
	case ProfileDesktopOffice:
		return []string{
			"Smartcard/PC-SC (`pcscd.service`/`pcscd.socket`), `sssd.service` und Kerberos (`/etc/krb5.conf`) auf Funktion prüfen.",
			"CUPS prüfen: nur loopback (`Listen 127.0.0.1:631`, `WebInterface no`) oder deaktivieren, falls kein Druck nötig.",
			"LibreOffice-Makro-Politik, Browser-Enterprise-Policies und Flatpak/Bubblewrap-Sandboxing kontrollieren.",
			"Vor `styx.mode=enforce` alle VPN-/LDAPS-/Kerberos-/Proxy-/Update-Ziele als explizite Allow-Rules erfassen.",
		}
	case ProfileDesktopSovereign:
		return []string{
			"Wayland/X11, PipeWire/PulseAudio, NetworkManager, D-Bus und Paketmanager (`pacman`/`yay`/`apt`/`dnf`) auf Fehlalarme prüfen.",
			"Falls Entwickler-Builds (`cargo`, `npm`, `go`, `python -m venv`) laufen: konkrete `dev_roots` statt globaler Abschaltung vorschlagen.",
			"Erst nach sauberem `observe`-Durchlauf gezielt auf `titan_exec=untrusted` hochstufen.",
		}
	case ProfileServerSovereign:
		return []string{
			"Management-Allowlist (SSH / PQC-SSH-Port) zwingend vor jedem Enforce-Wechsel prüfen.",
			"Reverse-Proxy-/Webserver-Integration (L7 Inline/Auth-Request), PHP-FPM, DB (`127.0.0.1`) und ACME (`/.well-known/acme-challenge/`) testen.",
			"Hosting-Panel-Wartungsketten (`btpanel.service` / Plesk / cPanel) in `journalctl` auf `XDR.RANSOM_RENAME_STORM` prüfen.",
			"`styx` erst per Cell auf `enforce` schalten, nachdem DNS, SMTP (25/465/587), OS-Updates und Feed-Syncs erfasst sind.",
		}
	case ProfileServerOffice:
		return []string{
			"Interne Dienste (LDAP/LDAPS, Kerberos, SMTP-Relay, Groupware/ERP, Backups) vor `styx.mode=enforce` inventarisieren.",
			"FIM-Baseline nur über stabile System-/Binary-Pfade (ohne dynamische Webroots wie `/var/www`) prüfen.",
			"SSH (`PermitRootLogin no`, `PasswordAuthentication no`), DB-Bind (`127.0.0.1`), PHP `disable_functions` & Non-Root-ACME gegenprüfen.",
		}
	case ProfileServerFortress:
		return []string{
			"Provider-Notfallkonsole (VNC/Serial) bereithalten, bevor der Dead-Man's-Switch bestätigt wird.",
			"`styx.mode=enforce` sofort gegen DNS-Auflösung, SSH-Admin-Verbindung, Paket-Mirror und Monitoring-Endpoints testen.",
			"Bei kleinster Unsicherheit den Rollback-Timer ablaufen lassen oder sofort `POST /api/v1/preconfig/cancel` auslösen.",
		}
	default:
		return p.Highlights
	}
}

func osSpecificNotesLang(osHint, lang string) []string {
	switch lang {
	case "en":
		switch osHint {
		case "arch":
			return []string{"Arch Linux: observe rolling updates (`pacman -Syu`) and AUR builds (`yay`/`paru`); avoid `base-devel` on pure office clients.", "Verify `/sys/kernel/security/lsm` contains `bpf`."}
		case "ubuntu", "mint":
			return []string{"Ubuntu/Mint: check AppArmor (`aa-status`), `unattended-upgrades`, Snap/Flatpak paths and `ufw status`."}
		case "debian":
			return []string{"Debian: verify kernel BPF-LSM support (>= 6.12/6.18+), AppArmor and `apt` hooks."}
		case "rhel", "fedora":
			return []string{"RHEL/Fedora: check SELinux (`getenforce` -> `Enforcing`), `firewalld`, `dnf`/`rpm` and OpenSCAP (`oscap`)."}
		default:
			return []string{"Check `/sys/kernel/security/lsm` (`bpf`), package-manager hooks and local firewall (`ufw`/`nftables`/`firewalld`)."}
		}
	case "ru":
		switch osHint {
		case "arch":
			return []string{"Arch Linux: контролируйте rolling-обновления (`pacman -Syu`) и AUR-сборки (`yay`/`paru`); не ставьте `base-devel` на офисные ПК.", "Убедитесь, что `/sys/kernel/security/lsm` содержит `bpf`."}
		case "ubuntu", "mint":
			return []string{"Ubuntu/Mint: проверьте AppArmor (`aa-status`), `unattended-upgrades`, пути Snap/Flatpak и `ufw status`."}
		case "debian":
			return []string{"Debian: проверьте поддержку BPF-LSM ядра (>= 6.12/6.18+), AppArmor и хуки `apt`."}
		case "rhel", "fedora":
			return []string{"RHEL/Fedora: проверьте SELinux (`getenforce` -> `Enforcing`), `firewalld`, `dnf`/`rpm` и OpenSCAP (`oscap`)."}
		default:
			return []string{"Проверьте `/sys/kernel/security/lsm` (`bpf`), хуки пакетного менеджера и локальный фаервол (`ufw`/`nftables`/`firewalld`)."}
		}
	case "zh-CN":
		switch osHint {
		case "arch":
			return []string{"Arch Linux：关注滚动更新（`pacman -Syu`）与 AUR 构建（`yay`/`paru`）；纯办公终端建议避免安装 `base-devel`。", "确认 `/sys/kernel/security/lsm` 包含 `bpf`。"}
		case "ubuntu", "mint":
			return []string{"Ubuntu/Mint：检查 AppArmor（`aa-status`）、`unattended-upgrades`、Snap/Flatpak 路径及 `ufw status`。"}
		case "debian":
			return []string{"Debian：确认内核 BPF-LSM 支持（>= 6.12/6.18+）、AppArmor 与 `apt` 钩子。"}
		case "rhel", "fedora":
			return []string{"RHEL/Fedora：检查 SELinux（`getenforce` -> `Enforcing`）、`firewalld`、`dnf`/`rpm` 与 OpenSCAP（`oscap`）。"}
		default:
			return []string{"检查 `/sys/kernel/security/lsm`（`bpf`）、包管理器钩子与本地防火墙（`ufw`/`nftables`/`firewalld`）。"}
		}
	default:
		switch osHint {
		case "arch":
			return []string{"Arch Linux: Rolling-Release-Updates (`pacman -Syu`) und AUR-Builds (`yay`/`paru`) beobachten; `base-devel` auf reinen Office-Clients vermeiden.", "Kernel-/BPF-LSM-Bootparameter prüfen (`cat /sys/kernel/security/lsm` muss `bpf` enthalten)."}
		case "ubuntu", "mint":
			return []string{"Ubuntu/Mint: AppArmor-Status (`aa-status`), `unattended-upgrades`, Snap/Flatpak-Pfade und `ufw status` prüfen."}
		case "debian":
			return []string{"Debian: Kernel-Version (BPF-LSM & Helper-Support ≥ 6.12/6.18+), AppArmor und `apt`-Hooks prüfen."}
		case "rhel", "fedora":
			return []string{"RHEL/Fedora: SELinux-Modus (`getenforce` → `Enforcing`), `firewalld`, `dnf`/`rpm` und optional OpenSCAP (`oscap`) prüfen."}
		default:
			return []string{"Prüfe `/sys/kernel/security/lsm` (`bpf`), Paketmanager-Hooks und vorhandene lokale Firewall (`ufw`/`nftables`/`firewalld`)."}
		}
	}
}
