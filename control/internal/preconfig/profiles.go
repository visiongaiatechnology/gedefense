// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

// Package preconfig implements the V7.0.0 role-based pre-configuration
// profiles (desktop & server), the dead-man's-switch auto-rollback for
// direct_enforce, the staged observe -> canary -> enforce promotion plan, and
// the zero-MCP AGENTS.md prompt generator.
//
// Layer 3 module: imports only stdlib and Layer 1/2 packages (internal/settings).
package preconfig

import (
	"fmt"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// TargetKind classifies the host role a profile is designed for.
const (
	TargetDesktop = "desktop"
	TargetServer  = "server"
)

// Activation modes offered in the V7 first-run pre-configuration wizard.
const (
	ModeStagedObserve = "staged_observe"
	ModeDirectEnforce = "direct_enforce"
)

// Profile IDs are stable API tokens.
const (
	ProfileDesktopSovereign = "desktop_sovereign"
	ProfileDesktopGamer     = "desktop_gamer"
	ProfileDesktopOffice    = "desktop_office"
	ProfileServerSovereign  = "server_sovereign"
	ProfileServerOffice     = "server_office"
	ProfileServerFortress   = "server_fortress"
)

// OSHints are supported distribution hints for tailored AGENTS.md prompts.
var ValidOSHints = []string{
	"arch",
	"ubuntu",
	"mint",
	"debian",
	"rhel",
	"fedora",
	"server_generic",
}

// ProfileSettings captures the exact validated GeDefense modules tuned by a profile.
type ProfileSettings struct {
	XDREnabled           bool   `json:"xdr_enabled"`
	NetworkSensorEnabled bool   `json:"network_sensor_enabled"`
	BehaviorEnabled      bool   `json:"behavior_enabled"`
	FeedsEnabled         bool   `json:"feeds_enabled"`
	L7Enabled            bool   `json:"l7_enabled"`
	L7Mode               string `json:"l7_mode"`
	WebExposureEnabled   bool   `json:"web_exposure_enabled"`
	TLSSensorEnabled     bool   `json:"tls_sensor_enabled"`
	EdgeProxyEnabled     bool   `json:"edge_proxy_enabled"`
	TitanExecEnabled     bool   `json:"titan_exec_enabled"`
	TitanExecMode        string `json:"titan_exec_mode"`
	StyxEnabled          bool   `json:"styx_enabled"`
	StyxMode             string `json:"styx_mode"`
	LPEGuardEnabled      bool   `json:"lpe_guard_enabled"`
	LPEDenyAFPacket      bool   `json:"lpe_deny_af_packet"`
	LPEDenyAFTIPC        bool   `json:"lpe_deny_af_tipc"`
	LPEDenyAFVSock       bool   `json:"lpe_deny_af_vsock"`
	LPEDenySCTP          bool   `json:"lpe_deny_sctp"`
	LPEDenyDCCP          bool   `json:"lpe_deny_dccp"`
	LPEDenyRDS           bool   `json:"lpe_deny_rds"`
	LPEEnforceASLR       bool   `json:"lpe_enforce_aslr"`
	LPEBlockModules      bool   `json:"lpe_block_modules"`
}

// Profile describes one pre-built, researched GeDefense V7.0.0 posture.
type Profile struct {
	ID              string          `json:"id"`
	Target          string          `json:"target"`
	Name            string          `json:"name"`
	Tagline         string          `json:"tagline"`
	RiskLevel       string          `json:"risk_level"` // low | medium | high
	Recommended     bool            `json:"recommended,omitempty"`
	LockoutWarning  string          `json:"lockout_warning,omitempty"`
	CompatibleOS    []string        `json:"compatible_os"`
	Highlights      []string        `json:"highlights"`
	Caveats         []string        `json:"caveats"`
	RecommendedMode string          `json:"recommended_mode"`
	Settings        ProfileSettings `json:"settings"`
}

var catalog = []Profile{
	{
		ID:              ProfileDesktopSovereign,
		Target:          TargetDesktop,
		Name:            "Sovereign Desktop",
		Tagline:         "Hohe Sicherheit bei voller Alltagstauglichkeit für Arch, Ubuntu, Mint, Debian, RHEL & Fedora.",
		RiskLevel:       "low",
		Recommended:     true,
		CompatibleOS:    []string{"Arch Linux", "Ubuntu LTS", "Linux Mint", "Debian", "RHEL / Rocky / Alma", "Fedora"},
		RecommendedMode: ModeStagedObserve,
		Highlights: []string{
			"XDR, Ransom-Sensor, Credential-Guard & Persistence-Schutz aktiv",
			"Titan Exec startet sicher in observe (keine Blockade von pacman/dnf/apt, Flatpak oder IDEs)",
			"StyX Egress in monitor zur Sichtbarkeit unbekannter Outbound-Verbindungen",
			"LPE-Guard härtet TIPC/VSOCK/RDS/DCCP, lässt DHCP/mDNS/NetworkManager (AF_PACKET) offen",
			"L7-WAF, Web-Exposure & Edge-Proxy deaktiviert (Desktop betreibt i. d. R. keinen Webserver)",
		},
		Caveats: []string{
			"Für Rolling-Release-/Dev-Systeme (z. B. Arch + cargo/npm) dev_roots & allow_paths vor Titan-Strict prüfen.",
			"Nach Updates oder neuen Toolchains über AGENTS.md lokal prüfen lassen — keine blinde pauschale Freigabe.",
		},
		Settings: ProfileSettings{
			XDREnabled: true, NetworkSensorEnabled: true, BehaviorEnabled: true, FeedsEnabled: true,
			L7Enabled: false, L7Mode: "observe",
			WebExposureEnabled: false, TLSSensorEnabled: false, EdgeProxyEnabled: false,
			TitanExecEnabled: true, TitanExecMode: settings.TitanExecModeObserve,
			StyxEnabled: true, StyxMode: settings.StyxModeMonitor,
			LPEGuardEnabled: true, LPEDenyAFPacket: false, LPEDenyAFTIPC: true,
			LPEDenyAFVSock: true, LPEDenySCTP: false, LPEDenyDCCP: true,
			LPEDenyRDS: true, LPEEnforceASLR: true, LPEBlockModules: true,
		},
	},
	{
		ID:              ProfileDesktopGamer,
		Target:          TargetDesktop,
		Name:            "Gamer",
		Tagline:         "Schlanker Schutz mit Kompatibilität für Steam, Proton/Wine, DXVK, GPU-Treiber & unterstützte Anti-Cheats.",
		RiskLevel:       "low",
		CompatibleOS:    []string{"Arch Linux / CachyOS", "Ubuntu / Pop!_OS", "Linux Mint", "Fedora"},
		RecommendedMode: ModeStagedObserve,
		Highlights: []string{
			"Titan Exec in observe: kompatibel mit ~/.local/share/Steam, compatdata/pfx, GE-Proton & Shader-Caches",
			"StyX Egress in monitor (erlaubt Steam TCP 27014–27050 & UDP 27000–27015 sowie Multiplayer-Netcode)",
			"LPE-Guard belässt AF_PACKET/SCTP/DCCP offen für Voice, LAN-Discovery, Game-Launcher & Wine/Proton",
			"Kernel-Ransom-Sensor, Credential-Guard & Threat-Feeds bleiben trotzdem aktiv",
			"Empfiehlt kernel.yama.ptrace_scope=1 (nie 3) für Wine/Proton-Debugger & Crash-Handler; NTSYNC ab Kernel 6.14",
		},
		Caveats: []string{
			"EAC & BattlEye laufen unter Linux/Proton nur, wenn der Spieleentwickler die Proton-Bridge freigeschaltet hat.",
			"Windows-Ring-0-Anti-Cheats (z. B. Vanguard, RICOCHET) sind unter Linux systembedingt nicht unterstützt — kein Sicherheitsprofil kann das umgehen.",
			"PROTON_USE_WOW64=1 kann bei einzelnen EAC-Spielen Konflikte auslösen.",
		},
		Settings: ProfileSettings{
			XDREnabled: true, NetworkSensorEnabled: true, BehaviorEnabled: true, FeedsEnabled: true,
			L7Enabled: false, L7Mode: "observe",
			WebExposureEnabled: false, TLSSensorEnabled: false, EdgeProxyEnabled: false,
			TitanExecEnabled: true, TitanExecMode: settings.TitanExecModeObserve,
			StyxEnabled: true, StyxMode: settings.StyxModeMonitor,
			LPEGuardEnabled: true, LPEDenyAFPacket: false, LPEDenyAFTIPC: true,
			LPEDenyAFVSock: true, LPEDenySCTP: false, LPEDenyDCCP: false,
			LPEDenyRDS: true, LPEEnforceASLR: true, LPEBlockModules: true,
		},
	},
	{
		ID:              ProfileDesktopOffice,
		Target:          TargetDesktop,
		Name:            "Office / Behörde",
		Tagline:         "BSI IT-Grundschutz (SYS.2.3/SYS.2.1) & CIS-orientiertes Client-Profil mit Smartcard, CUPS, SSSD & VPN.",
		RiskLevel:       "medium",
		CompatibleOS:    []string{"RHEL / Rocky / Alma", "Ubuntu LTS", "Debian", "Fedora"},
		RecommendedMode: ModeStagedObserve,
		Highlights: []string{
			"Titan Exec in untrusted: blockiert Ausführungen aus /tmp, /dev/shm & memfd; /usr-/opt-Office-Apps laufen weiter",
			"LPE-Guard schließt AF_PACKET, TIPC, VSOCK, RDS, DCCP & SCTP und blockiert LPE-Kernelmodule",
			"StyX Egress startet in monitor (zuerst VPN, Kerberos, LDAPS, Proxy & Update-Server verifizieren)",
			"Kompatibel mit Smartcard/PC-SC (pcscd), SSSD/Kerberos & lokalem CUPS (empfohlen: Listen 127.0.0.1:631)",
			"LibreOffice/Browser-Makros & Sandboxing (Flatpak/Bubblewrap/SELinux/AppArmor) bleiben ergänzend empfohlen",
		},
		Caveats: []string{
			"Vor einem Wechsel von StyX auf enforce müssen DNS, LDAPS, Kerberos, VPN und interne Proxy-Ziele explizit erlaubt sein.",
			"Keine OpenSCAP-/Zertifizierungsgarantie allein durch GeDefense; ersetzt kein zentrales IAM/PKI-Konzept.",
		},
		Settings: ProfileSettings{
			XDREnabled: true, NetworkSensorEnabled: true, BehaviorEnabled: true, FeedsEnabled: true,
			L7Enabled: false, L7Mode: "observe",
			WebExposureEnabled: false, TLSSensorEnabled: false, EdgeProxyEnabled: false,
			TitanExecEnabled: true, TitanExecMode: settings.TitanExecModeUntrusted,
			StyxEnabled: true, StyxMode: settings.StyxModeMonitor,
			LPEGuardEnabled: true, LPEDenyAFPacket: true, LPEDenyAFTIPC: true,
			LPEDenyAFVSock: true, LPEDenySCTP: true, LPEDenyDCCP: true,
			LPEDenyRDS: true, LPEEnforceASLR: true, LPEBlockModules: true,
		},
	},
	{
		ID:              ProfileServerSovereign,
		Target:          TargetServer,
		Name:            "Sovereign Server",
		Tagline:         "CIS-orientierter Schutz für Web-, API-, Mail- & Hosting-Server (SSH/PQC-SSH, Nginx, PHP-FPM, DB, ACME).",
		RiskLevel:       "medium",
		Recommended:     true,
		LockoutWarning:  "Vor Direct Enforce sicherstellen, dass deine Admin-IP in der Management-Allowlist steht und SSH/PQC-SSH erreichbar bleibt!",
		CompatibleOS:    []string{"Ubuntu Server LTS", "Debian", "RHEL / Rocky / Alma", "Arch Linux"},
		RecommendedMode: ModeStagedObserve,
		Highlights: []string{
			"L7-WAF (block), Web-Exposure, XDR, Ransom-Sensor & Credential-Guard aktiv",
			"Titan Exec in untrusted: blockt /tmp, /dev/shm & memfd; bestehende allow_paths bleiben erhalten",
			"StyX Egress in monitor: ACME, SMTP (25/465/587), OS-Mirrors & Feed-Syncs werden nicht blind gekappt",
			"LPE-Guard schließt AF_PACKET, TIPC, VSOCK, RDS, DCCP & SCTP und blockiert LPE-Module",
			"Verifizierte Panel-Wartungsketten (aaPanel/Plesk/cPanel) bleiben für RENAME_STORM geschützt",
		},
		Caveats: []string{
			"Bei Remote-Servern immer zuerst im Modus „Stufenweise (Observe → Enforce)“ starten oder den 2–5 Min. Dead-Man's-Switch bei Direct Enforce nutzen.",
			"StyX erst per Cell auf enforce umstellen, nachdem alle legitimen Outbound-Ziele (DNS, SMTP, ACME, Feeds) geprüft wurden.",
		},
		Settings: ProfileSettings{
			XDREnabled: true, NetworkSensorEnabled: true, BehaviorEnabled: true, FeedsEnabled: true,
			L7Enabled: true, L7Mode: "block",
			WebExposureEnabled: true, TLSSensorEnabled: false, EdgeProxyEnabled: false,
			TitanExecEnabled: true, TitanExecMode: settings.TitanExecModeUntrusted,
			StyxEnabled: true, StyxMode: settings.StyxModeMonitor,
			LPEGuardEnabled: true, LPEDenyAFPacket: true, LPEDenyAFTIPC: true,
			LPEDenyAFVSock: true, LPEDenySCTP: true, LPEDenyDCCP: true,
			LPEDenyRDS: true, LPEEnforceASLR: true, LPEBlockModules: true,
		},
	},
	{
		ID:              ProfileServerOffice,
		Target:          TargetServer,
		Name:            "Office / Behörde Server",
		Tagline:         "Gehärteter Unternehmens-/Behörden-Server für Groupware, Files, ERP, Mail & Verzeichnisdienste (BSI/NIS2-Fokus).",
		RiskLevel:       "medium",
		LockoutWarning:  "Vor Direct Enforce Management-Allowlist, SSH/Bastion-Zugang und interne LDAP-/Kerberos-/SMTP-Verbindungen prüfen!",
		CompatibleOS:    []string{"RHEL / Rocky / Alma", "Ubuntu Server LTS", "Debian"},
		RecommendedMode: ModeStagedObserve,
		Highlights: []string{
			"L7-WAF (block), Web-Exposure, XDR, Credential-Guard & volle Evidence-Kette aktiv",
			"Titan Exec in untrusted (keine Ausführung aus beschreibbaren Temp-/Upload-Ordnern)",
			"StyX Egress in monitor bis LDAP/LDAPS, Kerberos, SMTP-Relay & Backup-Ziele per Cell bestätigt sind",
			"LPE-Guard schließt alle unnötigen Kernel-Socket-Familien und erzwingt ASLR + Modulschutz",
		},
		Caveats: []string{
			"Vor Produktiv-Enforce eine saubere FIM-Baseline über stabile System-/Binary-Pfade (ohne dynamische Webroots) anlegen.",
			"Zusätzliches Host-Hardening (SSH Pubkey-Only, DB Bind 127.0.0.1, PHP disable_functions, Non-Root ACME) über AGENTS.md prüfen.",
		},
		Settings: ProfileSettings{
			XDREnabled: true, NetworkSensorEnabled: true, BehaviorEnabled: true, FeedsEnabled: true,
			L7Enabled: true, L7Mode: "block",
			WebExposureEnabled: true, TLSSensorEnabled: false, EdgeProxyEnabled: false,
			TitanExecEnabled: true, TitanExecMode: settings.TitanExecModeUntrusted,
			StyxEnabled: true, StyxMode: settings.StyxModeMonitor,
			LPEGuardEnabled: true, LPEDenyAFPacket: true, LPEDenyAFTIPC: true,
			LPEDenyAFVSock: true, LPEDenySCTP: true, LPEDenyDCCP: true,
			LPEDenyRDS: true, LPEEnforceASLR: true, LPEBlockModules: true,
		},
	},
	{
		ID:              ProfileServerFortress,
		Target:          TargetServer,
		Name:            "Hardened Bastion / Zero-Trust",
		Tagline:         "Maximale Härtung inkl. StyX-Egress-Enforce für exponierte Bastions, API-Gateways & kritische Einzelknoten.",
		RiskLevel:       "high",
		LockoutWarning:  "HOHES AUSSPERR-RISIKO: StyX-Egress wird auf ENFORCE geschaltet! Nur mit aktiver Provider-Konsole (VNC/Serial) und Dead-Man's-Switch (2–5 Min.) aktivieren!",
		CompatibleOS:    []string{"Ubuntu Server LTS", "Debian", "RHEL / Rocky / Alma"},
		RecommendedMode: ModeStagedObserve,
		Highlights: []string{
			"Alle Kern-Schichten scharf: L7-WAF (block), Titan Exec (untrusted), StyX Egress (enforce), LPE-Guard (voll)",
			"Maximale Eindämmung von C2-/Exfiltrations-Traffic und unerwarteten Subprozessen",
			"Eignet sich für eng zugeschnittene Hosts mit wenigen, genau bekannten Egress-Zielen",
		},
		Caveats: []string{
			"Ohne vollständige DNS-/Egress-Allowlist können Paket-Updates, ACME, SMTP oder Remote-APIs sofort fehlschlagen.",
			"Bei Remote-Aktivierung zwingend Dead-Man's-Switch nutzen und erst nach erfolgreichem SSH- und App-Check bestätigen!",
		},
		Settings: ProfileSettings{
			XDREnabled: true, NetworkSensorEnabled: true, BehaviorEnabled: true, FeedsEnabled: true,
			L7Enabled: true, L7Mode: "block",
			WebExposureEnabled: true, TLSSensorEnabled: false, EdgeProxyEnabled: false,
			TitanExecEnabled: true, TitanExecMode: settings.TitanExecModeUntrusted,
			StyxEnabled: true, StyxMode: settings.StyxModeEnforce,
			LPEGuardEnabled: true, LPEDenyAFPacket: true, LPEDenyAFTIPC: true,
			LPEDenyAFVSock: true, LPEDenySCTP: true, LPEDenyDCCP: true,
			LPEDenyRDS: true, LPEEnforceASLR: true, LPEBlockModules: true,
		},
	},
}

// ListProfiles returns deep copies of all built-in profiles in deterministic order.
func ListProfiles() []Profile {
	out := make([]Profile, len(catalog))
	for i, p := range catalog {
		out[i] = cloneProfile(p)
	}
	return out
}

// LookupProfile finds one profile by ID.
func LookupProfile(id string) (Profile, bool) {
	trimmed := strings.TrimSpace(id)
	for _, p := range catalog {
		if p.ID == trimmed {
			return cloneProfile(p), true
		}
	}
	return Profile{}, false
}

// NormalizeOSHint sanitizes an optional OS hint to the closed list.
func NormalizeOSHint(osHint string) string {
	norm := strings.ToLower(strings.TrimSpace(osHint))
	for _, known := range ValidOSHints {
		if norm == known {
			return known
		}
	}
	return "server_generic"
}

// ValidateActivationMode checks that mode is one of the two supported modes.
func ValidateActivationMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeStagedObserve:
		return ModeStagedObserve, nil
	case ModeDirectEnforce:
		return ModeDirectEnforce, nil
	default:
		return "", fmt.Errorf("invalid activation mode %q (expected %s or %s)", mode, ModeStagedObserve, ModeDirectEnforce)
	}
}

// ApplyProfileToSettings overlays a profile onto a copy of current settings
// while preserving operator-specific allowlists, paths, sockets, credentials
// and unrelated namespaces.
func ApplyProfileToSettings(current settings.RuntimeSettings, profile Profile) settings.RuntimeSettings {
	next := current
	ps := profile.Settings

	next.XDREnabled = ps.XDREnabled
	next.NetworkSensorEnabled = ps.NetworkSensorEnabled
	next.BehaviorEnabled = ps.BehaviorEnabled
	next.FeedsEnabled = ps.FeedsEnabled

	if next.L7 != nil {
		l7 := *next.L7
		l7.Enabled = ps.L7Enabled
		if ps.L7Mode != "" {
			l7.Mode = ps.L7Mode
		}
		next.L7 = &l7
	}
	if next.WebExposure != nil {
		we := *next.WebExposure
		we.Enabled = ps.WebExposureEnabled
		next.WebExposure = &we
	}
	if next.TLSSensor != nil {
		ts := *next.TLSSensor
		ts.Enabled = ps.TLSSensorEnabled
		next.TLSSensor = &ts
	}
	if next.EdgeProxy != nil {
		ep := *next.EdgeProxy
		ep.Enabled = ps.EdgeProxyEnabled
		next.EdgeProxy = &ep
	}
	if next.TitanExec != nil {
		te := *next.TitanExec
		te.Enabled = ps.TitanExecEnabled
		if ps.TitanExecMode != "" {
			te.Mode = ps.TitanExecMode
		}
		next.TitanExec = &te
	}
	if next.Styx != nil {
		st := *next.Styx
		st.Enabled = ps.StyxEnabled
		if ps.StyxMode != "" {
			st.Mode = ps.StyxMode
		}
		next.Styx = &st
	}
	if next.LPEGuard != nil {
		lg := *next.LPEGuard
		lg.Enabled = ps.LPEGuardEnabled
		lg.DenyAFPacket = ps.LPEDenyAFPacket
		lg.DenyAFTIPC = ps.LPEDenyAFTIPC
		lg.DenyAFVSock = ps.LPEDenyAFVSock
		lg.DenySCTP = ps.LPEDenySCTP
		lg.DenyDCCP = ps.LPEDenyDCCP
		lg.DenyRDS = ps.LPEDenyRDS
		lg.EnforceASLR = ps.LPEEnforceASLR
		lg.BlockLPEModules = ps.LPEBlockModules
		next.LPEGuard = &lg
	}
	return next
}

func cloneProfile(p Profile) Profile {
	out := p
	out.CompatibleOS = append([]string(nil), p.CompatibleOS...)
	out.Highlights = append([]string(nil), p.Highlights...)
	out.Caveats = append([]string(nil), p.Caveats...)
	return out
}
