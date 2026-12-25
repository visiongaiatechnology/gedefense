// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K3a: read-only /proc/net resolution helpers moved 1:1 from
// control/kinetic_xdr_context.go (:29-229). The parser resolves the local
// destination port(s)/service(s) of a blocked source and never mutates
// enforcement, the block table or the kernel.

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// kineticProcNetRoot is a variable so tests resolve the context against a staged
// /proc/net snapshot instead of the live host.
var kineticProcNetRoot = "/proc/net"

// kineticBlockedRuleTTP maps the administrable NET.INGRESS blocking rules onto
// MITRE ATT&CK. Only rules that actually block a source are listed.
func kineticBlockedRuleTTP(ruleID string) (technique, tactic, name string, ok bool) {
	switch ruleID {
	case "NET.INGRESS.PORT_SCAN", "NET.INGRESS.PORT_DIVERSITY", "NET.INGRESS.LOW_SLOW_SCAN":
		return "T1046", "TA0007", "Network Service Discovery", true
	case "NET.INGRESS.SYN_FLOOD", "NET.INGRESS.IP_RATE", "NET.INGRESS.IP_VELOCITY":
		return "T1499.002", "TA0040", "Endpoint Denial of Service: Service Exhaustion Flood", true
	case "NET.INGRESS.SUBNET_V4", "NET.INGRESS.SUBNET_V6":
		return "T1595", "TA0043", "Active Scanning", true
	default:
		return "", "", "", false
	}
}

// kineticServiceNames is the closed, local port -> service mapping used in the
// incident context. An unknown port is named by number, never guessed.
var kineticServiceNames = map[uint16]string{
	21: "ftp", 22: "sshd", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
	123: "ntp", 143: "imap", 389: "ldap", 443: "https", 445: "smb",
	465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker", 2376: "docker-tls",
	3306: "mysql", 3389: "rdp", 5432: "postgresql", 5672: "amqp", 6379: "redis",
	8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 11211: "memcached",
	27017: "mongodb",
}

// kineticProcNetSocket is one parsed row of /proc/net/{tcp,udp}{,6}.
type kineticProcNetSocket struct {
	LocalIP    netip.Addr
	LocalPort  uint16
	RemoteIP   netip.Addr
	RemotePort uint16
	State      string
}

// kineticResolveBlockedService resolves the local destination port(s)/service(s)
// belonging to a blocked source. It prefers established connections whose remote
// address is the blocked target (the actual probe target); when none are visible
// it falls back to the bounded set of listening local service ports so the
// incident still names the likely target surface.
func kineticResolveBlockedService(target string) ([]uint16, []string, string) {
	sockets, source := kineticReadProcNetSockets()
	targetIP, targetPrefix := kineticParseTarget(target)
	ports := make(map[uint16]struct{})
	for _, socket := range sockets {
		if socket.State == "0A" { // LISTEN is a fallback surface, not a match
			continue
		}
		if targetPrefix.IsValid() {
			if socket.RemoteIP.IsValid() && targetPrefix.Contains(socket.RemoteIP) {
				ports[socket.LocalPort] = struct{}{}
			}
			continue
		}
		if targetIP.IsValid() && socket.RemoteIP.IsValid() && socket.RemoteIP == targetIP {
			ports[socket.LocalPort] = struct{}{}
		}
	}
	derived := "established-connections"
	if len(ports) == 0 {
		derived = "listening-services"
		listening := make([]uint16, 0, 8)
		for _, socket := range sockets {
			if socket.State != "0A" {
				continue
			}
			listening = append(listening, socket.LocalPort)
			if len(listening) >= 8 {
				break
			}
		}
		for _, port := range listening {
			ports[port] = struct{}{}
		}
	}
	ordered := make([]uint16, 0, len(ports))
	for port := range ports {
		ordered = append(ordered, port)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	if len(ordered) > 8 {
		ordered = ordered[:8]
	}
	services := make([]string, 0, len(ordered))
	for _, port := range ordered {
		if name, known := kineticServiceNames[port]; known {
			services = append(services, fmt.Sprintf("%s:%d", name, port))
		} else {
			services = append(services, fmt.Sprintf("port-%d", port))
		}
	}
	return ordered, services, source + ":" + derived
}

func kineticParseTarget(target string) (netip.Addr, netip.Prefix) {
	text := strings.TrimSpace(target)
	if text == "" {
		return netip.Addr{}, netip.Prefix{}
	}
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Addr{}, netip.Prefix{}
		}
		return netip.Addr{}, prefix
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}
	}
	return addr, netip.Prefix{}
}

// kineticReadProcNetSockets reads the bounded /proc/net socket tables. A missing
// table is not an error: the caller falls back to the listening-service surface.
func kineticReadProcNetSockets() ([]kineticProcNetSocket, string) {
	files := []string{"tcp", "tcp6", "udp", "udp6"}
	const maxLinesPerFile = 4096
	sockets := make([]kineticProcNetSocket, 0, 64)
	readables := make([]string, 0, len(files))
	for _, name := range files {
		path := filepath.Join(kineticProcNetRoot, name)
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		readables = append(readables, name)
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 64<<10)
		lines := 0
		for scanner.Scan() {
			lines++
			if lines > maxLinesPerFile {
				break
			}
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "sl") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			localIP, localPort, ok := kineticParseProcNetAddr(fields[1])
			if !ok {
				continue
			}
			remoteIP, remotePort, ok := kineticParseProcNetAddr(fields[2])
			if !ok {
				continue
			}
			sockets = append(sockets, kineticProcNetSocket{
				LocalIP: localIP, LocalPort: localPort, RemoteIP: remoteIP,
				RemotePort: remotePort, State: strings.ToUpper(fields[3]),
			})
			if len(sockets) >= 8192 {
				break
			}
		}
		_ = file.Close()
	}
	return sockets, "proc-net/" + strings.Join(readables, ",")
}

func kineticParseProcNetAddr(raw string) (netip.Addr, uint16, bool) {
	addressHex, portHex, ok := strings.Cut(raw, ":")
	if !ok || len(addressHex) != 8 && len(addressHex) != 32 || len(portHex) != 4 {
		return netip.Addr{}, 0, false
	}
	addressBytes, err := hex.DecodeString(addressHex)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	// /proc/net prints host-endian 32-bit words: IPv4 is one little-endian word
	// (reverse the four bytes), IPv6 is four little-endian words (reverse each
	// word) to restore the network-order address the kernel actually uses.
	if len(addressBytes) == 4 {
		for left, right := 0, len(addressBytes)-1; left < right; left, right = left+1, right-1 {
			addressBytes[left], addressBytes[right] = addressBytes[right], addressBytes[left]
		}
	} else {
		for offset := 0; offset+4 <= len(addressBytes); offset += 4 {
			addressBytes[offset], addressBytes[offset+1] = addressBytes[offset+1], addressBytes[offset]
			addressBytes[offset+2], addressBytes[offset+3] = addressBytes[offset+3], addressBytes[offset+2]
		}
	}
	addr, ok := netip.AddrFromSlice(addressBytes)
	if !ok {
		return netip.Addr{}, 0, false
	}
	portValue, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	return addr.Unmap(), uint16(portValue), true
}
