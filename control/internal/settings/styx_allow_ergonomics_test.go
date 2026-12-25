package settings

import (
	"strings"
	"testing"
)

// Welle 7: the StyX allow-rule validator has always accepted a subnet CIDR only
// as a wildcard rule (proto "any", port_lo 0, port_hi 0). Rejections used to say
// only "a port rule requires a host CIDR" or "protocol rule requires an exact
// port"; these tests pin the unchanged accepted set and the new, actionable
// explanation that names the two supported shapes (subnet wildcard or IPv4
// host CIDR /32 with one exact port).

func styxAllowTestSettings(rules ...StyxAllowRule) StyxFabricSettings {
	return StyxFabricSettings{
		Enabled:   true,
		Mode:      StyxModeMonitor,
		LogFlows:  true,
		Allowlist: rules,
	}
}

func TestStyxAllowlistSubnetWildcardAccepted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		rule   StyxAllowRule
		family uint8
		cidr   string
	}{
		{
			name:   "ipv4 subnet with explicit any and 0/0",
			rule:   StyxAllowRule{CgroupID: 100, CIDR: "198.51.100.0/24", Proto: "any", PortLo: 0, PortHi: 0},
			family: 4, cidr: "198.51.100.0/24",
		},
		{
			name:   "ipv4 subnet with empty proto and 0/0",
			rule:   StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.0/24"},
			family: 4, cidr: "203.0.113.0/24",
		},
		{
			name:   "ipv4 subnet with 0/65535 wire wildcard",
			rule:   StyxAllowRule{CgroupID: 100, CIDR: "192.0.2.0/24", Proto: "ANY", PortLo: 0, PortHi: 65535},
			family: 4, cidr: "192.0.2.0/24",
		},
		{
			name:   "ipv6 subnet with explicit any and 0/0",
			rule:   StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::/64", Proto: "any", PortLo: 0, PortHi: 0},
			family: 6, cidr: "2001:db8::/64",
		},
		{
			name:   "ipv6 host prefix with wildcard 0/0",
			rule:   StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::1/128", Proto: "any", PortLo: 0, PortHi: 0},
			family: 6, cidr: "2001:db8::1/128",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := normalizeStyxAllowRule(tc.rule)
			if err != nil {
				t.Fatalf("subnet wildcard was rejected: %v", err)
			}
			if plan.Family != tc.family || plan.CIDR != tc.cidr {
				t.Fatalf("canonical target changed: %+v", plan)
			}
			// The documented wire encoding is 0/65535; 0/0 is only the settings
			// spelling of the same wildcard and must never become an exact port 0.
			if plan.PortLo != 0 || plan.PortHi != 65535 || plan.ProtoMask != 0 {
				t.Fatalf("wildcard was not normalised to 0/65535 with proto any: %+v", plan)
			}

			settings := styxAllowTestSettings(tc.rule)
			if err := validateStyxFabricSettings(&settings); err != nil {
				t.Fatalf("validateStyxFabricSettings rejected the subnet wildcard: %v", err)
			}
			if len(settings.Allowlist) != 1 {
				t.Fatalf("subnet wildcard was dropped: %+v", settings.Allowlist)
			}
			got := settings.Allowlist[0]
			if got.CIDR != tc.cidr || got.PortLo != 0 || got.PortHi != 65535 || got.Proto != "" {
				t.Fatalf("persisted wildcard is not canonical: %+v", got)
			}
		})
	}
}

func TestStyxAllowlistRejectionsExplainSupportedShapes(t *testing.T) {
	t.Parallel()
	// Every rejection must carry the corrective hint, independently of which
	// combination was refused. proto:"any" uses the same token spelling operators
	// see in the settings JSON, so the message can be pasted into a rule.
	hint := []string{`proto:"any"`, "port_lo:0", "port_hi:0", "/32", "/128", "wildcard"}
	cases := []struct {
		name        string
		rule        StyxAllowRule
		mustContain []string
	}{
		{
			name:        "subnet with tcp restriction",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "198.51.100.0/24", Proto: "tcp"},
			mustContain: []string{"subnet CIDR", "protocol restriction", `proto="tcp"`},
		},
		{
			name:        "subnet with udp restriction",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "198.51.100.0/24", Proto: "udp", PortLo: 0, PortHi: 0},
			mustContain: []string{"subnet CIDR", "protocol restriction", `proto="udp"`},
		},
		{
			name:        "subnet with exact port",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "198.51.100.0/24", PortLo: 443, PortHi: 443, Proto: "any"},
			mustContain: []string{"subnet CIDR", "port rule or range", "port_lo=443", "port_hi=443"},
		},
		{
			name:        "subnet with port range",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "198.51.100.0/24", PortLo: 1000, PortHi: 2000, Proto: "any"},
			mustContain: []string{"subnet CIDR", "port rule or range", "port_lo=1000", "port_hi=2000"},
		},
		{
			name:        "subnet with port and protocol",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "198.51.100.0/24", PortLo: 443, PortHi: 443, Proto: "tcp"},
			mustContain: []string{"subnet CIDR", "port or protocol restrictions", "port_lo=443", `proto="tcp"`},
		},
		{
			name:        "ipv6 with port rule",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::1/128", PortLo: 443, PortHi: 443},
			mustContain: []string{"IPv6 cell rules", "including /128", "phase 1", "port_lo=443", "port_hi=443"},
		},
		{
			name:        "ipv6 with protocol rule",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::1/128", Proto: "tcp"},
			mustContain: []string{"IPv6 cell rules", "phase 1", `proto="tcp"`},
		},
		{
			name:        "ipv6 with tcp+udp restriction",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::/64", Proto: "tcp+udp"},
			mustContain: []string{"IPv6 cell rules", "phase 1", `proto="tcp+udp"`},
		},
		{
			name:        "ipv6 with 0/65535 port encoding",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::/64", PortLo: 0, PortHi: 65535, Proto: "any"},
			mustContain: []string{"IPv6 cell rules", "phase 1", "port_lo=0", "port_hi=65535"},
		},
		{
			name:        "host wildcard with protocol restriction",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", Proto: "tcp"},
			mustContain: []string{"exact port", `proto="tcp"`},
		},
		{
			name:        "host wildcard with tcp+udp restriction",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", Proto: "tcp+udp", PortLo: 0, PortHi: 0},
			mustContain: []string{"exact port", `proto="tcp+udp"`},
		},
		{
			name:        "host with multi-port range",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 1000, PortHi: 2000},
			mustContain: []string{"port range", "port_lo=1000", "port_hi=2000", "not widened"},
		},
		{
			name:        "host with inverted range",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 8443, PortHi: 443},
			mustContain: []string{"port range", "port_lo=8443", "port_hi=443", "inverted"},
		},
		{
			name:        "host with zero low and bounded high port",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 0, PortHi: 443},
			mustContain: []string{"port range", "port_lo=0", "port_hi=443"},
		},
		{
			name:        "host with non-wildcard 0/65534",
			rule:        StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 0, PortHi: 65534},
			mustContain: []string{"port range", "port_lo=0", "port_hi=65534"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := normalizeStyxAllowRule(tc.rule)
			if err == nil {
				t.Fatalf("invalid combination was accepted: %+v", tc.rule)
			}
			message := err.Error()
			for _, token := range append(append([]string{}, tc.mustContain...), hint...) {
				if !strings.Contains(message, token) {
					t.Errorf("error does not explain %q:\n%s", token, message)
				}
			}

			// The settings path must refuse the same combination: the clearer
			// message must not come with a relaxed acceptance rule.
			settings := styxAllowTestSettings(tc.rule)
			if err := validateStyxFabricSettings(&settings); err == nil {
				t.Fatalf("settings validation accepted the invalid combination: %+v", tc.rule)
			}
		})
	}
}

func TestStyxAllowlistHostPortRulesStillAccepted(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		rule       StyxAllowRule
		wantCIDR   string
		wantLo     uint16
		wantHi     uint16
		wantMask   uint8
		wantProto  string
		wantFamily uint8
	}{
		{
			name:     "ipv4 host exact port tcp",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 443, PortHi: 443, Proto: "tcp"},
			wantCIDR: "203.0.113.10/32", wantLo: 443, wantHi: 443, wantMask: 1, wantProto: "tcp", wantFamily: 4,
		},
		{
			name:     "ipv4 host exact port udp",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 53, PortHi: 53, Proto: "udp"},
			wantCIDR: "203.0.113.10/32", wantLo: 53, wantHi: 53, wantMask: 2, wantProto: "udp", wantFamily: 4,
		},
		{
			name:     "ipv4 host exact port tcp+udp",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 8080, PortHi: 8080, Proto: "TCP+UDP"},
			wantCIDR: "203.0.113.10/32", wantLo: 8080, wantHi: 8080, wantMask: 3, wantProto: "tcp+udp", wantFamily: 4,
		},
		{
			name:     "ipv4 host exact port proto any",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 8443, PortHi: 8443, Proto: "any"},
			wantCIDR: "203.0.113.10/32", wantLo: 8443, wantHi: 8443, wantMask: 0, wantProto: "", wantFamily: 4,
		},
		{
			name:     "ipv4 host wildcard 0/0",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10/32", PortLo: 0, PortHi: 0, Proto: "any"},
			wantCIDR: "203.0.113.10/32", wantLo: 0, wantHi: 65535, wantMask: 0, wantProto: "", wantFamily: 4,
		},
		{
			name:     "ipv4 bare address becomes host wildcard",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "203.0.113.10"},
			wantCIDR: "203.0.113.10/32", wantLo: 0, wantHi: 65535, wantMask: 0, wantProto: "", wantFamily: 4,
		},
		{
			name:     "ipv6 host wildcard 0/0",
			rule:     StyxAllowRule{CgroupID: 100, CIDR: "2001:db8::1/128", Proto: "any", PortLo: 0, PortHi: 0},
			wantCIDR: "2001:db8::1/128", wantLo: 0, wantHi: 65535, wantMask: 0, wantProto: "", wantFamily: 6,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := normalizeStyxAllowRule(tc.rule)
			if err != nil {
				t.Fatalf("valid host rule was rejected: %v", err)
			}
			if plan.CIDR != tc.wantCIDR || plan.PortLo != tc.wantLo || plan.PortHi != tc.wantHi ||
				plan.ProtoMask != tc.wantMask || plan.Family != tc.wantFamily {
				t.Fatalf("host rule plan changed: got %+v", plan)
			}
			settings := styxAllowTestSettings(tc.rule)
			if err := validateStyxFabricSettings(&settings); err != nil {
				t.Fatalf("validateStyxFabricSettings rejected the valid host rule: %v", err)
			}
			if len(settings.Allowlist) != 1 {
				t.Fatalf("host rule was dropped: %+v", settings.Allowlist)
			}
			got := settings.Allowlist[0]
			if got.CIDR != tc.wantCIDR || got.PortLo != tc.wantLo || got.PortHi != tc.wantHi || got.Proto != tc.wantProto {
				t.Fatalf("persisted host rule is not canonical: got %+v", got)
			}
		})
	}
}
