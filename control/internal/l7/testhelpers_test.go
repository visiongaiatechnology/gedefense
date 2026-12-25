// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"os"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func l7TestConfig() config.L7Config {
	cfg := config.DefaultConfig().L7
	cfg.Enabled = true
	cfg.Mode = "observe"
	cfg.SocketGroup = ""
	cfg.RequirePeerCredentials = true
	cfg.AllowedPeerUIDs = []uint32{uint32(os.Getuid())}
	cfg.AllowedPeerGIDs = []uint32{uint32(os.Getegid())}
	return cfg
}

func l7Request(uri string) L7InspectionRequest {
	return L7InspectionRequest{
		Version: l7ProtocolVersion, RequestID: "0123456789abcdef", Method: "GET", Scheme: "https",
		Host: "example.test", URI: uri, RemoteIP: "198.51.100.10",
	}
}

func findingByID(findings []L7Finding, id string) bool {
	for _, finding := range findings {
		if finding.RuleID == id {
			return true
		}
	}
	return false
}
