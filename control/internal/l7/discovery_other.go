//go:build !linux

// STATUS: DIAMANT VGT SUPREME
package l7

import statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"

// state.WebSurface and state.WebServer live in internal/state since S3d (l7_status.go). The
// Linux alias anchor is control/l7_discovery_linux.go; these aliases mirror it so
// the !linux build of the root composition (which refers to state.WebSurface and
// state.WebServer in l7_types.go and the tests) keeps compiling. Discovery itself still
// requires Linux.

// The web-surface scan reads /proc, which exists only on Linux. The honest answer on
// another platform is "not scanned", never "nothing found": reporting an empty surface
// would read as "no web server is running", which is a claim this code cannot support.
// These are development hosts for the control plane, not deployment targets.

func DiscoverWebSurface() state.WebSurface {
	return state.WebSurface{Scanned: false, Reason: "web surface discovery requires Linux"}
}

func DescribeWebSurface(surface state.WebSurface, attached bool) string {
	if !surface.Scanned {
		return "web surface not scanned: " + surface.Reason
	}
	if !surface.ExpectsHTTP {
		return "no web server or web port detected on this host"
	}
	if attached {
		return "web surface detected and an L7 traffic path is attached"
	}
	return "web surface detected but no L7 traffic path is attached; HTTP traffic is not being inspected"
}
