// STATUS: DIAMANT VGT SUPREME
package main

// Root-side adapters for the two VGT4 command wrappers whose interfaces are
// still owned by package-main domain types. Everything else from
// coreipc_network.go lives in internal/coreipc.

// containmentBlockCore is the additive containment command surface; *CoreClient
// satisfies it through the promoted ContainAdd/ContainDelete methods.
type containmentBlockCore interface {
	ContainAdd(target string) error
	ContainDelete(target string) error
}

// coreAddContainment prefers the additive containment command family and falls
// back to the legacy ADD command for fakes and old cores.
func coreAddContainment(core networkBlockCore, target string) error {
	if c, ok := core.(containmentBlockCore); ok {
		return c.ContainAdd(target)
	}
	return core.Add(target)
}

// coreDeleteContainment prefers the additive containment command family and
// falls back to the legacy DEL command for fakes and old cores.
func coreDeleteContainment(core networkBlockCore, target string) error {
	if c, ok := core.(containmentBlockCore); ok {
		return c.ContainDelete(target)
	}
	return core.Delete(target)
}

// Compile-time proof that the core client alias implements the pruner capability.
var _ quarantinePruneCore = (*CoreClient)(nil)
