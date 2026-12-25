// Code extracted from control package main (Welle 2B: internal/settings).
package settings

// HardeningThresholds are the administrable score boundaries that classify a
// posture. They are passed in rather than hard-coded so an operator can align
// the classification with the deployment's own compliance target.
type HardeningThresholds struct {
	Hardened int
	Strong   int
	Basic    int
}

func defaultHardeningThresholds() HardeningThresholds {
	return HardeningThresholds{Hardened: 90, Strong: 75, Basic: 50}
}

func (s HardeningPostureSettings) Thresholds() HardeningThresholds {
	thresholds := defaultHardeningThresholds()
	if s.HardenedThreshold > 0 {
		thresholds.Hardened = s.HardenedThreshold
	}
	if s.StrongThreshold > 0 {
		thresholds.Strong = s.StrongThreshold
	}
	if s.BasicThreshold > 0 {
		thresholds.Basic = s.BasicThreshold
	}
	return thresholds
}
