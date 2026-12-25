// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package integrity

import (
	"context"
	"errors"
)

type unsupportedObserver struct{}

func newPlatformObserver() Observer { return &unsupportedObserver{} }

// Run reports the explicit unavailable state instead of pretending to observe.
func (o *unsupportedObserver) Run(context.Context, []string, chan<- Observation) error {
	return errors.New("Titan file observation requires the Linux inotify sensor")
}
