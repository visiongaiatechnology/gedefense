//go:build !linux

// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// probePanelPreflight is a Linux host diagnostic: the panel packaging layout it
// inspects (SysV rc2.d links, systemd wants links below /etc, /etc/init.d/httpd)
// does not exist on other platforms, so there is nothing to report and nothing
// to repair.
func probePanelPreflight(*State) error { return nil }
