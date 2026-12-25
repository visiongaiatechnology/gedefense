// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"

	xdrsensors "github.com/visiongaiatechnology/gedefense/control/internal/xdr/sensors"
)

const (
	airlockScanChunkBytes  = xdrsensors.AirlockScanChunkBytes
	airlockScanBudgetBytes = xdrsensors.AirlockScanBudgetBytes
	airlockReportOnlyScore = xdrsensors.AirlockReportScore
)

func openJailDestination(dir, name string) (string, *os.File, error) {
	return xdrsensors.OpenJailDestinationForTest(dir, name)
}

const (
	dnsEntropyThreshold    = xdrsensors.DnsEntropyThreshold
	dnsZipfRatioThreshold  = xdrsensors.DnsZipfRatioThreshold
	dnsLongFQDNThreshold   = xdrsensors.DnsLongFQDNThreshold
	dnsHourlyDistinctLimit = xdrsensors.DnsHourlyDistinctLimit
	dnsMaxHourDistinct     = xdrsensors.DnsMaxHourDistinct
	dnsHourWindow          = xdrsensors.DnsHourWindow
	dnsMaxObservations     = xdrsensors.DnsMaxObservations
	dnsMaxDomains          = xdrsensors.DnsMaxDomains
)

type (
	dnsDomainAggregate = xdrsensors.DnsDomainAggregate
	dnsTunnelSignals   = xdrsensors.DnsTunnelSignals
)

func dnsHash64(text string) uint64            { return xdrsensors.DnsHash64(text) }
func dnsZipfExpectedDistinct(obs int) float64 { return xdrsensors.DnsZipfExpectedDistinct(obs) }
func dnsQTypeIsTXTOrNull(qtype uint16) bool   { return xdrsensors.DnsQTypeIsTXTOrNull(qtype) }
func newDnsDomainAggregateForTest(subs []string, q, t int, l bool) *dnsDomainAggregate {
	return xdrsensors.NewDnsDomainAggregateForTest(subs, q, t, l)
}
