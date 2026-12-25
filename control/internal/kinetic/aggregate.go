// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package kinetic

import (
	"sort"
	"strings"
)

// AggregateKineticSubnets rolls bounded source snapshots up to subnet aggregates.
func AggregateKineticSubnets(sources []KineticSourceSnapshot, limit int) []KineticSubnetAggregate {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	bySubnet := make(map[string]*KineticSubnetAggregate)
	for _, src := range sources {
		if src.Subnet == "" {
			continue
		}
		a := bySubnet[src.Subnet]
		if a == nil {
			a = &KineticSubnetAggregate{Subnet: src.Subnet, Family: src.Family}
			bySubnet[src.Subnet] = a
		}
		a.Sources++
		a.WindowHits += src.WindowHits
		a.WindowAttempts += src.WindowAttempts
		if src.Blocked {
			a.Blocked++
		}
		if src.Score > a.MaxScore {
			a.MaxScore = src.Score
		}
	}
	out := make([]KineticSubnetAggregate, 0, len(bySubnet))
	for _, a := range bySubnet {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MaxScore != out[j].MaxScore {
			return out[i].MaxScore > out[j].MaxScore
		}
		if out[i].WindowAttempts != out[j].WindowAttempts {
			return out[i].WindowAttempts > out[j].WindowAttempts
		}
		return out[i].Subnet < out[j].Subnet
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// AggregateKineticRules counts events per rule, deterministically sorted.
func AggregateKineticRules(events []KineticEvent, limit int) []KineticTopRule {
	counts := make(map[string]int)
	for _, event := range events {
		if event.RuleID != "" {
			counts[event.RuleID]++
		}
	}
	out := make([]KineticTopRule, 0, len(counts))
	for rule, count := range counts {
		out = append(out, KineticTopRule{RuleID: rule, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].RuleID < out[j].RuleID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// AggregateKineticPorts counts events per destination port, deterministically sorted.
func AggregateKineticPorts(events []KineticEvent, limit int) []KineticTopPort {
	counts := make(map[uint16]int)
	for _, event := range events {
		if event.Port > 0 {
			counts[event.Port]++
		}
	}
	out := make([]KineticTopPort, 0, len(counts))
	for port, count := range counts {
		out = append(out, KineticTopPort{Port: port, Count: count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Port < out[j].Port
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// KineticDecisions returns the newest contain/block/drop events in chronological order.
func KineticDecisions(events []KineticEvent, limit int) []KineticEvent {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	out := make([]KineticEvent, 0, minInt(limit, len(events)))
	for i := len(events) - 1; i >= 0; i-- {
		action := strings.ToLower(events[i].Action)
		if action != "contain" && action != "block" && action != "drop" {
			continue
		}
		out = append(out, events[i])
		if len(out) >= limit {
			break
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
