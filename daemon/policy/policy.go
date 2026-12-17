// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"strings"
)

const (
	maxPolicyBytes        = 256 * 1024
	DefaultCoreExecutable = "/system_ext/bin/aurora_proxy_core"
	ProxyPort             = 17893
	DefaultDNSPort        = 1053
)

type policy struct {
	Version int    `json:"version"`
	Mode    string `json:"mode"`
	Rules   []rule `json:"rules"`
}

type rule struct {
	UID    int    `json:"uid"`
	Action string `json:"action"`
	Label  string `json:"label,omitempty"`
}

// Exported aliases for daemon callers.
type Policy = policy
type Rule = rule
type RoutingOptions = routingOptions
type RoutingPlan = routingPlan

// Capabilities summarizes kernel netfilter & reservation readiness for TPROXY.
type Capabilities struct {
	ReservationInstalled bool   `json:"reservation_installed"`
	HasTProxy            bool   `json:"has_tproxy"`
	HasSocketMatch       bool   `json:"has_socket_match"`
	HasOwnerMatch        bool   `json:"has_owner_match"`
	HasIPv6Tables        bool   `json:"has_ipv6_tables"`
	StealthModeReady     bool   `json:"stealth_mode_ready"`
	Diagnostic           string `json:"diagnostic,omitempty"`
}

var actions = map[string]bool{
	"proxy":  true,
	"direct": true,
	"block":  true,
}

func Normalize(raw []byte) ([]byte, error) {
	return normalize(raw)
}

func BuildRoutingPlan(raw []byte, options RoutingOptions) ([]byte, error) {
	return buildRoutingPlan(raw, options)
}

func normalize(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxPolicyBytes {
		return nil, errors.New("invalid policy size")
	}
	var input policy
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return nil, errors.New("invalid policy JSON")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("unexpected trailing policy data")
	}
	if input.Version != 1 {
		return nil, errors.New("unsupported policy version")
	}
	if input.Mode != "default-direct" && input.Mode != "default-proxy" {
		return nil, errors.New("mode must be default-direct or default-proxy")
	}
	if len(input.Rules) > 4096 {
		return nil, errors.New("too many routing rules")
	}
	seen := make(map[int]int, len(input.Rules))
	deduped := make([]rule, 0, len(input.Rules))
	for _, entry := range input.Rules {
		if entry.UID < 0 || entry.UID > 1<<31-1 {
			return nil, errors.New("routing rule has an invalid uid")
		}
		if !actions[entry.Action] {
			return nil, errors.New("routing rule has an invalid action")
		}
		if entry.Label != "" && (len(entry.Label) > 256 || !isPrintable(entry.Label)) {
			return nil, errors.New("routing rule has an invalid label")
		}
		if idx, exists := seen[entry.UID]; exists {
			if deduped[idx].Action != entry.Action {
				return nil, errors.New("routing rules contain conflicting actions for duplicate uid")
			}
			if deduped[idx].Label == "" && entry.Label != "" {
				deduped[idx].Label = entry.Label
			}
			continue
		}
		seen[entry.UID] = len(deduped)
		deduped = append(deduped, entry)
	}
	output := policy{Version: 1, Mode: input.Mode, Rules: deduped}
	sort.SliceStable(output.Rules, func(i, j int) bool {
		return output.Rules[i].UID < output.Rules[j].UID
	})
	result, err := json.Marshal(output)
	if err != nil || len(result) > maxPolicyBytes {
		return nil, errors.New("could not prepare policy")
	}
	return result, nil
}

func isPrintable(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

// ProbeCapabilities inspects kernel netfilter tables/matches and ROM reservation
// without mutating any routing or firewall state.
func ProbeCapabilities(ctx context.Context) Capabilities {
	caps := Capabilities{}
	k := &androidKernel{reservation: "/system_ext/etc/aurora-proxy/reservation.json"}
	if _, err := k.reservationDescriptor(); err == nil {
		caps.ReservationInstalled = true
	}
	if targets, err := os.ReadFile("/proc/net/ip_tables_targets"); err == nil {
		for _, line := range strings.Split(string(targets), "\n") {
			if strings.TrimSpace(line) == "TPROXY" {
				caps.HasTProxy = true
				break
			}
		}
	}
	if matches, err := os.ReadFile("/proc/net/ip_tables_matches"); err == nil {
		for _, line := range strings.Split(string(matches), "\n") {
			switch strings.TrimSpace(line) {
			case "socket":
				caps.HasSocketMatch = true
			case "owner":
				caps.HasOwnerMatch = true
			}
		}
	}
	if _, err := os.Stat("/proc/net/ip6_tables_names"); err == nil {
		caps.HasIPv6Tables = true
	}
	// If /proc/net/ip_tables_* is unreadable or incomplete (e.g. nftables-compat or
	// restricted procfs), fall back to read-only --noflush --test probes via
	// iptables-restore / ip6tables-restore.
	cmd := systemCommands{}
	if !caps.HasTProxy || !caps.HasOwnerMatch || !caps.HasSocketMatch {
		if _, err := os.Stat("/system/bin/iptables-restore"); err == nil {
			if !caps.HasTProxy {
				payload := "*mangle\n:aurora_probe_tproxy - [0:0]\n-A aurora_probe_tproxy -p tcp -j TPROXY --on-ip 127.0.0.1 --on-port 17893 --tproxy-mark 0x10000000/0x10000000\nCOMMIT\n"
				if _, err := cmd.Run(ctx, "/system/bin/iptables-restore", []string{"--wait=5", "--noflush", "--test"}, payload); err == nil {
					caps.HasTProxy = true
				}
			}
			if !caps.HasOwnerMatch {
				payload := "*mangle\n:aurora_probe_owner - [0:0]\n-A aurora_probe_owner -m owner --uid-owner 1000 -j RETURN\nCOMMIT\n"
				if _, err := cmd.Run(ctx, "/system/bin/iptables-restore", []string{"--wait=5", "--noflush", "--test"}, payload); err == nil {
					caps.HasOwnerMatch = true
				}
			}
			if !caps.HasSocketMatch {
				payload := "*mangle\n:aurora_probe_socket - [0:0]\n-A aurora_probe_socket -m socket -j RETURN\nCOMMIT\n"
				if _, err := cmd.Run(ctx, "/system/bin/iptables-restore", []string{"--wait=5", "--noflush", "--test"}, payload); err == nil {
					caps.HasSocketMatch = true
				}
			}
		}
	}
	if !caps.HasIPv6Tables {
		if _, err := os.Stat("/system/bin/ip6tables-restore"); err == nil {
			payload := "*mangle\n:aurora_probe_v6 - [0:0]\n-A aurora_probe_v6 -p tcp -j TPROXY --on-ip ::1 --on-port 17893 --tproxy-mark 0x10000000/0x10000000\nCOMMIT\n"
			if _, err := cmd.Run(ctx, "/system/bin/ip6tables-restore", []string{"--wait=5", "--noflush", "--test"}, payload); err == nil {
				caps.HasIPv6Tables = true
			}
		}
	}
	caps.StealthModeReady = caps.ReservationInstalled && caps.HasTProxy && caps.HasOwnerMatch && caps.HasIPv6Tables
	if !caps.StealthModeReady && caps.Diagnostic == "" {
		var missing []string
		if !caps.ReservationInstalled {
			missing = append(missing, "reservation.json")
		}
		if !caps.HasTProxy {
			missing = append(missing, "xt_TPROXY")
		}
		if !caps.HasOwnerMatch {
			missing = append(missing, "xt_owner")
		}
		if !caps.HasIPv6Tables {
			missing = append(missing, "ip6tables")
		}
		caps.Diagnostic = "missing: " + strings.Join(missing, ", ")
	}
	return caps
}
