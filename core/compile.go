// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/metacubex/mihomo/common/convert"
	"go.yaml.in/yaml/v3"
)

const (
	maxProfileBytes = 8 * 1024 * 1024
	proxyPort       = 17893
	defaultDNSPort  = 1053
)

// FlClashOverride captures FlClash-compatible runtime settings and profile overrides
// applied deterministically on top of an imported Clash YAML or subscription.
type FlClashOverride struct {
	Mode            string         `json:"mode,omitempty"` // rule | global | direct
	IPv6            *bool          `json:"ipv6,omitempty"`
	LogLevel        string         `json:"log_level,omitempty"` // silent | error | warning | info | debug
	UnifiedDelay    *bool          `json:"unified_delay,omitempty"`
	TCPConcurrent   *bool          `json:"tcp_concurrent,omitempty"`
	FindProcessMode string         `json:"find_process_mode,omitempty"` // off | strict | always
	AllowLan        *bool          `json:"allow_lan,omitempty"`
	MixedPort       int            `json:"mixed_port,omitempty"`
	GeodataMode     *bool          `json:"geodata_mode,omitempty"`
	DNS             *DNSOverride   `json:"dns,omitempty"`
	Sniffer         *SnifferConfig `json:"sniffer,omitempty"`
	PrependRules    []string       `json:"prepend_rules,omitempty"`
	AppendRules     []string       `json:"append_rules,omitempty"`
	DisabledRules   []string       `json:"disabled_rules,omitempty"`
	YamlMerge       string         `json:"yaml_merge,omitempty"`
}

type DNSOverride struct {
	Enable       *bool    `json:"enable,omitempty"`
	EnhancedMode string   `json:"enhanced_mode,omitempty"` // fake-ip | redir-host
	IPv6         *bool    `json:"ipv6,omitempty"`
	RespectRules *bool    `json:"respect_rules,omitempty"`
	Nameserver   []string `json:"nameserver,omitempty"`
	Fallback     []string `json:"fallback,omitempty"`
	FakeIPFilter []string `json:"fake_ip_filter,omitempty"`
	DefaultNS    []string `json:"default_nameserver,omitempty"`
}

type SnifferConfig struct {
	Enable          *bool `json:"enable,omitempty"`
	ForceDNSMapping *bool `json:"force_dns_mapping,omitempty"`
	ParsePureIP     *bool `json:"parse_pure_ip,omitempty"`
	SniffHTTP       *bool `json:"sniff_http,omitempty"`
	SniffTLS        *bool `json:"sniff_tls,omitempty"`
	SniffQUIC       *bool `json:"sniff_quic,omitempty"`
}

type InspectGroup struct {
	Name string   `json:"name"`
	Type string   `json:"type"`
	All  []string `json:"all"`
}

type InspectNode struct {
	Name string `json:"name"`
	Type string `json:"type"`
	UDP  bool   `json:"udp"`
}

type ProfileSummary struct {
	Valid          bool           `json:"valid"`
	ProxyCount     int            `json:"proxy_count"`
	GroupCount     int            `json:"group_count"`
	RuleCount      int            `json:"rule_count"`
	ProxyProviders []string       `json:"proxy_providers"`
	RuleProviders  []string       `json:"rule_providers"`
	Groups         []string       `json:"groups"`
	GroupDetails   []InspectGroup `json:"group_details,omitempty"`
	Nodes          []InspectNode  `json:"nodes,omitempty"`
	Error          string         `json:"error,omitempty"`
}

// compileProfile parses raw Clash YAML or V2Ray/Base64 subscription bytes, applies
// FlClash overrides, and enforces Aurora's system-owned dual-stack TPROXY listeners.
func compileProfile(raw []byte, subscription bool, ov *FlClashOverride) ([]byte, error) {
	if len(raw) == 0 || len(raw) > maxProfileBytes {
		return nil, errors.New("invalid profile size")
	}

	input, err := parseRawProfile(raw, subscription)
	if err != nil {
		return nil, err
	}

	profile := map[string]any{
		"allow-lan":           false,
		"mode":                "rule",
		"log-level":           "info",
		"ipv6":                true,
		"unified-delay":       true,
		"tcp-concurrent":      true,
		"find-process-mode":   "strict",
		"geodata-mode":        false,
		"keep-alive-idle":     15,
		"keep-alive-interval": 15,
		"profile": map[string]any{
			"store-selected": true,
		},
	}

	// Copy safe profile content sections from the imported document.
	for _, key := range []string{
		"proxies", "proxy-groups", "proxy-providers",
		"rule-providers", "rules", "sub-rules", "hosts",
		"dns", "sniffer", "geox-url", "geo-auto-update", "geo-update-interval",
	} {
		if value, ok := input[key]; ok {
			profile[key] = value
		}
	}

	// Apply user FlClash YAML merge override before structured overrides & system lock-down.
	if ov != nil && strings.TrimSpace(ov.YamlMerge) != "" {
		var mergeDoc map[string]any
		dec := yaml.NewDecoder(strings.NewReader(ov.YamlMerge))
		if err := dec.Decode(&mergeDoc); err != nil {
			return nil, fmt.Errorf("invalid yaml_merge override: %w", err)
		}
		if mergeDoc != nil {
			deepMerge(profile, mergeDoc)
		}
	}

	// Apply structured FlClash overrides.
	if ov != nil {
		applyStructuredOverrides(profile, ov)
	}

	// Ensure default DNS & Sniffer are sensible for transparent proxy if not explicitly set.
	ensureDefaultDNS(profile)
	ensureConnectivityFakeIPFilter(profile)
	ensureDefaultSniffer(profile)

	// Enforce loopback DNS listen address and satisfy Mihomo's respect-rules constraint.
	if dnsMap, ok := profile["dns"].(map[string]any); ok {
		dnsMap["listen"] = fmt.Sprintf("127.0.0.1:%d", defaultDNSPort)
		if rr, ok := dnsMap["respect-rules"].(bool); ok && rr {
			if len(extractStringList(dnsMap["proxy-server-nameserver"])) == 0 {
				dnsMap["proxy-server-nameserver"] = []string{"223.5.5.5", "119.29.29.29"}
			}
		}
	}

	// Security lock-down: system daemon exclusively owns TPROXY ingress and UDS controller.
	// Subscriptions or YAML merges must never inject tun, tproxy-port, redir-port, or open external-controller.
	delete(profile, "tun")
	delete(profile, "tproxy-port")
	delete(profile, "redir-port")
	delete(profile, "port")
	delete(profile, "socks-port")
	delete(profile, "external-controller")
	delete(profile, "external-controller-tls")
	delete(profile, "external-controller-unix")
	delete(profile, "external-controller-pipe")
	delete(profile, "external-doh-server")
	delete(profile, "external-ui")
	delete(profile, "secret")
	delete(profile, "routing-mark")
	delete(profile, "interface-name")
	delete(profile, "bind-address")
	delete(profile, "ebpf")
	if mp, ok := asInt(profile["mixed-port"]); ok {
		if mp <= 1024 || mp > 65535 || mp == proxyPort || mp == defaultDNSPort {
			delete(profile, "mixed-port")
		}
	} else if _, exists := profile["mixed-port"]; exists {
		delete(profile, "mixed-port")
	}

	// Explicit IPv4 + IPv6 loopback TPROXY listeners (both TCP and UDP).
	listeners := []map[string]any{
		{"name": "aurora-tproxy-v4", "type": "tproxy", "listen": "127.0.0.1", "port": proxyPort, "udp": true},
		{"name": "aurora-tproxy-v6", "type": "tproxy", "listen": "::1", "port": proxyPort, "udp": true},
	}
	profile["listeners"] = listeners

	if !hasProxies(profile["proxies"]) && !hasProviders(profile["proxy-providers"]) {
		return nil, errors.New("profile must define at least one proxy or proxy-provider")
	}
	if !hasRules(profile["rules"]) {
		// Provide a safe fallback MATCH rule if user imported a proxy-only profile.
		fallbackTarget := "DIRECT"
		if groups := extractGroupNames(profile["proxy-groups"]); len(groups) > 0 {
			fallbackTarget = groups[0]
		}
		profile["rules"] = []string{"MATCH," + fallbackTarget}
	}

	out, err := yaml.Marshal(profile)
	if err != nil || len(out) > maxProfileBytes {
		return nil, errors.New("failed to encode compiled profile")
	}
	return out, nil
}

func parseRawProfile(raw []byte, subscription bool) (map[string]any, error) {
	if !subscription {
		var doc map[string]any
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		if err := dec.Decode(&doc); err == nil && doc != nil {
			var extra any
			if err := dec.Decode(&extra); err == io.EOF {
				if hasProxies(doc["proxies"]) || hasProviders(doc["proxy-providers"]) || doc["proxy-groups"] != nil {
					return doc, nil
				}
			}
		}
		// Auto-fallback: try V2Ray / Base64 subscription link conversion if not Clash YAML.
		if converted, err := convertSubscriptionToMap(raw); err == nil {
			return converted, nil
		}
		return nil, errors.New("invalid Clash YAML or subscription content")
	}
	return convertSubscriptionToMap(raw)
}

func convertSubscriptionToMap(raw []byte) (map[string]any, error) {
	nodes, err := convert.ConvertsV2Ray(raw)
	if err != nil || len(nodes) == 0 {
		return nil, errors.New("subscription contains no supported proxy links")
	}
	const group = "Proxy"
	choices := make([]string, 0, len(nodes)+1)
	seen := map[string]bool{
		"Proxy":      true,
		"Auto":       true,
		"DIRECT":     true,
		"REJECT":     true,
		"PASS":       true,
		"COMPATIBLE": true,
	}
	for index, node := range nodes {
		base, ok := node["name"].(string)
		base = strings.TrimSpace(base)
		if !ok || base == "" {
			base = fmt.Sprintf("Node %d", index+1)
		}
		label := base
		for suffix := 2; seen[label]; suffix++ {
			label = fmt.Sprintf("%s #%d", base, suffix)
		}
		seen[label] = true
		node["name"] = label
		choices = append(choices, label)
	}
	return map[string]any{
		"proxies": nodes,
		"proxy-groups": []map[string]any{
			{"name": group, "type": "select", "proxies": append([]string{"Auto"}, choices...)},
			{"name": "Auto", "type": "url-test", "url": "https://www.gstatic.com/generate_204", "interval": 300, "tolerance": 50, "proxies": choices},
		},
		"rules": []string{"MATCH," + group},
	}, nil
}

func applyStructuredOverrides(profile map[string]any, ov *FlClashOverride) {
	switch ov.Mode {
	case "rule", "global", "direct":
		profile["mode"] = ov.Mode
	}
	if ov.IPv6 != nil {
		profile["ipv6"] = *ov.IPv6
	}
	switch ov.LogLevel {
	case "silent", "error", "warning", "info", "debug":
		profile["log-level"] = ov.LogLevel
	}
	if ov.UnifiedDelay != nil {
		profile["unified-delay"] = *ov.UnifiedDelay
	}
	if ov.TCPConcurrent != nil {
		profile["tcp-concurrent"] = *ov.TCPConcurrent
	}
	switch ov.FindProcessMode {
	case "off", "strict", "always":
		profile["find-process-mode"] = ov.FindProcessMode
	}
	if ov.AllowLan != nil {
		profile["allow-lan"] = *ov.AllowLan
	}
	if ov.MixedPort > 1024 && ov.MixedPort <= 65535 && ov.MixedPort != proxyPort && ov.MixedPort != defaultDNSPort {
		profile["mixed-port"] = ov.MixedPort
	}
	if ov.GeodataMode != nil {
		profile["geodata-mode"] = *ov.GeodataMode
	}
	if ov.DNS != nil {
		dnsMap, ok := profile["dns"].(map[string]any)
		if !ok || dnsMap == nil {
			dnsMap = map[string]any{}
		}
		if ov.DNS.Enable != nil {
			dnsMap["enable"] = *ov.DNS.Enable
		} else if _, exists := dnsMap["enable"]; !exists {
			dnsMap["enable"] = true
		}
		if ov.DNS.IPv6 != nil {
			dnsMap["ipv6"] = *ov.DNS.IPv6
		} else if _, exists := dnsMap["ipv6"]; !exists {
			dnsMap["ipv6"] = true
		}
		dnsMap["listen"] = fmt.Sprintf("127.0.0.1:%d", defaultDNSPort)
		if ov.DNS.RespectRules != nil {
			dnsMap["respect-rules"] = *ov.DNS.RespectRules
		}
		if ov.DNS.EnhancedMode == "fake-ip" || ov.DNS.EnhancedMode == "redir-host" {
			dnsMap["enhanced-mode"] = ov.DNS.EnhancedMode
		} else if _, exists := dnsMap["enhanced-mode"]; !exists {
			dnsMap["enhanced-mode"] = "fake-ip"
		}
		if _, exists := dnsMap["fake-ip-range"]; !exists {
			dnsMap["fake-ip-range"] = "198.18.0.1/16"
		}
		if len(ov.DNS.DefaultNS) > 0 {
			dnsMap["default-nameserver"] = ov.DNS.DefaultNS
		} else if _, exists := dnsMap["default-nameserver"]; !exists {
			dnsMap["default-nameserver"] = []string{"223.5.5.5", "119.29.29.29", "8.8.8.8"}
		}
		if len(ov.DNS.Nameserver) > 0 {
			dnsMap["nameserver"] = ov.DNS.Nameserver
		} else if _, exists := dnsMap["nameserver"]; !exists {
			dnsMap["nameserver"] = []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"}
		}
		if len(ov.DNS.Fallback) > 0 {
			dnsMap["fallback"] = ov.DNS.Fallback
		}
		if len(ov.DNS.FakeIPFilter) > 0 {
			dnsMap["fake-ip-filter"] = ov.DNS.FakeIPFilter
		}
		profile["dns"] = dnsMap
	}
	if ov.Sniffer != nil {
		snifferMap, ok := profile["sniffer"].(map[string]any)
		if !ok || snifferMap == nil {
			snifferMap = map[string]any{}
		}
		if ov.Sniffer.Enable != nil {
			snifferMap["enable"] = *ov.Sniffer.Enable
		} else if _, exists := snifferMap["enable"]; !exists {
			snifferMap["enable"] = true
		}
		if ov.Sniffer.ForceDNSMapping != nil {
			snifferMap["force-dns-mapping"] = *ov.Sniffer.ForceDNSMapping
		} else if _, exists := snifferMap["force-dns-mapping"]; !exists {
			snifferMap["force-dns-mapping"] = true
		}
		if ov.Sniffer.ParsePureIP != nil {
			snifferMap["parse-pure-ip"] = *ov.Sniffer.ParsePureIP
		} else if _, exists := snifferMap["parse-pure-ip"]; !exists {
			snifferMap["parse-pure-ip"] = true
		}
		if ov.Sniffer.SniffHTTP != nil || ov.Sniffer.SniffTLS != nil || ov.Sniffer.SniffQUIC != nil {
			sniffMap, ok := snifferMap["sniff"].(map[string]any)
			if !ok || sniffMap == nil {
				sniffMap = map[string]any{}
			}
			if ov.Sniffer.SniffHTTP != nil {
				if *ov.Sniffer.SniffHTTP {
					sniffMap["HTTP"] = map[string]any{"ports": []any{80, "8080-8880"}, "override-destination": true}
				} else {
					delete(sniffMap, "HTTP")
				}
			}
			if ov.Sniffer.SniffTLS != nil {
				if *ov.Sniffer.SniffTLS {
					sniffMap["TLS"] = map[string]any{"ports": []any{443, 8443}}
				} else {
					delete(sniffMap, "TLS")
				}
			}
			if ov.Sniffer.SniffQUIC != nil {
				if *ov.Sniffer.SniffQUIC {
					sniffMap["QUIC"] = map[string]any{"ports": []any{443, 8443}}
				} else {
					delete(sniffMap, "QUIC")
				}
			}
			snifferMap["sniff"] = sniffMap
		}
		profile["sniffer"] = snifferMap
	}

	// FlClash Rule Override: disabled -> prepend -> existing -> append (keeping MATCH last if possible).
	if len(ov.PrependRules) > 0 || len(ov.AppendRules) > 0 || len(ov.DisabledRules) > 0 {
		disabled := make(map[string]bool, len(ov.DisabledRules))
		for _, r := range ov.DisabledRules {
			disabled[strings.TrimSpace(r)] = true
		}
		existing := extractStringList(profile["rules"])
		var body, matchRules []string
		for _, r := range existing {
			trimmed := strings.TrimSpace(r)
			if trimmed == "" || disabled[trimmed] {
				continue
			}
			if strings.HasPrefix(strings.ToUpper(trimmed), "MATCH,") {
				matchRules = append(matchRules, trimmed)
			} else {
				body = append(body, trimmed)
			}
		}
		merged := make([]string, 0, len(ov.PrependRules)+len(body)+len(ov.AppendRules)+len(matchRules))
		for _, r := range ov.PrependRules {
			if t := strings.TrimSpace(r); t != "" {
				merged = append(merged, t)
			}
		}
		merged = append(merged, body...)
		for _, r := range ov.AppendRules {
			if t := strings.TrimSpace(r); t != "" {
				merged = append(merged, t)
			}
		}
		merged = append(merged, matchRules...)
		profile["rules"] = merged
	}
}

func ensureDefaultDNS(profile map[string]any) {
	if m, ok := profile["dns"].(map[string]any); ok && len(m) > 0 {
		return
	}
	profile["dns"] = map[string]any{
		"enable":             true,
		"ipv6":               true,
		"listen":             fmt.Sprintf("127.0.0.1:%d", defaultDNSPort),
		"enhanced-mode":      "fake-ip",
		"fake-ip-range":      "198.18.0.1/16",
		"default-nameserver": []string{"223.5.5.5", "119.29.29.29", "8.8.8.8"},
		"nameserver":         []string{"https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"},
		"fallback":           []string{"https://1.1.1.1/dns-query", "https://dns.google/dns-query"},
		"fake-ip-filter":     append([]string{"*.lan", "*.local", "+.ntp.org", "+.pool.ntp.org", "time.*.com"}, connectivityFakeIPFilter...),
	}
}

// connectivityFakeIPFilter keeps Android's captive-portal / connectivity probes on real IPs,
// otherwise NetworkMonitor validates against a fake address and shows a Wi-Fi "!" badge.
// Intentionally excludes www.google.com so normal Google browsing keeps fake-ip protection
// against domestic DNS poisoning.
var connectivityFakeIPFilter = []string{
	"connectivitycheck.gstatic.com",
	"connectivitycheck.android.com",
	"clients3.google.com",
	"+.msftconnecttest.com",
	"+.msftncsi.com",
	"captive.apple.com",
	"connect.rom.miui.com",
	"wifi.vivo.com.cn",
	"localhost.ptlogin2.qq.com",
}

// ensureConnectivityFakeIPFilter appends the probe domains to a user supplied fake-ip DNS block.
func ensureConnectivityFakeIPFilter(profile map[string]any) {
	dns, ok := profile["dns"].(map[string]any)
	if !ok || len(dns) == 0 {
		return
	}
	if mode, _ := dns["enhanced-mode"].(string); mode != "fake-ip" {
		return
	}
	var existing []any
	switch cur := dns["fake-ip-filter"].(type) {
	case []any:
		existing = cur
	case []string:
		for _, s := range cur {
			existing = append(existing, s)
		}
	}
	have := map[string]bool{}
	for _, e := range existing {
		if s, ok := e.(string); ok {
			have[s] = true
		}
	}
	for _, d := range connectivityFakeIPFilter {
		if !have[d] {
			existing = append(existing, d)
		}
	}
	dns["fake-ip-filter"] = existing
}

func ensureDefaultSniffer(profile map[string]any) {
	if m, ok := profile["sniffer"].(map[string]any); ok && len(m) > 0 {
		return
	}
	profile["sniffer"] = map[string]any{
		"enable":            true,
		"force-dns-mapping": true,
		"parse-pure-ip":     true,
		"sniff": map[string]any{
			"HTTP": map[string]any{"ports": []any{80, "8080-8880"}, "override-destination": true},
			"TLS":  map[string]any{"ports": []any{443, 8443}},
			"QUIC": map[string]any{"ports": []any{443, 8443}},
		},
	}
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
		return 0, false
	default:
		return 0, false
	}
}

func deepMerge(dst, src map[string]any) {
	for k, v := range src {
		if srcMap, ok := v.(map[string]any); ok {
			if dstMap, ok := dst[k].(map[string]any); ok {
				deepMerge(dstMap, srcMap)
				continue
			}
		}
		dst[k] = v
	}
}

func inspectProfile(raw []byte, subscription bool) ProfileSummary {
	summary := ProfileSummary{
		ProxyProviders: []string{},
		RuleProviders:  []string{},
		Groups:         []string{},
		GroupDetails:   []InspectGroup{},
		Nodes:          []InspectNode{},
	}
	doc, err := parseRawProfile(raw, subscription)
	if err != nil {
		summary.Error = err.Error()
		return summary
	}
	summary.Nodes = extractInspectNodes(doc["proxies"])
	summary.ProxyCount = len(summary.Nodes)
	summary.GroupDetails = extractInspectGroups(doc["proxy-groups"])
	for _, g := range summary.GroupDetails {
		summary.Groups = append(summary.Groups, g.Name)
	}
	summary.GroupCount = len(summary.Groups)
	summary.RuleCount = len(extractStringList(doc["rules"]))
	if pp, ok := doc["proxy-providers"].(map[string]any); ok {
		for k := range pp {
			summary.ProxyProviders = append(summary.ProxyProviders, k)
		}
	}
	if rp, ok := doc["rule-providers"].(map[string]any); ok {
		for k := range rp {
			summary.RuleProviders = append(summary.RuleProviders, k)
		}
	}
	if summary.ProxyCount == 0 && len(summary.ProxyProviders) == 0 {
		summary.Error = "no proxies or proxy-providers found"
		return summary
	}
	summary.Valid = true
	return summary
}

func extractInspectGroups(value any) []InspectGroup {
	var out []InspectGroup
	addItem := func(m map[string]any) {
		name, _ := m["name"].(string)
		if name == "" {
			return
		}
		typ, _ := m["type"].(string)
		if typ == "" {
			typ = "Selector"
		}
		out = append(out, InspectGroup{
			Name: name,
			Type: typ,
			All:  extractStringList(m["proxies"]),
		})
	}
	switch list := value.(type) {
	case []map[string]any:
		for _, item := range list {
			addItem(item)
		}
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				addItem(m)
			}
		}
	}
	return out
}

func extractInspectNodes(value any) []InspectNode {
	var out []InspectNode
	addItem := func(m map[string]any) {
		name, _ := m["name"].(string)
		if name == "" {
			return
		}
		typ, _ := m["type"].(string)
		udp, _ := m["udp"].(bool)
		out = append(out, InspectNode{
			Name: name,
			Type: typ,
			UDP:  udp,
		})
	}
	switch list := value.(type) {
	case []map[string]any:
		for _, item := range list {
			addItem(item)
		}
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				addItem(m)
			}
		}
	}
	return out
}

func extractGroupNames(value any) []string {
	var out []string
	switch list := value.(type) {
	case []map[string]any:
		for _, item := range list {
			if name, ok := item["name"].(string); ok && name != "" {
				out = append(out, name)
			}
		}
	case []any:
		for _, item := range list {
			if m, ok := item.(map[string]any); ok {
				if name, ok := m["name"].(string); ok && name != "" {
					out = append(out, name)
				}
			}
		}
	}
	return out
}

func extractStringList(value any) []string {
	switch list := value.(type) {
	case []string:
		return append([]string(nil), list...)
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func hasProxies(value any) bool {
	switch entries := value.(type) {
	case []map[string]any:
		return len(entries) > 0
	case []any:
		for _, entry := range entries {
			proxy, ok := entry.(map[string]any)
			if !ok || proxy["name"] == nil || proxy["type"] == nil {
				return false
			}
		}
		return len(entries) > 0
	default:
		return false
	}
}

func hasProviders(value any) bool {
	entries, ok := value.(map[string]any)
	return ok && len(entries) > 0
}

func hasRules(value any) bool {
	return len(extractStringList(value)) > 0
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".aurora-profile-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o660); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func loadOverrideFile(path string) (*FlClashOverride, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var ov FlClashOverride
	if err := json.Unmarshal(raw, &ov); err != nil {
		return nil, err
	}
	return &ov, nil
}
