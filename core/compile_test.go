// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestCompileProfileEnforcesTProxyListenersAndOverrides(t *testing.T) {
	raw := []byte(`
tproxy-port: 9999
external-controller: 0.0.0.0:9090
tun:
  enable: true
proxies:
  - name: HK-1
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK-1, DIRECT]
rules:
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,Proxy
`)
	ipv6 := true
	ov := &FlClashOverride{
		Mode:          "rule",
		IPv6:          &ipv6,
		PrependRules:  []string{"DOMAIN,override.test,DIRECT"},
		AppendRules:   []string{"IP-CIDR,10.0.0.0/8,DIRECT"},
		DisabledRules: []string{"DOMAIN-SUFFIX,example.com,Proxy"},
		YamlMerge:     "external-controller: 0.0.0.0:1234\nkeep-alive-idle: 30\n",
	}
	compiled, err := compileProfile(raw, false, ov)
	if err != nil {
		t.Fatalf("compileProfile failed: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(compiled, &doc); err != nil {
		t.Fatalf("unmarshal compiled YAML: %v", err)
	}
	for _, forbidden := range []string{"tun", "tproxy-port", "redir-port", "external-controller"} {
		if _, exists := doc[forbidden]; exists {
			t.Fatalf("forbidden key %q leaked into compiled YAML", forbidden)
		}
	}
	if doc["keep-alive-idle"] != 30 {
		t.Fatalf("yaml_merge did not apply keep-alive-idle=30: got %v", doc["keep-alive-idle"])
	}
	listeners, ok := doc["listeners"].([]any)
	if !ok || len(listeners) != 2 {
		t.Fatalf("expected 2 explicit TPROXY listeners, got %v", doc["listeners"])
	}
	rules := extractStringList(doc["rules"])
	joined := strings.Join(rules, "|")
	if joined != "DOMAIN,override.test,DIRECT|IP-CIDR,10.0.0.0/8,DIRECT|MATCH,Proxy" {
		t.Fatalf("unexpected rules after override: %s", joined)
	}
}

func TestInspectProfileSummary(t *testing.T) {
	raw := []byte(`
proxies:
  - name: JP-1
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [JP-1]
rules:
  - MATCH,Proxy
`)
	summary := inspectProfile(raw, false)
	if !summary.Valid || summary.ProxyCount != 1 || summary.GroupCount != 1 || summary.RuleCount != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestCompileProfilePartialDNSAndSnifferOverrides(t *testing.T) {
	raw := []byte(`
dns:
  enable: true
  listen: 0.0.0.0:53
  nameserver:
    - 1.1.1.1
sniffer:
  enable: true
  sniff:
    TLS:
      ports: [443]
proxies:
  - name: HK-1
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
rules:
  - MATCH,DIRECT
`)
	// Partial JSON override omitting enable/ipv6/etc. must not silently disable DNS or Sniffer.
	var ov FlClashOverride
	if err := json.Unmarshal([]byte(`{"dns":{"respect_rules":true},"sniffer":{"parse_pure_ip":false}}`), &ov); err != nil {
		t.Fatalf("unmarshal override: %v", err)
	}
	compiled, err := compileProfile(raw, false, &ov)
	if err != nil {
		t.Fatalf("compileProfile: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(compiled, &doc); err != nil {
		t.Fatalf("unmarshal YAML: %v", err)
	}
	dnsMap, ok := doc["dns"].(map[string]any)
	if !ok {
		t.Fatalf("expected dns map, got %T", doc["dns"])
	}
	if dnsMap["enable"] != true {
		t.Fatalf("partial DNS override disabled dns: %v", dnsMap["enable"])
	}
	if dnsMap["listen"] != "127.0.0.1:1053" {
		t.Fatalf("expected forced dns.listen=127.0.0.1:1053, got %v", dnsMap["listen"])
	}
	if dnsMap["respect-rules"] != true {
		t.Fatalf("expected respect-rules=true, got %v", dnsMap["respect-rules"])
	}
	if len(extractStringList(dnsMap["proxy-server-nameserver"])) == 0 {
		t.Fatalf("expected proxy-server-nameserver populated when respect-rules=true")
	}
	if ns := extractStringList(dnsMap["nameserver"]); len(ns) != 1 || ns[0] != "1.1.1.1" {
		t.Fatalf("expected existing nameserver preserved on merge, got %v", ns)
	}

	snifferMap, ok := doc["sniffer"].(map[string]any)
	if !ok {
		t.Fatalf("expected sniffer map, got %T", doc["sniffer"])
	}
	if snifferMap["enable"] != true {
		t.Fatalf("partial Sniffer override disabled sniffer: %v", snifferMap["enable"])
	}
	if snifferMap["parse-pure-ip"] != false {
		t.Fatalf("expected parse-pure-ip=false, got %v", snifferMap["parse-pure-ip"])
	}
}

func TestCompileProfileNullDNSAndSnifferAndLockdown(t *testing.T) {
	raw := []byte(`
dns: null
sniffer: null
interface-name: eth0
bind-address: 0.0.0.0
external-controller-pipe: \\.\pipe\test
external-doh-server: /dns-query
ebpf:
  redirect-to-tun: [eth0]
proxies:
  - name: HK-1
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: secret
rules:
  - MATCH,DIRECT
`)
	ov := &FlClashOverride{
		MixedPort: proxyPort, // collides with 17893 -> must be stripped
		YamlMerge: "mixed-port: 1053\ninterface-name: wlan0\nbind-address: '*'\nebpf: {}\n",
	}
	compiled, err := compileProfile(raw, false, ov)
	if err != nil {
		t.Fatalf("compileProfile: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(compiled, &doc); err != nil {
		t.Fatalf("unmarshal YAML: %v", err)
	}
	for _, forbidden := range []string{
		"interface-name", "bind-address", "external-controller-pipe",
		"external-doh-server", "ebpf", "mixed-port",
	} {
		if _, exists := doc[forbidden]; exists {
			t.Fatalf("forbidden/colliding key %q leaked into compiled YAML", forbidden)
		}
	}
	dnsMap, ok := doc["dns"].(map[string]any)
	if !ok || dnsMap["enable"] != true || dnsMap["listen"] != "127.0.0.1:1053" {
		t.Fatalf("expected default DNS when dns: null, got %v", doc["dns"])
	}
	snifferMap, ok := doc["sniffer"].(map[string]any)
	if !ok || snifferMap["enable"] != true {
		t.Fatalf("expected default sniffer when sniffer: null, got %v", doc["sniffer"])
	}
}

func TestConvertSubscriptionDeduplicatesReservedNames(t *testing.T) {
	// Shadowsocks URIs with reserved and colliding names: Proxy, DIRECT, HK, HK #2, HK
	creds := base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret"))
	lines := strings.Join([]string{
		"ss://" + creds + "@1.2.3.4:443#Proxy",
		"ss://" + creds + "@1.2.3.4:444#DIRECT",
		"ss://" + creds + "@1.2.3.4:445#HK",
		"ss://" + creds + "@1.2.3.4:446#HK%20%232",
		"ss://" + creds + "@1.2.3.4:447#HK",
	}, "\n")
	sub := base64.StdEncoding.EncodeToString([]byte(lines))
	doc, err := convertSubscriptionToMap([]byte(sub))
	if err != nil {
		t.Fatalf("convertSubscriptionToMap: %v", err)
	}
	proxies := doc["proxies"].([]map[string]any)
	if len(proxies) != 5 {
		t.Fatalf("expected 5 proxies, got %d", len(proxies))
	}
	seen := map[string]bool{}
	reserved := map[string]bool{"Proxy": true, "Auto": true, "DIRECT": true, "REJECT": true, "PASS": true, "COMPATIBLE": true}
	for _, p := range proxies {
		name := p["name"].(string)
		if reserved[name] {
			t.Fatalf("node kept reserved name %q", name)
		}
		if seen[name] {
			t.Fatalf("duplicate node name %q", name)
		}
		seen[name] = true
	}
}
