// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func testRoutingOptions() routingOptions {
	return routingOptions{CoreUID: 1066, ExemptUIDs: []int{10123}, ApplicationUIDs: []int{10001, 10002, 10003, 10123}, Bypass: []netip.Prefix{netip.MustParsePrefix("10.147.17.0/24"), netip.MustParsePrefix("fd00:1234::/64")}, Table: 19001, Priority: 9001}
}

func decodePlan(t *testing.T, raw string, options routingOptions) routingPlan {
	t.Helper()
	result, err := buildRoutingPlan([]byte(raw), options)
	if err != nil {
		t.Fatal(err)
	}
	var plan routingPlan
	if err := json.Unmarshal(result, &plan); err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestRoutingUIDActionsAndFamilyIsolation(t *testing.T) {
	plan := decodePlan(t, `{"version":1,"mode":"default-direct","rules":[{"uid":10001,"action":"proxy"},{"uid":10002,"action":"direct"},{"uid":10003,"action":"block"}]}`, testRoutingOptions())
	if len(plan.Families) != 2 {
		t.Fatal("both families required")
	}
	for _, family := range plan.Families {
		mark := "-m owner --uid-owner 10001 -p tcp -j MARK --set-xmark " + proxyMark
		if !strings.Contains(family.Mangle, mark) {
			t.Fatal("missing selected UID mark")
		}
		for _, uid := range []string{"10002", "10003", "10123", "1066"} {
			if strings.Contains(family.Mangle, "--uid-owner "+uid+" -p tcp -j MARK") {
				t.Fatal("marked exempt UID", uid)
			}
		}
		if !strings.Contains(family.Filter, "--uid-owner 10003 -j REJECT") || strings.Contains(family.Filter, "--uid-owner 10002") {
			t.Fatal("incorrect blocking policy")
		}
		for _, protocol := range []string{"tcp", "udp"} {
			if !strings.Contains(family.Mangle, "-i lo -m mark --mark "+proxyMark+" -p "+protocol+" -j TPROXY") {
				t.Fatal("TPROXY must require loopback and owned mark")
			}
		}
		if strings.Contains(family.Mangle, "--set-mark ") {
			t.Fatal("must preserve netd fwmark bits")
		}
		if family.Family == 4 {
			if !strings.Contains(family.Mangle, "10.147.17.0/24") || strings.Contains(family.Mangle, "fd00:1234") {
				t.Fatal("IPv4 bypass mismatch")
			}
		} else if !strings.Contains(family.Mangle, "fd00:1234::/64") || strings.Contains(family.Mangle, "10.147.17") {
			t.Fatal("IPv6 bypass mismatch")
		}
		if len(family.SetupRoute) != 2 || family.SetupRoute[0][1] != "route" || family.SetupRoute[1][1] != "rule" {
			t.Fatal("install route before selector")
		}
		if family.RemoveRoute[0][1] != "rule" || family.RemoveRoute[1][1] != "route" {
			t.Fatal("remove selector before route")
		}
		if family.Attach[len(family.Attach)-1][3] != "OUTPUT" || family.Detach[0][3] != "OUTPUT" {
			t.Fatal("activate output last, deactivate output first")
		}
	}
}

func TestDefaultProxyUsesOnlyResolvedApps(t *testing.T) {
	plan := decodePlan(t, `{"version":1,"mode":"default-proxy","rules":[{"uid":10002,"action":"direct"}]}`, testRoutingOptions())
	for _, family := range plan.Families {
		for _, uid := range []string{"10001", "10003"} {
			if !strings.Contains(family.Mangle, "--uid-owner "+uid+" -p tcp -j MARK") {
				t.Fatal("default application not selected", uid)
			}
		}
		for _, uid := range []string{"10002", "10123", "1066"} {
			if strings.Contains(family.Mangle, "--uid-owner "+uid+" -p tcp -j MARK") {
				t.Fatal("default selected exempt UID", uid)
			}
		}
		if strings.Contains(family.Mangle, "--uid-owner 0-") {
			t.Fatal("must not proxy system UIDs")
		}
	}
}

func TestMultiuserUIDIsRetained(t *testing.T) {
	options := testRoutingOptions()
	options.ApplicationUIDs = []int{1010001}
	plan := decodePlan(t, `{"version":1,"mode":"default-proxy","rules":[]}`, options)
	if !strings.Contains(plan.Families[0].Mangle, "--uid-owner 1010001 -p tcp") {
		t.Fatal("lost Android user component")
	}
}

func TestRejectUnsafeRoutingOptions(t *testing.T) {
	raw := []byte(`{"version":1,"mode":"default-direct","rules":[]}`)
	cases := []routingOptions{}
	for _, table := range []int{0, 253, 254, 255} {
		o := testRoutingOptions()
		o.Table = table
		cases = append(cases, o)
	}
	for _, priority := range []int{0, 10000, 13000} {
		o := testRoutingOptions()
		o.Priority = priority
		cases = append(cases, o)
	}
	o := testRoutingOptions()
	o.CoreUID = 0
	cases = append(cases, o)
	o = testRoutingOptions()
	o.ApplicationUIDs = []int{1000}
	cases = append(cases, o)
	o = testRoutingOptions()
	o.ApplicationUIDs = []int{10001, 10001}
	cases = append(cases, o)
	o = testRoutingOptions()
	o.FirewallBlockedUIDs = []int{1000}
	cases = append(cases, o)
	o = testRoutingOptions()
	o.Bypass = []netip.Prefix{{}}
	cases = append(cases, o)
	o = testRoutingOptions()
	o.Bypass = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	cases = append(cases, o)
	o = testRoutingOptions()
	o.Bypass = []netip.Prefix{netip.MustParsePrefix("::/0")}
	cases = append(cases, o)
	o = testRoutingOptions()
	o.DNSPort = 70000
	cases = append(cases, o)
	for _, options := range cases {
		if _, err := buildRoutingPlan(raw, options); err == nil {
			t.Fatal("accepted invalid options", options)
		}
	}
}

func TestRejectCoreLoopsSystemAndUnknownPolicies(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"mode":"default-direct","rules":[{"uid":1066,"action":"proxy"}]}`,
		`{"version":1,"mode":"default-direct","rules":[{"uid":10123,"action":"block"}]}`,
		`{"version":1,"mode":"default-direct","rules":[{"uid":1000,"action":"proxy"}]}`,
		`{"version":1,"mode":"default-direct","rules":[{"uid":99001,"action":"proxy"}]}`,
		`{"version":1,"mode":"default-direct","rulez":[]}`,
		`{"version":1,"mode":"default-direct","rules":[{"uid":10001,"action":"proxxy"}]}`,
	} {
		if _, err := buildRoutingPlan([]byte(raw), testRoutingOptions()); err == nil {
			t.Fatal("accepted unsafe policy")
		}
	}
	o := testRoutingOptions()
	o.ApplicationUIDs = nil
	if _, err := buildRoutingPlan([]byte(`{"version":1,"mode":"default-proxy","rules":[]}`), o); err == nil {
		t.Fatal("default proxy without package resolution")
	}
}

func TestLabelsNeverEnterNetfilter(t *testing.T) {
	plan := decodePlan(t, `{"version":1,"mode":"default-direct","rules":[{"uid":10001,"action":"proxy","label":"app; touch /tmp/owned"}]}`, testRoutingOptions())
	result, _ := json.Marshal(plan)
	if strings.Contains(string(result), "touch") || strings.Contains(string(result), "owned") {
		t.Fatal("policy labels must not enter networking commands")
	}
}

func TestDNSInterceptionBypassesAndConnmark(t *testing.T) {
	plan := decodePlan(t, `{"version":1,"mode":"default-direct","rules":[{"uid":10001,"action":"proxy"},{"uid":10003,"action":"block"}]}`, testRoutingOptions())
	for _, family := range plan.Families {
		for _, want := range []string{
			"-A aurora_proxy_out -o aurorazt+ -j RETURN",
			"-A aurora_proxy_out -m mark --mark 0x20000/0x20000 -j RETURN",
			"-A aurora_proxy_out -o lo -j RETURN",
			"-A aurora_proxy_out -p tcp -m connmark --mark 0x10000000/0x10000000 -j CONNMARK --restore-mark --nfmask 0x10000000 --ctmask 0x10000000",
			"-A aurora_proxy_out -p tcp -m mark --mark 0x10000000/0x10000000 -j CONNMARK --save-mark --nfmask 0x10000000 --ctmask 0x10000000",
		} {
			if !strings.Contains(family.Mangle, want) {
				t.Fatalf("IPv%d mangle missing %q", family.Family, want)
			}
		}
		if strings.Contains(family.Mangle, "addrtype") || strings.Contains(family.Nat, "addrtype") {
			t.Fatalf("IPv%d plan must not rely on xt_addrtype (absent in GKI kernels)", family.Family)
		}
		if family.Family == 4 {
			if !strings.Contains(family.Mangle, "-A aurora_proxy_out -d 255.255.255.255/32 -j RETURN") {
				t.Fatal("IPv4 mangle missing 255.255.255.255/32 broadcast bypass")
			}
			for _, want := range []string{
				"-A aurora_proxy_out -p udp --dport 53 -j RETURN",
				"-A aurora_proxy_out -p tcp --dport 53 -j RETURN",
				"-A aurora_proxy_in -i lo -d 127.0.0.1/32 -p udp --dport 1053 -j RETURN",
				"-A aurora_proxy_in -i lo -d 127.0.0.1/32 -p tcp --dport 1053 -j RETURN",
			} {
				if !strings.Contains(family.Mangle, want) {
					t.Fatalf("IPv4 mangle missing DNS double-hijack guard %q", want)
				}
			}
		} else if family.Nat != "" {
			t.Fatal("IPv6 plan must not emit *nat (CONFIG_IP6_NF_NAT is not set in GKI kernels)")
		}
		for _, want := range []string{
			"-A aurora_proxy_block -o lo -j RETURN",
			"-A aurora_proxy_block -m owner --uid-owner 1066 -j RETURN",
			"-A aurora_proxy_block -p tcp --dport 853 -j REJECT",
		} {
			if !strings.Contains(family.Filter, want) {
				t.Fatalf("IPv%d filter missing %q", family.Family, want)
			}
		}
		if family.Family == 4 {
			for _, want := range []string{
				"-A aurora_proxy_dns -m owner --uid-owner 1066 -j RETURN",
				"-A aurora_proxy_dns -o lo -j RETURN",
				"-A aurora_proxy_dns -o aurorazt+ -j RETURN",
				"-A aurora_proxy_dns -d 127.0.0.0/8 -j RETURN",
				"-A aurora_proxy_dns -m owner --uid-owner 10003 -j RETURN",
				"-A aurora_proxy_dns -p udp --dport 53 -j REDIRECT --to-ports 1053",
				"-A aurora_proxy_dns -p tcp --dport 53 -j REDIRECT --to-ports 1053",
			} {
				if !strings.Contains(family.Nat, want) {
					t.Fatalf("IPv4 nat missing %q", want)
				}
			}
		}
		// Ensure every emitted rule parses cleanly through canonicalRule.
		for _, payload := range []string{family.Mangle, family.Filter, family.Nat} {
			for _, line := range strings.Split(payload, "\n") {
				if strings.HasPrefix(line, "-A ") {
					if _, err := canonicalRule(line); err != nil {
						t.Fatalf("canonicalRule failed for %q: %v", line, err)
					}
				}
			}
		}
	}

	// Verify custom DNSPort and opt-out (-1).
	custom := testRoutingOptions()
	custom.DNSPort = 5354
	customPlan := decodePlan(t, `{"version":1,"mode":"default-direct","rules":[]}`, custom)
	if !strings.Contains(customPlan.Families[0].Nat, "--to-ports 5354") {
		t.Fatal("custom DNSPort not applied")
	}
	if !strings.Contains(customPlan.Families[0].Mangle, "-A aurora_proxy_in -i lo -d 127.0.0.1/32 -p udp --dport 5354 -j RETURN") {
		t.Fatal("custom DNSPort guard not applied in aurora_proxy_in")
	}
	disabled := testRoutingOptions()
	disabled.DNSPort = -1
	disabledPlan := decodePlan(t, `{"version":1,"mode":"default-direct","rules":[]}`, disabled)
	if disabledPlan.Families[0].Nat != "" || strings.Contains(disabledPlan.Families[0].Filter, "--dport 853") {
		t.Fatal("DNSPort=-1 should disable DNS takeover and DoT reject")
	}
	if strings.Contains(disabledPlan.Families[0].Mangle, "--dport 53") || strings.Contains(disabledPlan.Families[0].Mangle, "--dport 1053") {
		t.Fatal("DNSPort=-1 should not emit DNS port bypass rules")
	}
}

func TestSharedUIDDeduplication(t *testing.T) {
	// Identical shared-UID rules are deduplicated cleanly.
	raw := []byte(`{"version":1,"mode":"default-direct","rules":[{"uid":10001,"action":"proxy","label":"pkg.a"},{"uid":10001,"action":"proxy","label":"pkg.b"}]}`)
	normalized, err := normalize(raw)
	if err != nil {
		t.Fatalf("expected shared UID dedup to succeed: %v", err)
	}
	var p policy
	if err := json.Unmarshal(normalized, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || p.Rules[0].UID != 10001 || p.Rules[0].Action != "proxy" {
		t.Fatalf("unexpected deduped rules: %+v", p.Rules)
	}
	// Conflicting actions for the same UID must still be rejected.
	conflict := []byte(`{"version":1,"mode":"default-direct","rules":[{"uid":10001,"action":"proxy"},{"uid":10001,"action":"block"}]}`)
	if _, err := normalize(conflict); err == nil {
		t.Fatal("conflicting actions for duplicate UID should be rejected")
	}
}

func TestFakeIPTrafficAlwaysReachesCore(t *testing.T) {
	raw := `{"version":1,"mode":"default-direct","rules":[{"uid":10002,"action":"direct"}]}`
	plan := decodePlan(t, raw, testRoutingOptions())
	for _, family := range plan.Families {
		has := strings.Contains(family.Mangle, "-d 198.18.0.0/15 -p tcp -j MARK --set-xmark "+proxyMark)
		if family.Family == 4 && !has {
			t.Fatal("IPv4 fake-ip range must be marked for the core")
		}
		if family.Family == 6 && has {
			t.Fatal("IPv6 plan must not carry the IPv4 fake-ip rule")
		}
		if family.Family == 4 {
			coreIdx := strings.Index(family.Mangle, "--uid-owner 1066 -j RETURN")
			fakeIdx := strings.Index(family.Mangle, "198.18.0.0/15")
			exemptIdx := strings.Index(family.Mangle, "--uid-owner 10123 -j RETURN")
			directIdx := strings.Index(family.Mangle, "--uid-owner 10002 -j RETURN")
			if coreIdx < 0 || fakeIdx < 0 || exemptIdx < 0 || directIdx < 0 {
				t.Fatal("missing expected core/fake-ip/exempt/direct rules")
			}
			// CoreUID must precede fake-ip (prevent loops); exempt apps and direct apps must follow fake-ip.
			if !(coreIdx < fakeIdx && fakeIdx < exemptIdx && exemptIdx < directIdx) {
				t.Fatalf("unexpected rule order: core=%d fake=%d exempt=%d direct=%d", coreIdx, fakeIdx, exemptIdx, directIdx)
			}
			if !strings.Contains(family.Mangle, "-A aurora_proxy_out -d 198.18.0.0/15 -p tcp -j CONNMARK --save-mark --nfmask 0x10000000 --ctmask 0x10000000") {
				t.Fatal("fake-ip TCP rule must save CONNMARK before returning")
			}
		}
	}
	opts := testRoutingOptions()
	opts.DNSPort = -1
	for _, family := range decodePlan(t, raw, opts).Families {
		if strings.Contains(family.Mangle, "198.18.0.0/15") || family.Nat != "" {
			t.Fatal("core DNS disabled: no fake-ip mark and no DNS redirect expected")
		}
	}
}

func TestFirewallBlockedUIDsCannotBypassViaProxyOrFakeIP(t *testing.T) {
	opts := testRoutingOptions()
	// 10001 is explicitly set to "proxy" in policy, 10003 is default-proxied, and 10123 is exempt.
	opts.FirewallBlockedUIDs = []int{10001, 10003, 10123}
	plan := decodePlan(t, `{"version":1,"mode":"default-proxy","rules":[{"uid":10001,"action":"proxy"}]}`, opts)
	for _, family := range plan.Families {
		for _, blocked := range []string{"10001", "10003"} {
			if strings.Contains(family.Mangle, "--uid-owner "+blocked+" -p tcp -j MARK") {
				t.Fatalf("IPv%d firewall-blocked UID %s must never be marked for TPROXY", family.Family, blocked)
			}
			if !strings.Contains(family.Filter, "-A aurora_proxy_block -m owner --uid-owner "+blocked+" -j REJECT") {
				t.Fatalf("IPv%d filter missing REJECT for firewall-blocked UID %s", family.Family, blocked)
			}
			if family.Family == 4 {
				blkIdx := strings.Index(family.Mangle, "--uid-owner "+blocked+" -j RETURN")
				fakeIdx := strings.Index(family.Mangle, "198.18.0.0/15")
				if blkIdx < 0 || fakeIdx < 0 || blkIdx > fakeIdx {
					t.Fatalf("firewall-blocked UID %s must RETURN before Fake-IP marking (blk=%d fake=%d)", blocked, blkIdx, fakeIdx)
				}
				if !strings.Contains(family.Nat, "-A aurora_proxy_dns -m owner --uid-owner "+blocked+" -j RETURN") {
					t.Fatalf("nat DNS must bypass firewall-blocked UID %s", blocked)
				}
			}
		}
		// Exempt UID 10123 must never be rejected even if passed in FirewallBlockedUIDs.
		if strings.Contains(family.Filter, "--uid-owner 10123 -j REJECT") {
			t.Fatal("exempt UID 10123 must not be blocked in filter")
		}
	}
}
