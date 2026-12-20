// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// netd owns the lower 21 bits, bits 29-30 are vendor and bit 31 is wakeup.
// Bit 28 must be reserved by the ROM network integration before applying a plan.
const proxyMark = "0x10000000/0x10000000"
const proxyMarkMask = "0x10000000"
const clearProxyMark = "0x0/0x10000000"
const outputChain = "aurora_proxy_out"
const inputChain = "aurora_proxy_in"
const filterChain = "aurora_proxy_block"
const dnsChain = "aurora_proxy_dns"

type routingOptions struct {
	CoreUID             int            `json:"core_uid"`
	ExemptUIDs          []int          `json:"exempt_uids"`
	ApplicationUIDs     []int          `json:"application_uids"`
	FirewallBlockedUIDs []int          `json:"firewall_blocked_uids,omitempty"`
	Bypass              []netip.Prefix `json:"bypass_networks"`
	Table               int            `json:"route_table"`
	Priority            int            `json:"rule_priority"`
	DNSPort             int            `json:"dns_port,omitempty"`
	CoreAlive           func() error   `json:"-"`
}

type routingFamily struct {
	Family int `json:"family"`
	// Each payload goes to the netd-owned restore controller, with --noflush.
	Mangle string `json:"mangle"`
	Filter string `json:"filter"`
	Nat    string `json:"nat,omitempty"`
	// Attach only after route, listening sockets and all chains are ready.
	Attach       [][]string `json:"attach"`
	Detach       [][]string `json:"detach"`
	SetupRoute   [][]string `json:"setup_route"`
	RemoveRoute  [][]string `json:"remove_route"`
	DeleteChains [][]string `json:"delete_chains"`
}

type routingPlan struct {
	Version  int             `json:"version"`
	Mark     string          `json:"mark"`
	Families []routingFamily `json:"families"`
}

// buildRoutingPlan is pure: generating a plan never changes this host's network.
// The privileged integration must allocate Table/Priority, reserve proxyMark in
// netd, and reject conflicting VPN/lockdown sessions before applying it.
func buildRoutingPlan(raw []byte, options routingOptions) ([]byte, error) {
	normalized, err := normalize(raw)
	if err != nil {
		return nil, err
	}
	var selected policy
	if err := json.Unmarshal(normalized, &selected); err != nil {
		return nil, err
	}
	if options.CoreUID < 1 || options.CoreUID > 1<<31-1 {
		return nil, errors.New("a dedicated proxy core UID is required")
	}
	// IDs are supplied by the network owner, never taken from imported Clash data.
	if options.Table < 1 || options.Table > 1<<31-1 || options.Table == 253 || options.Table == 254 || options.Table == 255 {
		return nil, errors.New("a private route table allocation is required")
	}
	// Local table must run first, our loopback route must precede VPN override rules.
	if options.Priority < 1 || options.Priority >= 10000 {
		return nil, errors.New("proxy route priority must be between 1 and 9999")
	}
	dnsPort := options.DNSPort
	if dnsPort == 0 {
		dnsPort = DefaultDNSPort
	}
	if dnsPort < -1 || dnsPort > 65535 {
		return nil, errors.New("invalid DNS port")
	}
	exempt := map[int]bool{options.CoreUID: true}
	for _, uid := range options.ExemptUIDs {
		if uid < 0 || uid > 1<<31-1 {
			return nil, errors.New("invalid exempt UID")
		}
		exempt[uid] = true
	}
	applicationUIDs := make(map[int]bool, len(options.ApplicationUIDs))
	if len(options.ApplicationUIDs) > 4096 {
		return nil, errors.New("too many application UIDs")
	}
	for _, uid := range options.ApplicationUIDs {
		appID := uid % 100000
		if uid < 0 || uid > 1<<31-1 || appID < 10000 || appID > 19999 {
			return nil, errors.New("invalid resolved application UID")
		}
		if applicationUIDs[uid] {
			return nil, errors.New("duplicate resolved application UID")
		}
		applicationUIDs[uid] = true
	}
	if len(options.FirewallBlockedUIDs) > 4096 {
		return nil, errors.New("too many firewall blocked UIDs")
	}
	blockedSet := make(map[int]bool, len(options.FirewallBlockedUIDs))
	for _, uid := range options.FirewallBlockedUIDs {
		appID := uid % 100000
		if uid < 0 || uid > 1<<31-1 || appID < 10000 || appID > 19999 {
			return nil, errors.New("invalid firewall blocked UID")
		}
		if !exempt[uid] {
			blockedSet[uid] = true
		}
	}
	if selected.Mode == "default-proxy" && len(applicationUIDs) == 0 {
		return nil, errors.New("default-proxy requires the current installed application UID list")
	}
	explicit := make(map[int]bool, len(selected.Rules))
	for _, entry := range selected.Rules {
		// Android app IDs occupy 10000..19999. Exclude isolated, SDK sandbox and
		// system UIDs rather than letting a stale package mapping proxy the system.
		explicit[entry.UID] = true
		appID := entry.UID % 100000
		if appID < 10000 || appID > 19999 {
			return nil, errors.New("routing rules require application UIDs")
		}
		if exempt[entry.UID] && entry.Action != "direct" {
			return nil, errors.New("core and interconnect UIDs cannot be proxied or blocked")
		}
		if entry.Action == "block" {
			blockedSet[entry.UID] = true
		}
	}
	var allBlockedUIDs []int
	for uid := range blockedSet {
		allBlockedUIDs = append(allBlockedUIDs, uid)
	}
	sort.Ints(allBlockedUIDs)

	var appExemptionUIDs []int
	for uid := range exempt {
		if uid != options.CoreUID {
			appExemptionUIDs = append(appExemptionUIDs, uid)
		}
	}
	sort.Ints(appExemptionUIDs)
	plan := routingPlan{Version: 1, Mark: proxyMark}
	for _, family := range []int{4, 6} {
		var mangle, filter, nat strings.Builder
		fmt.Fprintf(&mangle, "*mangle\n:%s - [0:0]\n:%s - [0:0]\n-F %s\n-F %s\n", outputChain, inputChain, outputChain, inputChain)
		// Preserve all Android and vendor bits. Clear only the bit owned by this feature.
		fmt.Fprintf(&mangle, "-A %s -j MARK --set-xmark %s\n", outputChain, clearProxyMark)
		// CoreUID must return unconditionally first to prevent any routing loop.
		fmt.Fprintf(&mangle, "-A %s -m owner --uid-owner %d -j RETURN\n", outputChain, options.CoreUID)
		// Bypass ZeroTier overlay interfaces so overlay traffic never loops into TPROXY.
		fmt.Fprintf(&mangle, "-A %s -o aurorazt+ -j RETURN\n", outputChain)
		// Honour explicitly bound sockets (explicitlySelected) and VPN-protected sockets (protectedFromVpn).
		fmt.Fprintf(&mangle, "-A %s -m mark --mark 0x10000/0x10000 -j RETURN\n", outputChain)
		fmt.Fprintf(&mangle, "-A %s -m mark --mark 0x20000/0x20000 -j RETURN\n", outputChain)
		// Bypass loopback traffic before UID marking (xt_addrtype is not built into GKI kernels).
		fmt.Fprintf(&mangle, "-A %s -o lo -j RETURN\n", outputChain)
		if dnsPort > 0 && family == 4 {
			// Port 53 is redirected to Mihomo DNS in nat OUTPUT; never also mark it for TPROXY.
			fmt.Fprintf(&mangle, "-A %s -p udp --dport 53 -j RETURN\n", outputChain)
			fmt.Fprintf(&mangle, "-A %s -p tcp --dport 53 -j RETURN\n", outputChain)
		}
		// UIDs blocked by VoltageOS system firewall (POLICY_REJECT_ALL) or per-app block rules
		// must never acquire proxyMark or enter TPROXY (even for cached Fake-IP destinations).
		for _, uid := range allBlockedUIDs {
			fmt.Fprintf(&mangle, "-A %s -m owner --uid-owner %d -j RETURN\n", outputChain, uid)
		}
		prefixes := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"}
		if family == 6 {
			prefixes = []string{"::/128", "::1/128", "fe80::/10", "ff00::/8"}
		}
		for _, prefix := range options.Bypass {
			if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Bits() == 0 {
				return nil, errors.New("invalid bypass network")
			}
			if prefix.Addr().Is4() == (family == 4) {
				prefixes = append(prefixes, prefix.Masked().String())
			}
		}
		sort.Strings(prefixes)
		for _, prefix := range prefixes {
			fmt.Fprintf(&mangle, "-A %s -d %s -j RETURN\n", outputChain, prefix)
		}
		// Restore connmark for established/closing TCP sockets (including TIME_WAIT/RST
		// orphan packets where xt_owner has no socket) so they stay on the TPROXY path.
		fmt.Fprintf(&mangle, "-A %s -p tcp -m connmark --mark %s -j CONNMARK --restore-mark --nfmask %s --ctmask %s\n", outputChain, proxyMark, proxyMarkMask, proxyMarkMask)
		fmt.Fprintf(&mangle, "-A %s -p tcp -m mark --mark %s -j RETURN\n", outputChain, proxyMark)
		// Fake-IP addresses only mean something to the core. Any non-core process (including
		// exempt apps like AuroraProxy, direct apps, and system services) that resolved one
		// through the redirected DNS must reach the core so the real destination is restored,
		// otherwise the packets leave on the wire and black-hole.
		if dnsPort > 0 && family == 4 {
			addFakeIPMark(&mangle)
		}
		// Exempt apps (AuroraProxy, Interconnect, KDE Connect) stay direct for all real IPs.
		for _, uid := range appExemptionUIDs {
			fmt.Fprintf(&mangle, "-A %s -m owner --uid-owner %d -j RETURN\n", outputChain, uid)
		}
		// Per-app exclusions are terminal; blocked UIDs already returned above.
		for _, entry := range selected.Rules {
			if blockedSet[entry.UID] {
				continue
			}
			switch entry.Action {
			case "direct":
				fmt.Fprintf(&mangle, "-A %s -m owner --uid-owner %d -j RETURN\n", outputChain, entry.UID)
			case "proxy":
				addUIDMark(&mangle, entry.UID)
			}
		}
		if selected.Mode == "default-proxy" {
			var defaults []int
			for uid := range applicationUIDs {
				if !explicit[uid] && !exempt[uid] && !blockedSet[uid] {
					defaults = append(defaults, uid)
				}
			}
			sort.Ints(defaults)
			for _, uid := range defaults {
				addUIDMark(&mangle, uid)
			}
		}
		// Persist the proxy mark bit into conntrack for marked TCP flows.
		fmt.Fprintf(&mangle, "-A %s -p tcp -m mark --mark %s -j CONNMARK --save-mark --nfmask %s --ctmask %s\n", outputChain, proxyMark, proxyMarkMask, proxyMarkMask)

		loopback := "127.0.0.1"
		route := "0.0.0.0/0"
		if family == 6 {
			loopback = "::1"
			route = "::/0"
		}
		if dnsPort > 0 && family == 4 {
			// Defense-in-depth: never TPROXY packets already redirected to loopback Mihomo DNS.
			for _, protocol := range []string{"tcp", "udp"} {
				fmt.Fprintf(&mangle, "-A %s -i lo -d 127.0.0.1/32 -p %s --dport %d -j RETURN\n", inputChain, protocol, dnsPort)
			}
		}
		for _, protocol := range []string{"tcp", "udp"} {
			fmt.Fprintf(&mangle, "-A %s -i lo -m mark --mark %s -p %s -j TPROXY --on-ip %s --on-port 17893 --tproxy-mark %s\n", inputChain, proxyMark, protocol, loopback, proxyMark)
		}
		mangle.WriteString("COMMIT\n")
		fmt.Fprintf(&filter, "*filter\n:%s - [0:0]\n-F %s\n", filterChain, filterChain)
		fmt.Fprintf(&filter, "-A %s -o lo -j RETURN\n", filterChain)
		if dnsPort > 0 {
			// Allow the proxy core's own upstream DoT traffic, and reject non-core DoT (853)
			// so Android netd falls back cleanly to port 53 -> aurora_proxy_dns -> Mihomo DNS.
			fmt.Fprintf(&filter, "-A %s -m owner --uid-owner %d -j RETURN\n", filterChain, options.CoreUID)
			fmt.Fprintf(&filter, "-A %s -p tcp --dport 853 -j REJECT\n", filterChain)
		}
		for _, uid := range allBlockedUIDs {
			fmt.Fprintf(&filter, "-A %s -m owner --uid-owner %d -j REJECT\n", filterChain, uid)
		}
		filter.WriteString("COMMIT\n")

		attach := [][]string{
			{"-t", "filter", "-I", "OUTPUT", "1", "-j", filterChain},
			{"-t", "mangle", "-I", "PREROUTING", "1", "-j", inputChain},
		}
		detach := [][]string{
			{"-t", "mangle", "-D", "OUTPUT", "-j", outputChain},
		}
		deleteChains := [][]string{
			{"-t", "mangle", "-F", outputChain},
			{"-t", "mangle", "-F", inputChain},
			{"-t", "filter", "-F", filterChain},
			{"-t", "mangle", "-X", outputChain},
			{"-t", "mangle", "-X", inputChain},
			{"-t", "filter", "-X", filterChain},
		}
		if dnsPort > 0 && family == 4 {
			fmt.Fprintf(&nat, "*nat\n:%s - [0:0]\n-F %s\n", dnsChain, dnsChain)
			fmt.Fprintf(&nat, "-A %s -m owner --uid-owner %d -j RETURN\n", dnsChain, options.CoreUID)
			fmt.Fprintf(&nat, "-A %s -o lo -j RETURN\n", dnsChain)
			fmt.Fprintf(&nat, "-A %s -o aurorazt+ -j RETURN\n", dnsChain)
			fmt.Fprintf(&nat, "-A %s -d 127.0.0.0/8 -j RETURN\n", dnsChain)
			for _, uid := range allBlockedUIDs {
				fmt.Fprintf(&nat, "-A %s -m owner --uid-owner %d -j RETURN\n", dnsChain, uid)
			}
			fmt.Fprintf(&nat, "-A %s -p udp --dport 53 -j REDIRECT --to-ports %d\n", dnsChain, dnsPort)
			fmt.Fprintf(&nat, "-A %s -p tcp --dport 53 -j REDIRECT --to-ports %d\n", dnsChain, dnsPort)
			nat.WriteString("COMMIT\n")
			attach = append(attach, []string{"-t", "nat", "-I", "OUTPUT", "1", "-j", dnsChain})
			detach = append(detach, []string{"-t", "nat", "-D", "OUTPUT", "-j", dnsChain})
			deleteChains = append(deleteChains,
				[]string{"-t", "nat", "-F", dnsChain},
				[]string{"-t", "nat", "-X", dnsChain},
			)
		}
		attach = append(attach, []string{"-t", "mangle", "-I", "OUTPUT", "1", "-j", outputChain})
		detach = append(detach,
			[]string{"-t", "mangle", "-D", "PREROUTING", "-j", inputChain},
			[]string{"-t", "filter", "-D", "OUTPUT", "-j", filterChain},
		)

		familyFlag := "-" + strconv.Itoa(family)
		table := strconv.Itoa(options.Table)
		priority := strconv.Itoa(options.Priority)
		rule := []string{familyFlag, "rule", "add", "priority", priority, "fwmark", proxyMark, "lookup", table}
		ruleDelete := append([]string(nil), rule...)
		ruleDelete[2] = "del"
		routeAdd := []string{familyFlag, "route", "add", "local", route, "dev", "lo", "table", table}
		routeDelete := append([]string(nil), routeAdd...)
		routeDelete[2] = "del"
		plan.Families = append(plan.Families, routingFamily{
			Family: family, Mangle: mangle.String(), Filter: filter.String(), Nat: nat.String(),
			Attach:       attach,
			Detach:       detach,
			SetupRoute:   [][]string{routeAdd, rule},
			RemoveRoute:  [][]string{ruleDelete, routeDelete},
			DeleteChains: deleteChains,
		})
	}
	return json.Marshal(plan)
}

// fakeIPRange matches the 198.18.0.0/15 benchmark block that Mihomo hands out in fake-ip mode.
const fakeIPRange = "198.18.0.0/15"

func addFakeIPMark(output *strings.Builder) {
	fmt.Fprintf(output, "-A %s -d %s -p tcp -j MARK --set-xmark %s\n", outputChain, fakeIPRange, proxyMark)
	fmt.Fprintf(output, "-A %s -d %s -p tcp -j CONNMARK --save-mark --nfmask %s --ctmask %s\n", outputChain, fakeIPRange, proxyMarkMask, proxyMarkMask)
	fmt.Fprintf(output, "-A %s -d %s -p tcp -j RETURN\n", outputChain, fakeIPRange)
	fmt.Fprintf(output, "-A %s -d %s -p udp -j MARK --set-xmark %s\n", outputChain, fakeIPRange, proxyMark)
	fmt.Fprintf(output, "-A %s -d %s -p udp -j RETURN\n", outputChain, fakeIPRange)
}

func addUIDMark(output *strings.Builder, uid int) {
	for _, protocol := range []string{"tcp", "udp"} {
		fmt.Fprintf(output, "-A %s -m owner --uid-owner %d -p %s -j MARK --set-xmark %s\n", outputChain, uid, protocol, proxyMark)
	}
}
