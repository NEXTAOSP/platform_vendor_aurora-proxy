// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// This worker uses Android's fixed system executables. It is not a root shell and is
// not enabled unless the ROM installs the matching netd reservation descriptor.
type androidCommands interface {
	Run(context.Context, string, []string, string) ([]byte, error)
}
type systemCommands struct{}
type boundedOutput struct{ bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 2*1024*1024 {
		return 0, errors.New("network response exceeds limit")
	}
	return b.Buffer.Write(p)
}
type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if remaining := c.limit - c.buf.Len(); remaining > 0 {
		if len(p) <= remaining {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:remaining])
		}
	}
	return len(p), nil
}

type commandError struct {
	err    error
	stderr string
}

func (e *commandError) Error() string {
	if e.stderr != "" {
		return e.err.Error() + ": " + e.stderr
	}
	return e.err.Error()
}

func (e *commandError) Unwrap() error { return e.err }

var errCoreDead = errors.New("proxy core is not alive")

func (systemCommands) Run(ctx context.Context, program string, args []string, input string) ([]byte, error) {
	switch program {
	case "/system/bin/ip", "/system/bin/iptables", "/system/bin/ip6tables", "/system/bin/iptables-restore", "/system/bin/ip6tables-restore":
	default:
		return nil, errors.New("untrusted network executable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, program, args...)
	command.Env = []string{"PATH=/system/bin", "ANDROID_ROOT=/system", "ANDROID_DATA=/data"}
	command.Stdin = strings.NewReader(input)
	stderr := &cappedBuffer{limit: 4096}
	command.Stderr = stderr
	output := &boundedOutput{}
	command.Stdout = output
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	command.WaitDelay = 500 * time.Millisecond
	err := command.Run()
	if err != nil {
		return output.Bytes(), &commandError{err: err, stderr: strings.TrimSpace(stderr.buf.String())}
	}
	return output.Bytes(), nil
}

type imageReservation struct {
	Version     int    `json:"version"`
	Mark        string `json:"mark"`
	TableMin    int    `json:"table_min"`
	TableMax    int    `json:"table_max"`
	PriorityMin int    `json:"priority_min"`
	PriorityMax int    `json:"priority_max"`
}

type androidKernel struct {
	commands       androidCommands
	corePID        int
	coreStart      string
	coreExecutable string
	reservation    string
	// readyFile/readySession carry the per-start token that the core writes after it has
	// bound its inbounds. It is the fallback liveness/readiness proof on builds whose
	// SELinux policy still denies reading /proc/self/net/{tcp,udp}.
	readyFile    string
	readySession string
	coreAlive    func() error
	ruleDump     func(context.Context, int) ([]liveRule, error)
}

func newAndroidKernel(corePID int) (*androidKernel, error) {
	return newAndroidKernelWithCore(corePID, DefaultCoreExecutable)
}

func newAndroidKernelWithCore(corePID int, coreExecutable string) (*androidKernel, error) {
	if os.Geteuid() != 0 || corePID < 0 || corePID == 1 || runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
		return nil, errors.New("system routing owner and valid core PID required")
	}
	if coreExecutable == "" {
		coreExecutable = DefaultCoreExecutable
	}
	start := ""
	if corePID != 0 {
		// Android mounts /proc with hidepid=invisible, so this daemon (uid 0 without
		// CAP_SYS_PTRACE or the readproc group) cannot see the dedicated-UID core's
		// /proc/<pid> entries. Process identity then falls back to the UID-owned
		// loopback listeners verified by coreHealthy; liveness is not probed here with
		// kill(pid, 0) because that also needs CAP_KILL against a different UID.
		if observed, err := processStart(corePID); err == nil {
			start = observed
		}
	}
	return &androidKernel{
		commands:       systemCommands{},
		corePID:        corePID,
		coreStart:      start,
		coreExecutable: coreExecutable,
		reservation:    "/system_ext/etc/aurora-proxy/reservation.json",
	}, nil
}

func (k *androidKernel) reservationDescriptor() (imageReservation, error) {
	var reservation imageReservation
	info, err := os.Lstat(k.reservation)
	if err != nil {
		return reservation, errors.New("ROM proxy reservation is not installed")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Size() > 4096 {
		return reservation, errors.New("untrusted ROM proxy reservation")
	}
	raw, err := os.ReadFile(k.reservation)
	if err != nil {
		return reservation, err
	}
	if err := decodeStrict(raw, &reservation); err != nil {
		return reservation, err
	}
	if reservation.Version != 1 || reservation.Mark != proxyMark || reservation.TableMin != 900 ||
		reservation.TableMax != 931 || reservation.PriorityMin != 9000 || reservation.PriorityMax != 9031 {
		return reservation, errors.New("ROM reservation does not match the supported netd resource pool")
	}
	return reservation, nil
}

func (k *androidKernel) reserved(options routingOptions) error {
	reservation, err := k.reservationDescriptor()
	if err != nil {
		return err
	}
	if options.Table < reservation.TableMin || options.Table > reservation.TableMax ||
		options.Priority < reservation.PriorityMin || options.Priority > reservation.PriorityMax {
		return errors.New("runtime resources do not match the ROM reservation")
	}
	return nil
}

// Allocate chooses unused table/priority IDs in both families. Claim repeats the vacancy
// checks while holding the routing worker's process lock before any mutating operation.
func (k *androidKernel) Allocate(ctx context.Context, base routingOptions) (routingOptions, error) {
	reservation, err := k.reservationDescriptor()
	if err != nil {
		return base, err
	}
	tables := map[int]bool{}
	priorities := map[int]bool{}
	for _, family := range []int{4, 6} {
		rules, err := k.rules(ctx, family)
		if err != nil {
			return base, err
		}
		if err := noVPN(rules); err != nil {
			return base, err
		}
		for _, rule := range rules {
			if (rule.mark & (1 << 28)) != 0 {
				return base, errors.New("proxy mark already selected by a kernel rule")
			}
			tables[rule.table] = true
			priorities[rule.priority] = true
		}
	}
	if base.Priority == 0 {
		for candidate := reservation.PriorityMin; candidate <= reservation.PriorityMax; candidate++ {
			if !priorities[candidate] {
				base.Priority = candidate
				break
			}
		}
	}
	if base.Table == 0 {
		for candidate := reservation.TableMin; candidate <= reservation.TableMax; candidate++ {
			if tables[candidate] {
				continue
			}
			free := true
			for _, family := range []int{4, 6} {
				routes, err := k.routes(ctx, family, candidate)
				if err != nil {
					return base, err
				}
				if len(routes) != 0 {
					free = false
					break
				}
			}
			if free {
				base.Table = candidate
				break
			}
		}
	}
	if err := k.reserved(base); err != nil {
		return base, err
	}
	return base, nil
}

func iptablesProgram(family int, restore bool) (string, error) {
	if family != 4 && family != 6 {
		return "", errors.New("unsupported IP family")
	}
	program := "/system/bin/iptables"
	if family == 6 {
		program = "/system/bin/ip6tables"
	}
	if restore {
		program += "-restore"
	}
	return program, nil
}
func (k *androidKernel) iptables(ctx context.Context, family int, args []string) ([]byte, error) {
	program, err := iptablesProgram(family, false)
	if err != nil {
		return nil, err
	}
	return k.commands.Run(ctx, program, append([]string{"-w", "5"}, args...), "")
}
func (k *androidKernel) ip(ctx context.Context, family int, args ...string) ([]byte, error) {
	if family != 4 && family != 6 {
		return nil, errors.New("unsupported IP family")
	}
	return k.commands.Run(ctx, "/system/bin/ip", append([]string{"-" + strconv.Itoa(family)}, args...), "")
}
func missingRule(err error) bool {
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return false
	}
	var cmdErr *commandError
	if !errors.As(err, &cmdErr) {
		return true
	}
	msg := strings.ToLower(cmdErr.stderr)
	if msg == "" {
		return true
	}
	for _, needle := range []string{
		"no chain/target/match by that name",
		"bad rule (does a matching rule exist in that chain?)",
		"does a matching rule exist in that chain",
		"no such file or directory",
		"rule does not exist",
		"chain does not exist",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}
func (k *androidKernel) chain(ctx context.Context, family int, table, name string) ([]string, bool, error) {
	raw, err := k.iptables(ctx, family, []string{"-t", table, "-S", name})
	if missingRule(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, errors.New("cannot inspect owned iptables chain")
	}
	return nonemptyLines(string(raw)), true, nil
}
func nonemptyLines(raw string) []string {
	var result []string
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) != "" {
			result = append(result, strings.TrimSpace(line))
		}
	}
	return result
}

type liveRule struct {
	priority, table int
	mark, mask      uint64
	simple          bool
}

func parseNumber(raw string) (uint64, error) { return strconv.ParseUint(raw, 0, 32) }
func parseMark(raw string) (uint64, uint64, error) {
	pair := strings.Split(raw, "/")
	if len(pair) > 2 {
		return 0, 0, errors.New("invalid fwmark")
	}
	mark, err := parseNumber(pair[0])
	if err != nil {
		return 0, 0, err
	}
	mask := uint64(0xffffffff)
	if len(pair) == 2 {
		mask, err = parseNumber(pair[1])
	}
	return mark, mask, err
}
func (k *androidKernel) rules(ctx context.Context, family int) ([]liveRule, error) {
	if k.ruleDump != nil {
		return k.ruleDump(ctx, family)
	}
	return dumpKernelRules(ctx, family)
}

func noVPN(rules []liveRule) error {
	for _, rule := range rules {
		// Android 17 netd always installs priority 11000 (RULE_PRIORITY_VPN_OVERRIDE_OIF)
		// for uid 0 on dummy0/wlan0/rmnet_* even when no VPN is active. Active VPN and
		// lockdown rules occupy priorities 10000 (VPN_OVERRIDE_SYSTEM), 12000..14000
		// (VPN_OUTPUT_TO_LOCAL, SECURE_VPN, PROHIBIT_NON_VPN), 24000, 27000, and 28000.
		if rule.priority == 10000 ||
			(rule.priority >= 12000 && rule.priority <= 14000) ||
			rule.priority == 24000 ||
			rule.priority == 27000 ||
			rule.priority == 28000 {
			return errors.New("VPN or lockdown routing is active")
		}
	}
	return nil
}
func (k *androidKernel) routes(ctx context.Context, family, table int) ([]string, error) {
	raw, err := k.ip(ctx, family, "route", "show", "table", strconv.Itoa(table))
	if err != nil {
		return nil, errors.New("cannot inspect reserved routing table")
	}
	return nonemptyLines(string(raw)), nil
}
func (k *androidKernel) Vacant(ctx context.Context, options routingOptions, plan routingPlan) error {
	if err := k.reserved(options); err != nil {
		return err
	}
	if err := k.coreHealthy(options.CoreUID); err != nil {
		return err
	}
	for _, family := range plan.Families {
		rules, err := k.rules(ctx, family.Family)
		if err != nil {
			return err
		}
		if err := noVPN(rules); err != nil {
			return err
		}
		for _, rule := range rules {
			if rule.priority == options.Priority || rule.table == options.Table || (rule.mark&(1<<28)) != 0 {
				return errors.New("routing resource conflict")
			}
		}
		routes, err := k.routes(ctx, family.Family, options.Table)
		if err != nil {
			return err
		}
		if len(routes) != 0 {
			return errors.New("routing table already in use")
		}
		chains := [][2]string{{"mangle", outputChain}, {"mangle", inputChain}, {"filter", filterChain}}
		payloads := []string{family.Mangle, family.Filter}
		if family.Nat != "" {
			chains = append(chains, [2]string{"nat", dnsChain})
			payloads = append(payloads, family.Nat)
		}
		for _, spec := range chains {
			_, exists, err := k.chain(ctx, family.Family, spec[0], spec[1])
			if err != nil {
				return err
			}
			if exists {
				return errors.New("proxy chain already exists without this lease")
			}
		}
		program, _ := iptablesProgram(family.Family, true)
		for _, payload := range payloads {
			if _, err := k.commands.Run(ctx, program, []string{"--wait=5", "--noflush", "--test"}, payload); err != nil {
				return errors.New("kernel cannot validate proxy rules")
			}
		}
	}
	return nil
}

func hookCheck(args []string) []string {
	checked := append([]string(nil), args...)
	checked[2] = "-C"
	if args[2] == "-I" {
		checked = append(checked[:4], checked[5:]...)
	}
	return checked
}
func (k *androidKernel) hook(ctx context.Context, family int, args []string) (bool, error) {
	_, exists, err := k.chain(ctx, family, args[1], args[len(args)-1])
	if err != nil || !exists {
		return false, err
	}
	_, err = k.iptables(ctx, family, hookCheck(args))
	if missingRule(err) {
		return false, nil
	}
	if err != nil {
		return false, errors.New("cannot inspect proxy hook")
	}
	return true, nil
}
func ownRule(rule liveRule, options routingOptions) bool {
	return rule.simple && rule.priority == options.Priority && rule.table == options.Table && rule.mark == 1<<28 && rule.mask == 1<<28
}

func (k *androidKernel) routeExists(ctx context.Context, operation routingOperation) (bool, error) {
	args := operation.Args
	family := operation.Family
	if args[1] == "rule" {
		priority, _ := strconv.Atoi(args[4])
		table, _ := strconv.Atoi(args[8])
		options := routingOptions{Priority: priority, Table: table}
		rules, err := k.rules(ctx, family)
		if err != nil {
			return false, err
		}
		count := 0
		for _, rule := range rules {
			if rule.priority == priority {
				if !ownRule(rule, options) {
					return false, errors.New("foreign rule occupies proxy priority")
				}
				count++
			}
		}
		if count > 1 {
			return false, errors.New("duplicate proxy policy rule")
		}
		return count == 1, nil
	}
	table, _ := strconv.Atoi(args[len(args)-1])
	routes, err := k.routes(ctx, family, table)
	if err != nil {
		return false, err
	}
	if len(routes) == 0 {
		return false, nil
	}
	if len(routes) != 1 {
		return false, errors.New("foreign routes in reserved table")
	}
	fields := strings.Fields(routes[0])
	if len(fields) < 4 || fields[0] != "local" || (fields[1] != "default" && fields[1] != args[4]) || fields[2] != "dev" || fields[3] != "lo" {
		return false, errors.New("reserved route differs from proxy route")
	}
	return true, nil
}
func canonicalRule(line string) (string, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "-A" {
		return "", errors.New("invalid owned chain rule")
	}
	parts := []string{fields[0], fields[1]}
	for i := 2; i < len(fields); {
		if !strings.HasPrefix(fields[i], "-") {
			return "", errors.New("unsupported owned chain rule")
		}
		key := fields[i]
		if key == "--restore-mark" || key == "--save-mark" {
			parts = append(parts, key)
			i++
			continue
		}
		if i+1 >= len(fields) {
			return "", errors.New("unsupported owned chain rule")
		}
		value := fields[i+1]
		i += 2
		if key == "-m" && (value == "tcp" || value == "udp") {
			continue
		}
		if key == "--set-xmark" || key == "--mark" || key == "--tproxy-mark" {
			mark, mask, err := parseMark(value)
			if err != nil {
				return "", err
			}
			value = fmt.Sprintf("%x/%x", mark, mask)
		}
		if key == "--nfmask" || key == "--ctmask" {
			mask, err := parseNumber(value)
			if err != nil {
				return "", err
			}
			value = fmt.Sprintf("%x", mask)
		}
		if key == "-d" {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				addr, parseErr := netip.ParseAddr(value)
				if parseErr != nil {
					return "", errors.New("invalid rule destination")
				}
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
			value = prefix.Masked().String()
		}
		if key == "--on-ip" {
			address, err := netip.ParseAddr(value)
			if err != nil {
				return "", errors.New("invalid transparent listener address")
			}
			value = address.String()
		}
		if key == "--reject-with" && (value == "icmp-port-unreachable" || value == "icmp6-port-unreachable") {
			continue
		}
		parts = append(parts, key+"="+value)
	}
	sort.Strings(parts[2:])
	return strings.Join(parts, " "), nil
}
func (k *androidKernel) restored(ctx context.Context, op routingOperation) (bool, error) {
	table := "mangle"
	names := []string{outputChain, inputChain}
	if strings.HasPrefix(op.Payload, "*filter\n") {
		table = "filter"
		names = []string{filterChain}
	} else if strings.HasPrefix(op.Payload, "*nat\n") {
		table = "nat"
		names = []string{dnsChain}
	}
	for _, name := range names {
		actual, exists, err := k.chain(ctx, op.Family, table, name)
		if err != nil || !exists {
			return false, err
		}
		var observed, expected []string
		for _, line := range actual {
			if line == "-N "+name {
				continue
			}
			canonical, err := canonicalRule(line)
			if err != nil {
				return false, err
			}
			observed = append(observed, canonical)
		}
		for _, line := range strings.Split(op.Payload, "\n") {
			if strings.HasPrefix(line, "-A "+name+" ") {
				canonical, err := canonicalRule(line)
				if err != nil {
					return false, err
				}
				expected = append(expected, canonical)
			}
		}
		if !reflect.DeepEqual(observed, expected) {
			return false, nil
		}
	}
	return true, nil
}
func (k *androidKernel) Healthy(ctx context.Context, options routingOptions, plan routingPlan, intents []routingOperation) error {
	if err := k.reserved(options); err != nil {
		return err
	}
	if err := k.coreHealthy(options.CoreUID); err != nil {
		return err
	}
	for _, family := range plan.Families {
		rules, err := k.rules(ctx, family.Family)
		if err != nil {
			return err
		}
		if err := noVPN(rules); err != nil {
			return err
		}
	}
	for _, op := range intents {
		var exists bool
		var err error
		switch op.Kind {
		case "route-add":
			exists, err = k.routeExists(ctx, op)
		case "restore":
			exists, err = k.restored(ctx, op)
		case "attach":
			exists, err = k.hook(ctx, op.Family, op.Args)
		default:
			continue
		}
		if err != nil || !exists {
			return errors.New("proxy kernel state changed")
		}
	}
	return nil
}
func (k *androidKernel) Apply(ctx context.Context, op routingOperation) error {
	switch op.Kind {
	case "restore":
		program, err := iptablesProgram(op.Family, true)
		if err != nil {
			return err
		}
		_, err = k.commands.Run(ctx, program, []string{"--wait=5", "--noflush"}, op.Payload)
		return err
	case "attach":
		exists, err := k.hook(ctx, op.Family, op.Args)
		if err != nil {
			return err
		}
		if exists {
			return nil
		}
		_, err = k.iptables(ctx, op.Family, op.Args)
		return err
	case "detach":
		for i := 0; i < 16; i++ {
			exists, err := k.hook(ctx, op.Family, op.Args)
			if err != nil {
				return err
			}
			if !exists {
				return nil
			}
			if _, err := k.iptables(ctx, op.Family, op.Args); err != nil && !missingRule(err) {
				return err
			}
		}
		exists, err := k.hook(ctx, op.Family, op.Args)
		if err != nil {
			return err
		}
		if exists {
			return errors.New("proxy hook remains after repeated detach")
		}
		return nil
	case "route-add", "route-remove":
		exists, err := k.routeExists(ctx, op)
		if err != nil {
			return err
		}
		if (op.Kind == "route-add" && exists) || (op.Kind == "route-remove" && !exists) {
			return nil
		}
		_, err = k.commands.Run(ctx, "/system/bin/ip", op.Args, "")
		return err
	case "chain-remove":
		_, exists, err := k.chain(ctx, op.Family, op.Args[1], op.Args[3])
		if err != nil || !exists {
			return err
		}
		_, err = k.iptables(ctx, op.Family, op.Args)
		return err
	}
	return errors.New("unsupported owned routing operation")
}
func (k *androidKernel) Absent(ctx context.Context, options routingOptions, plan routingPlan) error {
	for _, family := range plan.Families {
		for _, args := range family.Detach {
			exists, err := k.hook(ctx, family.Family, args)
			if err != nil || exists {
				return errors.New("proxy hook remains or cannot be verified")
			}
		}
		chains := [][2]string{{"mangle", outputChain}, {"mangle", inputChain}, {"filter", filterChain}}
		if family.Nat != "" {
			chains = append(chains, [2]string{"nat", dnsChain})
		}
		for _, spec := range chains {
			_, exists, err := k.chain(ctx, family.Family, spec[0], spec[1])
			if err != nil || exists {
				return errors.New("proxy chain remains or cannot be verified")
			}
		}
		rules, err := k.rules(ctx, family.Family)
		if err != nil {
			return err
		}
		for _, rule := range rules {
			if rule.priority == options.Priority || rule.table == options.Table || (rule.mark&(1<<28)) != 0 {
				return errors.New("reserved policy rule remains")
			}
		}
		routes, err := k.routes(ctx, family.Family, options.Table)
		if err != nil || len(routes) != 0 {
			return errors.New("reserved routing table is not empty")
		}
	}
	return nil
}

func readBoundedFile(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("process status exceeds bound")
	}
	return raw, nil
}

func processStart(pid int) (string, error) {
	raw, err := readBoundedFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"), 32*1024)
	if err != nil {
		// Report the real cause: hidepid=invisible / missing readproc access is a
		// visibility problem, not proof that the core exited.
		return "", fmt.Errorf("cannot read core process status: %w", err)
	}
	end := bytes.LastIndexByte(raw, ')')
	if end < 0 {
		return "", errors.New("invalid core process identity")
	}
	fields := strings.Fields(string(raw[end+1:]))
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return "", errors.New("core process has exited")
	}
	return fields[19], nil
}
func (k *androidKernel) coreHealthy(uid int) error {
	if k.coreAlive != nil {
		if err := k.coreAlive(); err != nil {
			return fmt.Errorf("%w: %v", errCoreDead, err)
		}
	}
	if uid <= 0 || k.corePID <= 1 {
		return fmt.Errorf("%w: invalid proxy core identity", errCoreDead)
	}
	// Do not probe with kill(pid, 0): the core runs under a dedicated UID and this daemon
	// has no CAP_KILL, so that check always fails with EPERM. The UID-owned loopback
	// listeners below disappear together with the core process, so they also prove liveness.
	if k.coreStart != "" {
		start, err := processStart(k.corePID)
		if err != nil || start != k.coreStart {
			return fmt.Errorf("%w: proxy core identity changed", errCoreDead)
		}
	}
	if err := k.verifyCoreListeners(uid); err != nil {
		if !errors.Is(err, fs.ErrPermission) {
			return err
		}
		// Android 17 labels /proc/self/net/{tcp,udp} as proc_net_tcp_udp. Builds that predate
		// this module's matching SELinux rule deny the read, so fall back to the core's own
		// post-start readiness attestation in the shared core home directory.
		return k.verifyCoreReady(uid)
	}
	return nil
}

// verifyCoreListeners checks /proc/self/net/{tcp,udp,tcp6,udp6} for the four loopback
// TPROXY sockets on port 17893, owned by the dedicated core UID.
func (k *androidKernel) verifyCoreListeners(uid int) error {
	for _, spec := range [][3]string{
		{"tcp", "0100007F:45E5", "0A"},
		{"udp", "0100007F:45E5", "07"},
		{"tcp6", "00000000000000000000000001000000:45E5", "0A"},
		{"udp6", "00000000000000000000000001000000:45E5", "07"},
	} {
		raw, err := readBoundedFile(filepath.Join("/proc/self/net", spec[0]), 2*1024*1024)
		if err != nil {
			return err
		}
		found := false
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 9 && fields[1] == spec[1] && fields[3] == spec[2] {
				actual, err := strconv.Atoi(fields[7])
				if err == nil && actual == uid {
					found = true
					break
				}
			}
		}
		if !found {
			return fmt.Errorf("%w: dedicated core is missing a required loopback TCP/UDP listener", errCoreDead)
		}
	}
	return nil
}

type coreReadiness struct {
	Version int    `json:"version"`
	Session string `json:"session"`
	PID     int    `json:"pid"`
	UID     int    `json:"uid"`
}

// verifyCoreReady accepts the core's readiness attestation only when the file is owned by
// the dedicated core UID, carries this session's token, and names this exact process.
func (k *androidKernel) verifyCoreReady(uid int) error {
	if k.readyFile == "" || k.readySession == "" {
		return errors.New("core readiness attestation is not configured")
	}
	info, err := os.Lstat(k.readyFile)
	if err != nil {
		return errors.New("proxy core has not reported readiness")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	// 0660 net_raw:net_raw is the intended mode, so only reject world-writable files.
	if !ok || !info.Mode().IsRegular() || stat.Uid != uint32(uid) || info.Mode().Perm()&0o002 != 0 || info.Size() > 4096 {
		return errors.New("untrusted core readiness attestation")
	}
	raw, err := readBoundedFile(k.readyFile, 4096)
	if err != nil {
		return err
	}
	var ready coreReadiness
	if err := json.Unmarshal(raw, &ready); err != nil {
		return errors.New("invalid core readiness attestation")
	}
	if ready.Version != 1 || ready.Session != k.readySession || ready.PID != k.corePID || ready.UID != uid {
		return errors.New("core readiness attestation does not match this session")
	}
	return nil
}
