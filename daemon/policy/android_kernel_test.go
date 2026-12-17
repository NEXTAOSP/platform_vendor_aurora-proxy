// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

func TestCoreHealthyCallsCoreAliveFirst(t *testing.T) {
	called := false
	k := &androidKernel{
		corePID: 12345,
		coreAlive: func() error {
			called = true
			return errors.New("process exited")
		},
	}
	err := k.coreHealthy(1066)
	if !called {
		t.Fatal("coreAlive callback was not invoked")
	}
	if !errors.Is(err, errCoreDead) {
		t.Fatalf("expected errCoreDead, got %v", err)
	}
}

func TestNoVPNPriorities(t *testing.T) {
	for _, prio := range []int{10000, 12000, 13000, 14000, 24000, 27000, 28000} {
		if err := noVPN([]liveRule{{priority: prio, table: 100}}); err == nil {
			t.Fatalf("expected VPN priority %d to be rejected", prio)
		}
	}
	for _, prio := range []int{0, 100, 9000, 11000, 15000, 32766} {
		if err := noVPN([]liveRule{{priority: prio, table: 100}}); err != nil {
			t.Fatalf("unexpected rejection for priority %d: %v", prio, err)
		}
	}
}

type fakeCommands struct {
	hookCount int
	deletes   int
}

func (f *fakeCommands) Run(_ context.Context, program string, args []string, _ string) ([]byte, error) {
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "-S ") {
		return []byte("-N aurora_proxy_out\n"), nil
	}
	if strings.Contains(joined, " -C ") {
		if f.hookCount > 0 {
			return nil, nil
		}
		return nil, &commandError{err: fakeExitError(1), stderr: "iptables: Bad rule (does a matching rule exist in that chain?)."}
	}
	if strings.Contains(joined, " -D ") {
		f.deletes++
		if f.hookCount > 0 {
			f.hookCount--
		}
		return nil, nil
	}
	if program == "/system/bin/ip" && strings.Contains(joined, "route show") {
		return nil, nil
	}
	return nil, nil
}

func fakeExitError(code int) error {
	cmd := exec.Command("/bin/sh", "-c", "exit "+string(rune('0'+code)))
	return cmd.Run()
}

func TestDetachLoopsUntilHookAbsent(t *testing.T) {
	cmds := &fakeCommands{hookCount: 3}
	k := &androidKernel{commands: cmds}
	op := routingOperation{Family: 4, Kind: "detach", Args: []string{"-t", "mangle", "-D", "OUTPUT", "-j", outputChain}}
	if err := k.Apply(context.Background(), op); err != nil {
		t.Fatalf("detach failed: %v", err)
	}
	if cmds.deletes != 3 || cmds.hookCount != 0 {
		t.Fatalf("expected 3 detach iterations, got deletes=%d remaining=%d", cmds.deletes, cmds.hookCount)
	}
}

func TestMissingRuleChecksStderr(t *testing.T) {
	exit1 := fakeExitError(1)
	if !missingRule(&commandError{err: exit1, stderr: "iptables: No chain/target/match by that name."}) {
		t.Fatal("expected missing chain stderr to match")
	}
	if !missingRule(&commandError{err: exit1, stderr: "iptables: Bad rule (does a matching rule exist in that chain?)."}) {
		t.Fatal("expected missing rule stderr to match")
	}
	if missingRule(&commandError{err: exit1, stderr: "Permission denied (you must be root)"}) {
		t.Fatal("permission denied must not be treated as missing rule")
	}
	if missingRule(&commandError{err: exit1, stderr: "Another app is currently holding the xtables lock."}) {
		t.Fatal("xtables lock error must not be treated as missing rule")
	}
}

func TestUnmaskedForeignFwmarkAllowedInAbsent(t *testing.T) {
	cmds := &fakeCommands{hookCount: 0}
	// Make -S return missing chain for Absent().
	missingChainCmds := &absentCommands{}
	_ = cmds
	k := &androidKernel{
		commands: missingChainCmds,
		ruleDump: func(context.Context, int) ([]liveRule, error) {
			return []liveRule{
				{priority: 11000, table: 100, mark: 0, mask: 0xffffffff, simple: false},
			}, nil
		},
	}
	plan := routingPlan{
		Version: 1,
		Mark:    proxyMark,
		Families: []routingFamily{
			{Family: 4, Detach: [][]string{{"-t", "mangle", "-D", "OUTPUT", "-j", outputChain}}},
		},
	}
	opts := routingOptions{Table: 900, Priority: 9000}
	if err := k.Absent(context.Background(), opts, plan); err != nil {
		t.Fatalf("unmasked foreign rule (mark=0, mask=0xffffffff) should not conflict: %v", err)
	}
	// Now a rule with bit 28 actually set in mark MUST conflict.
	k.ruleDump = func(context.Context, int) ([]liveRule, error) {
		return []liveRule{
			{priority: 5000, table: 100, mark: 1 << 28, mask: 1 << 28, simple: true},
		}, nil
	}
	if err := k.Absent(context.Background(), opts, plan); err == nil {
		t.Fatal("rule with bit 28 set in mark must conflict")
	}
}

type absentCommands struct{}

func (absentCommands) Run(_ context.Context, program string, args []string, _ string) ([]byte, error) {
	if program == "/system/bin/ip" {
		return nil, nil
	}
	return nil, &commandError{err: fakeExitError(1), stderr: "iptables: No chain/target/match by that name."}
}
