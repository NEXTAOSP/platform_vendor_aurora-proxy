// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeRoutingBackend struct {
	calls       []routingOperation
	states      []string
	healthCalls int
	onHealth    func(int)
	healthErr   func(int) error
	failHealth  int
	failClaim   bool
	failRelease bool
	failure     func(routingOperation) bool
	after       func(routingOperation)
	claimed     routingOptions
}

func (b *fakeRoutingBackend) Claim(ctx context.Context, options routingOptions) (routingLease, error) {
	b.states = append(b.states, "claim")
	b.claimed = options
	if b.failClaim || ctx.Err() != nil {
		return "", errors.New("resources busy")
	}
	return "test-lease", nil
}
func (b *fakeRoutingBackend) Healthy(ctx context.Context, lease routingLease) error {
	b.states = append(b.states, "health")
	b.healthCalls++
	if b.onHealth != nil {
		b.onHealth(b.healthCalls)
	}
	if b.healthErr != nil {
		return b.healthErr(b.healthCalls)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if b.healthCalls == b.failHealth {
		return errCoreDead
	}
	return nil
}
func (b *fakeRoutingBackend) Commit(ctx context.Context, lease routingLease, op routingOperation) error {
	b.calls = append(b.calls, op)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if b.after != nil {
		b.after(op)
	}
	if b.failure != nil && b.failure(op) {
		return errors.New("sensitive backend diagnostic")
	}
	return nil
}
func (b *fakeRoutingBackend) Release(ctx context.Context, lease routingLease) error {
	b.states = append(b.states, "release")
	if ctx.Err() != nil || b.failRelease {
		return errors.New("release failed")
	}
	return nil
}

func transaction(t *testing.T, b *fakeRoutingBackend) *routingTransaction {
	t.Helper()
	selected := []byte(`{"version":1,"mode":"default-direct","rules":[{"uid":10123,"action":"proxy"},{"uid":10124,"action":"block"}]}`)
	tx, err := newRoutingTransaction(selected, routingOptions{CoreUID: 7759, Table: 50001, Priority: 9001}, b)
	if err != nil {
		t.Fatal(err)
	}
	return tx
}
func stateCount(b *fakeRoutingBackend, state string) int {
	count := 0
	for _, s := range b.states {
		if s == state {
			count++
		}
	}
	return count
}

func TestTransactionPreparesBothFamiliesBeforeAttaching(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tx.State() != "active" {
		t.Fatal(tx.State())
	}
	prepared := map[int]int{}
	inputHooks := map[int]int{}
	marking := false
	for _, op := range b.calls {
		switch op.Kind {
		case "route-add", "restore":
			if marking {
				t.Fatal("prepared a resource after output marking")
			}
			prepared[op.Family]++
		case "attach":
			if prepared[4] != 5 || prepared[6] != 4 {
				t.Fatal("hook before both families prepared")
			}
			if isOutputMarkHook(op.Args) {
				if inputHooks[4] != 3 || inputHooks[6] != 2 {
					t.Fatal("output marking before block/input hooks")
				}
				marking = true
			} else {
				if marking {
					t.Fatal("input hook after output marking")
				}
				inputHooks[op.Family]++
			}
		default:
			t.Fatalf("unexpected operation: %s", op.Kind)
		}
	}
	if b.healthCalls != 3 {
		t.Fatalf("health checks: %d", b.healthCalls)
	}
	if stateCount(b, "release") != 0 {
		t.Fatal("released active transaction")
	}
}

func TestStopDetachesBothOutputHooksBeforeOtherResources(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.calls = nil
	if err := tx.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(b.calls) < 2 || b.calls[0].Family != 4 || b.calls[1].Family != 6 {
		t.Fatal("both output hook removals must be first")
	}
	for _, op := range b.calls[:2] {
		if op.Kind != "detach" || !isOutputMarkHook(op.Args) {
			t.Fatal(op)
		}
	}
	if tx.State() != "stopped" || stateCount(b, "release") != 1 {
		t.Fatal("not released")
	}
	count := len(b.calls)
	if err := tx.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(b.calls) != count || stateCount(b, "release") != 1 {
		t.Fatal("stop is not idempotent")
	}
	if err := tx.Start(context.Background()); err == nil {
		t.Fatal("single-use transaction restarted")
	}
}

func TestEveryActivationFailureRunsCleanupIncludingLostReply(t *testing.T) {
	normal := &fakeRoutingBackend{}
	if err := transaction(t, normal).Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for failAt := 0; failAt < len(normal.calls); failAt++ {
		t.Run(normal.calls[failAt].Kind+string(rune('A'+failAt)), func(t *testing.T) {
			b := &fakeRoutingBackend{}
			seen := 0
			b.failure = func(op routingOperation) bool {
				if op.Kind == "route-add" || op.Kind == "restore" || op.Kind == "attach" {
					current := seen
					seen++
					return current == failAt
				}
				return false
			}
			tx := transaction(t, b)
			err := tx.Start(context.Background())
			if err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/missing error", err)
			}
			if tx.State() != "stopped" || stateCount(b, "release") != 1 {
				t.Fatal("failed activation leaked lease")
			}
			// All families are reconciled, including a failed call that may actually have applied.
			removals := map[int]bool{}
			for _, op := range b.calls {
				if op.Kind == "detach" {
					removals[op.Family] = true
				}
			}
			if !removals[4] || !removals[6] {
				t.Fatal("incomplete ambiguous-outcome rollback")
			}
		})
	}
}

func TestCoreHealthFailureAtEachGateRollsBack(t *testing.T) {
	for gate := 1; gate <= 3; gate++ {
		b := &fakeRoutingBackend{failHealth: gate}
		tx := transaction(t, b)
		if err := tx.Start(context.Background()); err == nil {
			t.Fatal("unhealthy core accepted")
		}
		if tx.State() != "stopped" || stateCount(b, "release") != 1 {
			t.Fatal("health failure leaked resources")
		}
		if gate == 1 {
			for _, op := range b.calls {
				if op.Kind == "attach" || op.Kind == "route-add" || op.Kind == "restore" {
					t.Fatal("mutated before initial health check")
				}
			}
		}
	}
}

func TestRollbackUsesIndependentContextAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := &fakeRoutingBackend{}
	b.after = func(op routingOperation) {
		if op.Kind == "restore" {
			cancel()
		}
	}
	tx := transaction(t, b)
	if err := tx.Start(ctx); err == nil {
		t.Fatal("cancellation ignored")
	}
	if tx.State() != "stopped" || stateCount(b, "release") != 1 {
		t.Fatal("cancelled context prevented rollback")
	}
}

func TestFailedOutputDetachRetainsResourcesUntilRecovery(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.calls = nil
	b.failure = func(op routingOperation) bool {
		return op.Kind == "detach" && op.Family == 4 && isOutputMarkHook(op.Args)
	}
	if err := tx.Stop(context.Background()); err == nil {
		t.Fatal("detach failure ignored")
	}
	if tx.State() != "cleanup-required" || stateCount(b, "release") != 0 {
		t.Fatal("released resources with active output hook")
	}
	if len(b.calls) != 2 {
		t.Fatal("other hooks/routes touched before output hooks confirmed absent")
	}
	b.failure = nil
	if err := tx.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tx.State() != "stopped" || stateCount(b, "release") != 1 {
		t.Fatal("recovery failed")
	}
}

func TestFailedInputDetachDoesNotDeleteRoutesOrChains(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.calls = nil
	b.failure = func(op routingOperation) bool { return op.Kind == "detach" && !isOutputMarkHook(op.Args) }
	if err := tx.Stop(context.Background()); err == nil {
		t.Fatal("input hook failure ignored")
	}
	for _, op := range b.calls {
		if op.Kind != "detach" {
			t.Fatal("route/chain removed with surviving hook")
		}
	}
	if tx.State() != "cleanup-required" || stateCount(b, "release") != 0 {
		t.Fatal("lease released")
	}
}

func TestRouteChainAndReleaseFailureCanBeRetried(t *testing.T) {
	for _, kind := range []string{"route-remove", "chain-remove", "release"} {
		t.Run(kind, func(t *testing.T) {
			b := &fakeRoutingBackend{}
			tx := transaction(t, b)
			if err := tx.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			b.failRelease = kind == "release"
			b.failure = func(op routingOperation) bool { return op.Kind == kind }
			if err := tx.Stop(context.Background()); err == nil {
				t.Fatal("cleanup failure ignored")
			}
			if tx.State() != "cleanup-required" {
				t.Fatal(tx.State())
			}
			b.failRelease = false
			b.failure = nil
			if err := tx.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
			if tx.State() != "stopped" {
				t.Fatal("recovery did not stop")
			}
		})
	}
}

func TestAllocationFailureDoesNotMutateOrReleaseForeignResources(t *testing.T) {
	b := &fakeRoutingBackend{failClaim: true}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err == nil {
		t.Fatal("allocation failure ignored")
	}
	if len(b.calls) != 0 || stateCount(b, "release") != 0 || tx.State() != "stopped" {
		t.Fatal("touched resources without lease")
	}
}

func TestTransactionCopiesRuntimeOptionsAndRejectsMalformedPolicy(t *testing.T) {
	b := &fakeRoutingBackend{}
	options := routingOptions{CoreUID: 7759, ExemptUIDs: []int{1000}, Table: 50001, Priority: 9001}
	tx, err := newRoutingTransaction([]byte(`{"version":1,"mode":"default-direct","rules":[]}`), options, b)
	if err != nil {
		t.Fatal(err)
	}
	options.ExemptUIDs[0] = 0
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(b.claimed.ExemptUIDs, []int{1000}) {
		t.Fatal("mutable options changed reservation")
	}
	if _, err := newRoutingTransaction([]byte(`{}`), options, b); err == nil {
		t.Fatal("invalid policy accepted")
	}
	if _, err := newRoutingTransaction([]byte(`{}`), options, nil); err == nil {
		t.Fatal("missing backend accepted")
	}
}

func TestRuntimeHealthLossDetachesBeforeReleasing(t *testing.T) {
	b := &fakeRoutingBackend{failHealth: 4}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	if err := tx.monitor(context.Background(), ticks); err == nil {
		t.Fatal("runtime failure ignored")
	}
	if tx.State() != "stopped" || stateCount(b, "release") != 1 {
		t.Fatal("health failure did not clean up")
	}
}

func TestUserStopCleansWithFreshContext(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tx.monitor(ctx, make(chan time.Time)); err != nil {
		t.Fatal(err)
	}
	if tx.State() != "stopped" || stateCount(b, "release") != 1 {
		t.Fatal("stop leaked resources")
	}
}

func TestHealthLossWithFailedCleanupKeepsLease(t *testing.T) {
	b := &fakeRoutingBackend{failHealth: 4}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	b.failure = func(op routingOperation) bool { return op.Kind == "detach" && isOutputMarkHook(op.Args) }
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	if err := tx.monitor(context.Background(), ticks); err == nil {
		t.Fatal("cleanup failure ignored")
	}
	if tx.State() != "cleanup-required" || stateCount(b, "release") != 0 {
		t.Fatal("lease dropped with active hooks")
	}
}

func TestUserCancellationDuringHealthProbeIsAnOrderlyStop(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.onHealth = func(count int) {
		if count == 4 {
			cancel()
		}
	}
	ticks := make(chan time.Time, 1)
	ticks <- time.Now()
	if err := tx.monitor(ctx, ticks); err != nil {
		t.Fatal("user stop misreported as core failure", err)
	}
	if tx.State() != "stopped" {
		t.Fatal(tx.State())
	}
}

func TestMonitorToleratesTransientHealthErrors(t *testing.T) {
	b := &fakeRoutingBackend{}
	tx := transaction(t, b)
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// 2 transient failures, then 1 healthy check (resets counter), then 3 consecutive transient failures -> teardown.
	b.healthErr = func(call int) error {
		switch call {
		case 4, 5:
			return errors.New("transient netlink blip")
		case 6:
			return nil
		case 7, 8, 9:
			return errors.New("persistent transient error")
		}
		return nil
	}
	ticks := make(chan time.Time, 6)
	for i := 0; i < 6; i++ {
		ticks <- time.Now()
	}
	if err := tx.monitor(context.Background(), ticks); err == nil {
		t.Fatal("expected teardown after 3 consecutive transient errors")
	}
	if b.healthCalls != 9 {
		t.Fatalf("expected 9 total health checks (3 start + 6 monitor), got %d", b.healthCalls)
	}
	if tx.State() != "stopped" || stateCount(b, "release") != 1 {
		t.Fatal("monitor did not clean up after 3 consecutive transient errors")
	}
}
