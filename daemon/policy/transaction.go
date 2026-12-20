// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// These operations are implemented by the privileged network owner. No caller-supplied
// program names, paths or shell fragments cross this interface. The network owner must
// serialize it with resource allocation and its netd lifecycle, not just this Go mutex.
type routingBackend interface {
	// Claim atomically checks/reserves the mark, route table, priority and all chain names.
	// It must return an opaque reservation only after it durably owns these resources.
	Claim(context.Context, routingOptions) (routingLease, error)
	// Healthy verifies the reserved core identity and all four TCP/UDP IPv4/IPv6 listeners,
	// kernel TPROXY/owner/mark support, and the absence of incompatible VPN/lockdown state.
	Healthy(context.Context, routingLease) error
	// Commit records intent before a kernel change. On restart Recover must reconcile any
	// ambiguous operation; an absent reply is never proof that a change was not applied.
	Commit(context.Context, routingLease, routingOperation) error
	// Release is allowed only once all committed operations are demonstrably absent.
	Release(context.Context, routingLease) error
}

type routingLease string

type routingOperation struct {
	Family  int      `json:"family"`
	Kind    string   `json:"kind"`
	Args    []string `json:"args,omitempty"`
	Payload string   `json:"payload,omitempty"`
}

// A transaction is single-use. Stop is safe to repeat and retries incomplete cleanup.
// It never promises atomic switching across iptables tables or IP protocol families.
type routingTransaction struct {
	mu       sync.Mutex
	backend  routingBackend
	lease    routingLease
	families []routingFamily
	options  routingOptions
	state    string
	// onActive runs once the output marking hooks are installed and every activation
	// gate passed. Callers must not report the session as active before this fires,
	// otherwise a second start can cancel an activation that is still committing rules.
	onActive func()
}

func newRoutingTransaction(raw []byte, options routingOptions, backend routingBackend) (*routingTransaction, error) {
	if backend == nil {
		return nil, errors.New("routing backend required")
	}
	options.ExemptUIDs = append([]int(nil), options.ExemptUIDs...)
	options.ApplicationUIDs = append([]int(nil), options.ApplicationUIDs...)
	options.FirewallBlockedUIDs = normalizeRoutingOptionsSlice(options.FirewallBlockedUIDs)
	options.Bypass = append(options.Bypass[:0:0], options.Bypass...)
	encoded, err := buildRoutingPlan(raw, options)
	if err != nil {
		return nil, err
	}
	var plan routingPlan
	if err := json.Unmarshal(encoded, &plan); err != nil {
		return nil, err
	}
	return &routingTransaction{backend: backend, families: plan.Families, options: options, state: "new"}, nil
}

func (t *routingTransaction) State() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state
}

// Start is called while the network owner holds its allocation/lifecycle lock. A cancelled
// caller context must not cancel rollback. Rollback uses a separate bounded context.
func (t *routingTransaction) Start(ctx context.Context) (result error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.state != "new" {
		return errors.New("routing transaction cannot be restarted")
	}
	t.state = "preparing"
	lease, err := t.backend.Claim(ctx, t.options)
	if lease == "" {
		if err != nil {
			t.state = "stopped"
			return fmt.Errorf("routing resources unavailable: %w", err)
		}
		t.state = "cleanup-required"
		return errors.New("network owner returned an invalid lease")
	}
	t.lease = lease
	defer func() {
		if result == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := t.stopLocked(cleanup); err != nil {
			result = errors.Join(result, err)
		}
	}()
	if err != nil {
		return errors.New("routing reservation durability failed")
	}
	if err := t.backend.Healthy(ctx, lease); err != nil {
		return errors.New("proxy prerequisites unavailable")
	}
	// Routes and unhooked chains for BOTH families must exist before any application hook.
	for _, family := range t.families {
		for _, args := range family.SetupRoute {
			if err := t.apply(ctx, routingOperation{Family: family.Family, Kind: "route-add", Args: args}); err != nil {
				return err
			}
		}
		payloads := []string{family.Mangle, family.Filter}
		if family.Nat != "" {
			payloads = append(payloads, family.Nat)
		}
		for _, payload := range payloads {
			if err := t.apply(ctx, routingOperation{Family: family.Family, Kind: "restore", Payload: payload}); err != nil {
				return err
			}
		}
	}
	if err := t.backend.Healthy(ctx, lease); err != nil {
		return errors.New("proxy became unavailable before hook installation")
	}
	// Install block/input hooks across both families before enabling any output marking.
	for _, markOutput := range []bool{false, true} {
		for _, family := range t.families {
			for _, args := range family.Attach {
				if isOutputMarkHook(args) != markOutput {
					continue
				}
				if err := t.apply(ctx, routingOperation{Family: family.Family, Kind: "attach", Args: args}); err != nil {
					return err
				}
			}
		}
	}
	if err := t.backend.Healthy(ctx, lease); err != nil {
		return errors.New("proxy became unavailable during activation")
	}
	t.state = "active"
	if t.onActive != nil {
		t.onActive()
	}
	return nil
}

// Run supervises an activated routing session until an explicit stop, core failure,
// incompatible VPN transition or capability loss. The network owner must keep the core
// alive when this returns cleanup-required; it must not release that lease on its own.
func (t *routingTransaction) Run(ctx context.Context) error {
	if err := t.Start(ctx); err != nil {
		return err
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	return t.monitor(ctx, ticker.C)
}

const maxTransientHealthFailures = 3

func (t *routingTransaction) monitor(ctx context.Context, ticks <-chan time.Time) error {
	var reason error
	consecutiveFailures := 0
	for reason == nil {
		select {
		case <-ctx.Done():
			return t.cleanupAfterRun(nil)
		case _, ok := <-ticks:
			if !ok {
				return t.cleanupAfterRun(errors.New("routing health monitor stopped"))
			}
			t.mu.Lock()
			if t.state != "active" {
				t.mu.Unlock()
				return t.cleanupAfterRun(errors.New("routing session no longer active"))
			}
			probe, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := t.backend.Healthy(probe, t.lease)
			cancel()
			t.mu.Unlock()
			if ctx.Err() != nil {
				return t.cleanupAfterRun(nil)
			}
			if err == nil {
				consecutiveFailures = 0
				continue
			}
			if errors.Is(err, errCoreDead) {
				reason = errors.New("proxy prerequisites lost during session")
				continue
			}
			consecutiveFailures++
			if consecutiveFailures >= maxTransientHealthFailures {
				reason = errors.New("proxy prerequisites lost during session")
			}
		}
	}
	return t.cleanupAfterRun(reason)
}

func (t *routingTransaction) cleanupAfterRun(reason error) error {
	cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return errors.Join(reason, t.Stop(cleanup))
}

func isOutputMarkHook(args []string) bool {
	return len(args) >= 5 && args[0] == "-t" && args[1] == "mangle" && args[3] == "OUTPUT"
}

func (t *routingTransaction) apply(ctx context.Context, operation routingOperation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := t.backend.Commit(ctx, t.lease, operation); err != nil {
		// Never include command output: core/iptables diagnostics may contain sensitive data.
		return fmt.Errorf("routing %s failed for IPv%d", operation.Kind, operation.Family)
	}
	return nil
}

func (t *routingTransaction) Stop(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.stopLocked(ctx)
}

func (t *routingTransaction) stopLocked(ctx context.Context) error {
	if t.state == "new" || t.state == "stopped" {
		t.state = "stopped"
		return nil
	}
	if t.lease == "" {
		t.state = "cleanup-required"
		return errors.New("missing routing lease; network-owner recovery required")
	}
	t.state = "stopping"
	var failures []error
	// The backend verifies absence rather than ignoring arbitrary errors. Do both output
	// hooks first even when one family fails, so we stop selecting traffic wherever possible.
	for _, markOutput := range []bool{true, false} {
		for _, family := range t.families {
			for _, args := range family.Detach {
				if isOutputMarkHook(args) != markOutput {
					continue
				}
				if err := t.backend.Commit(ctx, t.lease,
					routingOperation{Family: family.Family, Kind: "detach", Args: args}); err != nil {
					failures = append(failures, fmt.Errorf("IPv%d hook removal failed", family.Family))
				}
			}
		}
		// Without verified removal of both output marking hooks, removing the local route
		// or core would strand selected traffic. Keep their reservation for recovery.
		if markOutput && len(failures) > 0 {
			t.state = "cleanup-required"
			return errors.Join(failures...)
		}
	}
	// Do not delete chains while a hook could still reference them.
	if len(failures) > 0 {
		t.state = "cleanup-required"
		return errors.Join(failures...)
	}
	for _, family := range t.families {
		for _, args := range family.RemoveRoute {
			if err := t.backend.Commit(ctx, t.lease,
				routingOperation{Family: family.Family, Kind: "route-remove", Args: args}); err != nil {
				failures = append(failures, fmt.Errorf("IPv%d route removal failed", family.Family))
			}
		}
		for _, args := range family.DeleteChains {
			if err := t.backend.Commit(ctx, t.lease,
				routingOperation{Family: family.Family, Kind: "chain-remove", Args: args}); err != nil {
				failures = append(failures, fmt.Errorf("IPv%d chain removal failed", family.Family))
			}
		}
	}
	if len(failures) > 0 {
		t.state = "cleanup-required"
		return errors.Join(failures...)
	}
	if err := t.backend.Release(ctx, t.lease); err != nil {
		t.state = "cleanup-required"
		return errors.New("routing reservation release failed")
	}
	t.state = "stopped"
	return nil
}
