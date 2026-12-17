// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"errors"
	"time"
)

// RunSession activates and supervises an owned TPROXY routing session until ctx is
// cancelled or the core health check fails. Always tears down OUTPUT/PREROUTING/ip-rule
// before returning.
func RunSession(
	ctx context.Context,
	raw []byte,
	options RoutingOptions,
	corePID int,
	coreExecutable string,
	coreReadyFile string,
	coreSession string,
	directory string,
	onAllocated func(table int, priority int),
	onActive func(),
) (result error) {
	kernel, err := newAndroidKernelWithCore(corePID, coreExecutable)
	if err != nil {
		return err
	}
	kernel.readyFile = coreReadyFile
	kernel.readySession = coreSession
	kernel.coreAlive = options.CoreAlive
	// The supervisor returns as soon as the core control socket accepts connections, which
	// can happen just before the four TPROXY loopback listeners are bound. Wait briefly for
	// them so the first routing health gate is not a startup race.
	if err := waitForCoreListeners(ctx, kernel, options.CoreUID, 3*time.Second); err != nil {
		return err
	}
	placeholder := options
	if placeholder.Table == 0 {
		placeholder.Table = 900
	}
	if placeholder.Priority == 0 {
		placeholder.Priority = 9000
	}
	backend, err := openDurableRoutingBackend(directory, raw, placeholder, kernel)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, backend.Close()) }()
	cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	err = backend.Recover(cleanup)
	cancel()
	if err != nil {
		return err
	}
	options, err = kernel.Allocate(ctx, options)
	if err != nil {
		return err
	}
	if onAllocated != nil {
		onAllocated(options.Table, options.Priority)
	}
	if err := backend.Prepare(raw, options); err != nil {
		return err
	}
	transaction, err := newRoutingTransaction(raw, options, backend)
	if err != nil {
		return err
	}
	transaction.onActive = onActive
	return transaction.Run(ctx)
}

// Recover cleans up any interrupted routing lease in directory without starting a core.
func Recover(ctx context.Context, directory string) (result error) {
	kernel, err := newAndroidKernel(0)
	if err != nil {
		return err
	}
	raw := []byte(`{"version":1,"mode":"default-direct","rules":[]}`)
	backend, err := openDurableRoutingBackend(directory, raw, routingOptions{CoreUID: 1, Table: 900, Priority: 9000}, kernel)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, backend.Close()) }()
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	return backend.Recover(ctx)
}

// waitForCoreListeners gives a freshly spawned core a bounded window to bind its TPROXY
// listeners. It does not relax any later health gate.
func waitForCoreListeners(ctx context.Context, kernel *androidKernel, coreUID int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		err := kernel.coreHealthy(coreUID)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
