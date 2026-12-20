// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxLeaseBytes = 16 * 1024 * 1024

// kernelRouting uses only the validated plan. A production implementation must serialize
// rule changes with the ROM network owner and verify absence instead of swallowing errors.
type kernelRouting interface {
	Vacant(context.Context, routingOptions, routingPlan) error
	Healthy(context.Context, routingOptions, routingPlan, []routingOperation) error
	Apply(context.Context, routingOperation) error
	Absent(context.Context, routingOptions, routingPlan) error
}

type routingRecord struct {
	Version    int                `json:"version"`
	Lease      string             `json:"lease"`
	BootID     string             `json:"boot_id,omitempty"`
	Policy     json.RawMessage    `json:"policy"`
	Options    routingOptions     `json:"options"`
	PlanDigest string             `json:"plan_digest"`
	Intents    []routingOperation `json:"intents"`
}

var readBootID = func() string {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func normalizeRoutingOptionsSlice(s []int) []int {
	if len(s) == 0 {
		return nil
	}
	return append([]int(nil), s...)
}

func sameRoutingOptions(a, b routingOptions) bool {
	a.CoreAlive = nil
	b.CoreAlive = nil
	a.FirewallBlockedUIDs = normalizeRoutingOptionsSlice(a.FirewallBlockedUIDs)
	b.FirewallBlockedUIDs = normalizeRoutingOptionsSlice(b.FirewallBlockedUIDs)
	return reflect.DeepEqual(a, b)
}

type durableRoutingBackend struct {
	mu        sync.Mutex
	directory string
	lock      *os.File
	kernel    kernelRouting
	proposed  json.RawMessage
	options   routingOptions
	record    *routingRecord
	plan      routingPlan
}

func decodeStrict(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid routing journal")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing routing journal data")
	}
	return nil
}

func validatePrivate(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 ||
		(directory && !info.IsDir()) || (!directory && !info.Mode().IsRegular()) ||
		(!directory && stat.Nlink != 1) {
		return errors.New("routing state must be private and owned by its service")
	}
	return nil
}

func openDurableRoutingBackend(directory string, raw []byte, options routingOptions, kernel kernelRouting) (*durableRoutingBackend, error) {
	if kernel == nil || !filepath.IsAbs(directory) {
		return nil, errors.New("private absolute state directory and kernel owner required")
	}
	if err := validatePrivate(directory, true); err != nil {
		return nil, err
	}
	options.ExemptUIDs = append([]int(nil), options.ExemptUIDs...)
	options.ApplicationUIDs = append([]int(nil), options.ApplicationUIDs...)
	options.FirewallBlockedUIDs = normalizeRoutingOptionsSlice(options.FirewallBlockedUIDs)
	options.Bypass = append(options.Bypass[:0:0], options.Bypass...)
	normalized, err := normalize(raw)
	if err != nil {
		return nil, err
	}
	if _, err := buildRoutingPlan(normalized, options); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, "routing.lock")
	fd, err := syscall.Open(path, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), path)
	if err := validatePrivate(path, false); err != nil {
		lock.Close()
		return nil, err
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another routing owner is active")
	}
	b := &durableRoutingBackend{directory: directory, lock: lock, kernel: kernel, proposed: normalized, options: options}
	if err := b.load(); err != nil {
		lock.Close()
		return nil, err
	}
	return b, nil
}

func planHash(raw []byte, options routingOptions) (routingPlan, string, error) {
	encoded, err := buildRoutingPlan(raw, options)
	if err != nil {
		return routingPlan{}, "", err
	}
	var plan routingPlan
	if err := json.Unmarshal(encoded, &plan); err != nil {
		return plan, "", err
	}
	digest := sha256.Sum256(encoded)
	return plan, hex.EncodeToString(digest[:]), nil
}

func (b *durableRoutingBackend) load() error {
	path := filepath.Join(b.directory, "routing.json")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	}
	if err := validatePrivate(path, false); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxLeaseBytes+1))
	if err != nil || len(raw) > maxLeaseBytes {
		return errors.New("routing journal exceeds limit")
	}
	var record routingRecord
	if err := decodeStrict(raw, &record); err != nil {
		return err
	}
	lease, err := hex.DecodeString(record.Lease)
	if record.Version != 1 || err != nil || len(lease) != 32 || len(record.Intents) > 128 {
		return errors.New("invalid routing lease")
	}
	plan, digest, err := planHash(record.Policy, record.Options)
	if err == nil && digest == record.PlanDigest {
		for _, op := range record.Intents {
			if !allowedOperation(plan, op) {
				return errors.New("routing journal contains an unowned operation")
			}
		}
	} else {
		// PlanDigest may differ across an OTA upgrade that updates generated netfilter rules.
		// Rebuild a teardown-only plan from the validated record.Options so Recover() can still
		// clean up owned chains, table, and priority without executing stale intents.
		teardownPlan, _, teardownErr := planHash([]byte(`{"version":1,"mode":"default-direct","rules":[]}`), record.Options)
		if teardownErr != nil {
			return errors.New("routing journal options invalid; preserve for recovery")
		}
		plan = teardownPlan
	}
	// If the device has rebooted since this lease was written and kernel state is absent,
	// clear the stale routing.json automatically.
	if record.BootID != "" {
		if currentBoot := readBootID(); currentBoot != "" && record.BootID != currentBoot {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			absentErr := b.kernel.Absent(ctx, record.Options, plan)
			cancel()
			if absentErr == nil {
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					return err
				}
				return b.syncDirectory()
			}
		}
	}
	b.record = &record
	b.plan = plan
	return nil
}

func (b *durableRoutingBackend) save() error {
	encoded, err := json.Marshal(b.record)
	if err != nil || len(encoded) > maxLeaseBytes {
		return errors.New("invalid routing journal size")
	}
	file, err := os.CreateTemp(b.directory, ".routing-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(encoded); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(file.Name(), filepath.Join(b.directory, "routing.json")); err != nil {
		return err
	}
	return b.syncDirectory()
}

func (b *durableRoutingBackend) syncDirectory() error {
	file, err := os.Open(b.directory)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func (b *durableRoutingBackend) Claim(ctx context.Context, options routingOptions) (routingLease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lock == nil || b.record != nil {
		return "", errors.New("routing recovery or existing owner must finish first")
	}
	if !sameRoutingOptions(options, b.options) {
		return "", errors.New("routing reservation parameters differ")
	}
	plan, digest, err := planHash(b.proposed, options)
	if err != nil {
		return "", err
	}
	if err := b.kernel.Vacant(ctx, options, plan); err != nil {
		return "", fmt.Errorf("routing resources are not vacant: %w", err)
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	record := &routingRecord{Version: 1, Lease: hex.EncodeToString(random), BootID: readBootID(), Policy: b.proposed, Options: options, PlanDigest: digest}
	b.record = record
	b.plan = plan
	// Return the lease even on a durability failure so the caller can reconcile the intent.
	return routingLease(record.Lease), b.save()
}

func (b *durableRoutingBackend) owns(lease routingLease) bool {
	return b.lock != nil && b.record != nil && string(lease) == b.record.Lease
}

func (b *durableRoutingBackend) Healthy(ctx context.Context, lease routingLease) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.owns(lease) {
		return errors.New("invalid routing lease")
	}
	return b.kernel.Healthy(ctx, b.record.Options, b.plan, b.record.Intents)
}

func (b *durableRoutingBackend) Commit(ctx context.Context, lease routingLease, operation routingOperation) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.owns(lease) || !allowedOperation(b.plan, operation) {
		return errors.New("operation is not owned by this routing lease")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Store a finite set of intents. Cleanup retries must not grow the journal without bound.
	found := false
	for _, previous := range b.record.Intents {
		if reflect.DeepEqual(previous, operation) {
			found = true
			break
		}
	}
	if !found {
		b.record.Intents = append(b.record.Intents, operation)
	}
	// Always persist, even on a retry: an earlier rename/fsync may have had an ambiguous result.
	if err := b.save(); err != nil {
		return err
	}
	return b.kernel.Apply(ctx, operation)
}

func (b *durableRoutingBackend) Release(ctx context.Context, lease routingLease) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.owns(lease) {
		return errors.New("invalid routing lease")
	}
	if err := b.kernel.Absent(ctx, b.record.Options, b.plan); err != nil {
		return errors.New("routing resources are still present or unverifiable")
	}
	if err := os.Remove(filepath.Join(b.directory, "routing.json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := b.syncDirectory(); err != nil {
		return err
	}
	b.record = nil
	b.plan = routingPlan{}
	return nil
}

// Recover uses only a validated stored policy/plan, never arbitrary journal command text.
// No core is started and no rules are enabled while recovering an interrupted session.
func (b *durableRoutingBackend) Recover(ctx context.Context) error {
	b.mu.Lock()
	if b.record == nil {
		b.mu.Unlock()
		return nil
	}
	transaction := &routingTransaction{backend: b, lease: routingLease(b.record.Lease), families: b.plan.Families, options: b.record.Options, state: "cleanup-required"}
	b.mu.Unlock()
	return transaction.Stop(ctx)
}

func (b *durableRoutingBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var closeErr error
	if b.lock != nil {
		closeErr = b.lock.Close()
		b.lock = nil
	}
	if b.record != nil {
		return errors.Join(errors.New("routing cleanup required before releasing owner lock"), closeErr)
	}
	return closeErr
}

func allowedOperation(plan routingPlan, operation routingOperation) bool {
	for _, family := range plan.Families {
		if family.Family != operation.Family {
			continue
		}
		if operation.Kind == "restore" {
			return len(operation.Args) == 0 && (operation.Payload == family.Mangle || operation.Payload == family.Filter || (family.Nat != "" && operation.Payload == family.Nat))
		}
		if operation.Payload != "" {
			return false
		}
		var commands [][]string
		switch operation.Kind {
		case "route-add":
			commands = family.SetupRoute
		case "route-remove":
			commands = family.RemoveRoute
		case "attach":
			commands = family.Attach
		case "detach":
			commands = family.Detach
		case "chain-remove":
			commands = family.DeleteChains
		default:
			return false
		}
		for _, command := range commands {
			if reflect.DeepEqual(command, operation.Args) {
				return true
			}
		}
	}
	return false
}

// Prepare is called after recovery while retaining the same process lock, so allocation
// and reconfiguration cannot be interleaved by a second Aurora routing worker.
func (b *durableRoutingBackend) Prepare(raw []byte, options routingOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lock == nil || b.record != nil {
		return errors.New("cannot reconfigure an owned routing session")
	}
	normalized, err := normalize(raw)
	if err != nil {
		return err
	}
	if _, err := buildRoutingPlan(normalized, options); err != nil {
		return err
	}
	options.ExemptUIDs = append([]int(nil), options.ExemptUIDs...)
	options.ApplicationUIDs = append([]int(nil), options.ApplicationUIDs...)
	options.FirewallBlockedUIDs = normalizeRoutingOptionsSlice(options.FirewallBlockedUIDs)
	options.Bypass = append(options.Bypass[:0:0], options.Bypass...)
	b.proposed = normalized
	b.options = options
	return nil
}
