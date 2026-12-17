// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const durablePolicy = `{"version":1,"mode":"default-direct","rules":[{"uid":10123,"action":"proxy"}]}`

func durableOptions() routingOptions {
	return routingOptions{CoreUID: 7759, Table: 900, Priority: 9000}
}

type journalKernel struct {
	t         *testing.T
	directory string
	calls     []routingOperation
	fail      bool
	conflict  bool
	present   bool
}

func (k *journalKernel) Vacant(context.Context, routingOptions, routingPlan) error {
	if k.conflict {
		return errors.New("busy")
	}
	return nil
}
func (k *journalKernel) Healthy(context.Context, routingOptions, routingPlan, []routingOperation) error {
	return nil
}
func (k *journalKernel) Apply(ctx context.Context, op routingOperation) error {
	raw, err := os.ReadFile(filepath.Join(k.directory, "routing.json"))
	if err != nil {
		k.t.Fatal("kernel mutation without journal", err)
	}
	var record routingRecord
	if err := decodeStrict(raw, &record); err != nil {
		k.t.Fatal(err)
	}
	found := false
	for _, intent := range record.Intents {
		if reflect.DeepEqual(intent, op) {
			found = true
		}
	}
	if !found {
		k.t.Fatal("kernel mutation before durable intent")
	}
	k.calls = append(k.calls, op)
	if k.fail {
		return errors.New("applied but response lost")
	}
	return ctx.Err()
}
func (k *journalKernel) Absent(context.Context, routingOptions, routingPlan) error {
	if k.present {
		return errors.New("still present")
	}
	return nil
}
func openJournal(t *testing.T, directory string, kernel *journalKernel) *durableRoutingBackend {
	t.Helper()
	kernel.t = t
	kernel.directory = directory
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	backend, err := openDurableRoutingBackend(directory, []byte(durablePolicy), durableOptions(), kernel)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}
func simulateRoutingWorkerCrash(b *durableRoutingBackend) { b.lock.Close(); b.lock = nil }

func TestKernelOperationsAlwaysHaveDurableIntent(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	tx, err := newRoutingTransaction([]byte(durablePolicy), durableOptions(), backend)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := tx.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "routing.json")); !os.IsNotExist(err) {
		t.Fatal("journal retained after proven cleanup")
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestCloseReleasesLockEvenWhenCleanupRequired(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	if _, err := backend.Claim(context.Background(), durableOptions()); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err == nil {
		t.Fatal("expected cleanup-required error from Close()")
	}
	if backend.lock != nil {
		t.Fatal("Close() leaked lock handle")
	}
	// A new backend must be able to acquire routing.lock immediately and recover.
	reopened := openJournal(t, directory, kernel)
	if err := reopened.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestWorkerLockExcludesConcurrentOwner(t *testing.T) {
	directory := t.TempDir()
	backend := openJournal(t, directory, &journalKernel{})
	if _, err := openDurableRoutingBackend(directory, []byte(durablePolicy), durableOptions(), &journalKernel{}); err == nil {
		t.Fatal("second routing worker acquired lease lock")
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestRestartRequiresCleanupBeforeNewClaim(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	lease, err := backend.Claim(context.Background(), durableOptions())
	if err != nil {
		t.Fatal(err)
	}
	first := routingOperation{Family: 4, Kind: "route-add", Args: backend.plan.Families[0].SetupRoute[0]}
	if err := backend.Commit(context.Background(), lease, first); err != nil {
		t.Fatal(err)
	}
	simulateRoutingWorkerCrash(backend)
	reopened := openJournal(t, directory, kernel)
	if _, err := reopened.Claim(context.Background(), durableOptions()); err == nil {
		t.Fatal("claimed over abandoned session")
	}
	if err := reopened.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, op := range kernel.calls[1:] {
		if op.Kind == "route-add" || op.Kind == "restore" || op.Kind == "attach" {
			t.Fatal("recovery enabled new networking")
		}
	}
	lease, err = reopened.Claim(context.Background(), durableOptions())
	if err != nil || lease == "" {
		t.Fatal(err)
	}
	if err := reopened.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestUnknownOperationRejectedWithoutKernelMutation(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	lease, err := backend.Claim(context.Background(), durableOptions())
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []routingOperation{
		{Family: 4, Kind: "route-add", Args: []string{"/system/bin/sh", "-c", "touch /tmp/unowned"}},
		{Family: 4, Kind: "restore", Payload: "*filter\n-F OUTPUT\nCOMMIT\n"},
		{Family: 6, Kind: "attach", Args: backend.plan.Families[0].SetupRoute[0]},
	} {
		if err := backend.Commit(context.Background(), lease, op); err == nil {
			t.Fatal("unowned command accepted")
		}
	}
	if len(kernel.calls) != 0 {
		t.Fatal("kernel called for rejected operation")
	}
	if err := backend.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.Close()
}
func TestCorruptOrTamperedJournalPreserved(t *testing.T) {
	for _, corrupt := range []string{"truncated", "unknown-command", "unknown-field"} {
		t.Run(corrupt, func(t *testing.T) {
			directory := t.TempDir()
			backend := openJournal(t, directory, &journalKernel{})
			if _, err := backend.Claim(context.Background(), durableOptions()); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "routing.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if corrupt == "truncated" {
				raw = raw[:12]
			} else {
				var object map[string]any
				if err := json.Unmarshal(raw, &object); err != nil {
					t.Fatal(err)
				}
				switch corrupt {
				case "unknown-command":
					object["intents"] = []routingOperation{{Family: 4, Kind: "restore", Payload: "arbitrary command"}}
				case "unknown-field":
					object["shell"] = "arbitrary"
				}
				raw, err = json.Marshal(object)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			simulateRoutingWorkerCrash(backend)
			if _, err := openDurableRoutingBackend(directory, []byte(durablePolicy), durableOptions(), &journalKernel{}); err == nil {
				t.Fatal("invalid journal accepted")
			}
			kept, err := os.ReadFile(path)
			if err != nil || string(kept) != string(raw) {
				t.Fatal("damaged journal was changed")
			}
		})
	}
}
func TestRecoverSucceedsAcrossOTAPlanDigestMismatch(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	if _, err := backend.Claim(context.Background(), durableOptions()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "routing.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err := json.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	object["plan_digest"] = strings.Repeat("0", 64)
	raw, err = json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	simulateRoutingWorkerCrash(backend)
	reopened := openJournal(t, directory, kernel)
	if _, err := reopened.Claim(context.Background(), durableOptions()); err == nil {
		t.Fatal("claimed over unrecovered OTA lease")
	}
	if err := reopened.Recover(context.Background()); err != nil {
		t.Fatalf("Recover failed across PlanDigest mismatch: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("routing.json not removed after OTA recovery")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestStaleJournalClearedAfterRebootWhenKernelAbsent(t *testing.T) {
	origBootID := readBootID
	defer func() { readBootID = origBootID }()
	readBootID = func() string { return "boot-1" }

	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	if _, err := backend.Claim(context.Background(), durableOptions()); err != nil {
		t.Fatal(err)
	}
	simulateRoutingWorkerCrash(backend)

	// Simulate reboot with absent kernel state -> stale routing.json auto-cleared.
	readBootID = func() string { return "boot-2" }
	reopened := openJournal(t, directory, kernel)
	if reopened.record != nil {
		t.Fatal("stale journal was not cleared after reboot")
	}
	if _, err := os.Stat(filepath.Join(directory, "routing.json")); !os.IsNotExist(err) {
		t.Fatal("stale routing.json still on disk after reboot")
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestClaimWorksWithCoreAliveCallback(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	opts := durableOptions()
	opts.CoreAlive = func() error { return nil }
	kernel := &journalKernel{t: t, directory: directory}
	backend, err := openDurableRoutingBackend(directory, []byte(durablePolicy), opts, kernel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Claim(context.Background(), opts); err != nil {
		t.Fatalf("Claim failed when CoreAlive is set: %v", err)
	}
	if err := backend.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestLostReplyLeavesIntentForRestartRecovery(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{fail: true}
	backend := openJournal(t, directory, kernel)
	lease, err := backend.Claim(context.Background(), durableOptions())
	if err != nil {
		t.Fatal(err)
	}
	op := routingOperation{Family: 4, Kind: "route-add", Args: backend.plan.Families[0].SetupRoute[0]}
	if err := backend.Commit(context.Background(), lease, op); err == nil {
		t.Fatal("missing ambiguous result")
	}
	simulateRoutingWorkerCrash(backend)
	kernel.fail = false
	reopened := openJournal(t, directory, kernel)
	if len(reopened.record.Intents) != 1 {
		t.Fatal("lost intent")
	}
	if err := reopened.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	reopened.Close()
}
func TestUnverifiedCleanupRetainsDurableLease(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{present: true}
	backend := openJournal(t, directory, kernel)
	lease, err := backend.Claim(context.Background(), durableOptions())
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Release(context.Background(), lease); err == nil {
		t.Fatal("released live resources")
	}
	if _, err := os.Stat(filepath.Join(directory, "routing.json")); err != nil {
		t.Fatal("lost recovery journal")
	}
	kernel.present = false
	if err := backend.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.Close()
}
func TestDuplicateCleanupIntentDoesNotGrowJournal(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	lease, err := backend.Claim(context.Background(), durableOptions())
	if err != nil {
		t.Fatal(err)
	}
	op := routingOperation{Family: 4, Kind: "detach", Args: backend.plan.Families[0].Detach[0]}
	for i := 0; i < 10; i++ {
		if err := backend.Commit(context.Background(), lease, op); err != nil {
			t.Fatal(err)
		}
	}
	if len(backend.record.Intents) != 1 {
		t.Fatal("retry grew intent history")
	}
	if err := backend.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.Close()
}
func TestForeignLeaseAndMutableOptionsCannotChangeSession(t *testing.T) {
	directory := t.TempDir()
	kernel := &journalKernel{}
	backend := openJournal(t, directory, kernel)
	invalid := durableOptions()
	invalid.Table++
	if _, err := backend.Claim(context.Background(), invalid); err == nil {
		t.Fatal("different options accepted")
	}
	if _, err := backend.Claim(context.Background(), durableOptions()); err != nil {
		t.Fatal(err)
	}
	if err := backend.Release(context.Background(), "foreign"); err == nil {
		t.Fatal("foreign owner released lease")
	}
	if err := backend.Prepare([]byte(durablePolicy), invalid); err == nil {
		t.Fatal("reconfigured active lease")
	}
	if err := backend.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	backend.Close()
}
