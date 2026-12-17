// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDaemonStatusReportsStealthDefaults(t *testing.T) {
	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3003)
	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp statusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if resp.State != stateStopped {
		t.Fatalf("expected state=stopped, got %s", resp.State)
	}
	if resp.StealthSummary.UsesVpnService || resp.StealthSummary.CreatesTunIf || resp.StealthSummary.SetsHttpProxy {
		t.Fatalf("stealth invariants violated: %+v", resp.StealthSummary)
	}
	if resp.StealthSummary.TProxyFwmark != "0x10000000/0x10000000" {
		t.Fatalf("unexpected fwmark: %s", resp.StealthSummary.TProxyFwmark)
	}
}

func TestDaemonStartRejectsInvalidPolicy(t *testing.T) {
	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3003)
	body := `{"profile_id":"p1","profile_yaml":"proxies: []","policy":{"version":99,"mode":"bad","rules":[]}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/start", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid policy, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestEnsureCoreHomeSeedsGeoDatabases(t *testing.T) {
	stateDir := t.TempDir()
	seedDir := t.TempDir()
	for _, name := range []string{"geoip.metadb", "GeoIP.dat", "GeoSite.dat"} {
		if err := os.WriteFile(filepath.Join(seedDir, name), []byte("seed-"+name), 0o644); err != nil {
			t.Fatalf("write seed %s: %v", name, err)
		}
	}

	sup := newCoreSupervisor("/nonexistent/core", stateDir, 3004, 3004)
	sup.geoSeedDir = seedDir

	// Pre-create one existing file to ensure seeding never overwrites user-updated databases.
	if err := os.MkdirAll(sup.coreHomeDir(), 0o770); err != nil {
		t.Fatalf("mkdir core-home: %v", err)
	}
	existingPath := filepath.Join(sup.coreHomeDir(), "GeoSite.dat")
	if err := os.WriteFile(existingPath, []byte("custom-geosite"), 0o660); err != nil {
		t.Fatalf("write existing geosite: %v", err)
	}

	if err := sup.ensureCoreHome(); err != nil {
		t.Fatalf("ensureCoreHome: %v", err)
	}

	gotMMDB, err := os.ReadFile(filepath.Join(sup.coreHomeDir(), "geoip.metadb"))
	if err != nil || string(gotMMDB) != "seed-geoip.metadb" {
		t.Fatalf("expected seeded geoip.metadb, got %q (err=%v)", string(gotMMDB), err)
	}
	gotGeoIP, err := os.ReadFile(filepath.Join(sup.coreHomeDir(), "GeoIP.dat"))
	if err != nil || string(gotGeoIP) != "seed-GeoIP.dat" {
		t.Fatalf("expected seeded GeoIP.dat, got %q (err=%v)", string(gotGeoIP), err)
	}
	gotGeoSite, err := os.ReadFile(existingPath)
	if err != nil || string(gotGeoSite) != "custom-geosite" {
		t.Fatalf("expected existing GeoSite.dat preserved, got %q (err=%v)", string(gotGeoSite), err)
	}
}

func TestPeerAuthMiddlewareAndAllowedUIDs(t *testing.T) {
	for _, uid := range []uint32{0, 1000, 10000, 10245} {
		if !isAllowedPeerUID(uid) {
			t.Fatalf("expected uid %d to be allowed", uid)
		}
	}
	for _, uid := range []uint32{1, 1001, 2000, 9999} {
		if isAllowedPeerUID(uid) {
			t.Fatalf("expected uid %d to be rejected", uid)
		}
	}

	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3004)
	handler := srv.routes()

	req := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req = req.WithContext(context.WithValue(req.Context(), peerCredContextKey{}, &syscall.Ucred{Uid: 2000, Gid: 2000, Pid: 1234}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for uid 2000, got %d: %s", rec.Code, rec.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodGet, "/v1/status", nil)
	req2 = req2.WithContext(context.WithValue(req2.Context(), peerCredContextKey{}, &syscall.Ucred{Uid: 10123, Gid: 10123, Pid: 1235}))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for uid 10123, got %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestRecoverRejectsWhileRunningOrStarting(t *testing.T) {
	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3004)

	for _, st := range []daemonState{stateStarting, stateRunning, stateStopping} {
		srv.mu.Lock()
		srv.state = st
		srv.mu.Unlock()

		req := httptest.NewRequest(http.MethodPost, "/v1/recover", nil)
		rec := httptest.NewRecorder()
		srv.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected 409 for recover in state %s, got %d: %s", st, rec.Code, rec.Body.String())
		}
	}
}

func TestStartCompileFailureDoesNotClobberRunningState(t *testing.T) {
	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3004)
	srv.mu.Lock()
	srv.state = stateRunning
	srv.profileID = "healthy-profile"
	srv.mu.Unlock()

	body := `{"profile_id":"bad","profile_yaml":"proxies: []","policy":{"version":1,"mode":"default-direct","rules":[]}}`
	req := httptest.NewRequest(http.MethodPost, "/v1/start", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on compile failure, got %d: %s", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	gotState := srv.state
	gotProfile := srv.profileID
	srv.mu.Unlock()
	if gotState != stateRunning || gotProfile != "healthy-profile" {
		t.Fatalf("pre-flight compile failure clobbered running state: state=%s profile=%s", gotState, gotProfile)
	}
}

func TestCoreProxyPreservesEncodedSlash(t *testing.T) {
	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3004)
	if err := os.MkdirAll(srv.core.coreHomeDir(), 0o770); err != nil {
		t.Fatalf("mkdir core-home: %v", err)
	}

	var gotRequestURI string
	ln, err := net.Listen("unix", srv.core.coreSocketPath())
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	backend := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRequestURI = r.RequestURI
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}),
	}
	go backend.Serve(ln)
	defer backend.Close()

	req := httptest.NewRequest(http.MethodGet, "http://daemon.local/v1/core/proxies/HK%2F01?delay=1", nil)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from core proxy, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotRequestURI != "/proxies/HK%2F01?delay=1" {
		t.Fatalf("expected preserved RawPath /proxies/HK%%2F01?delay=1, got %q", gotRequestURI)
	}
}

func TestCoreReloadUsesUDSPutConfigs(t *testing.T) {
	dir := t.TempDir()
	sup := newCoreSupervisor("/nonexistent/core", dir, 3004, 3004)
	if err := os.MkdirAll(sup.coreHomeDir(), 0o770); err != nil {
		t.Fatalf("mkdir core-home: %v", err)
	}

	var (
		gotMethod string
		gotURI    string
		gotBody   map[string]string
	)
	ln, err := net.Listen("unix", sup.coreSocketPath())
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	backend := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotMethod = r.Method
			gotURI = r.RequestURI
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotBody)
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go backend.Serve(ln)
	defer backend.Close()

	// Simulate a running core process.
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dummy sleep: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	sup.mu.Lock()
	sup.cmd = cmd
	sup.pid = cmd.Process.Pid
	sup.mu.Unlock()

	if err := sup.Reload(context.Background(), []byte("mode: rule\n")); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if gotMethod != http.MethodPut || gotURI != "/configs?force=true" {
		t.Fatalf("expected PUT /configs?force=true, got %s %s", gotMethod, gotURI)
	}
	if gotBody["path"] != sup.compiledConfigPath() {
		t.Fatalf("expected path=%q, got %q", sup.compiledConfigPath(), gotBody["path"])
	}
}

func TestCoreUnexpectedExitNotifiesDaemonAndCancelsRoute(t *testing.T) {
	dir := t.TempDir()
	srv := newDaemonServer(dir, "/nonexistent/core", 3004, 3004)
	if err := os.MkdirAll(srv.core.coreHomeDir(), 0o770); err != nil {
		t.Fatalf("mkdir core-home: %v", err)
	}
	readyPath := srv.core.coreReadyPath()
	if err := os.WriteFile(readyPath, []byte(`{"version":1}`), 0o660); err != nil {
		t.Fatalf("write ready file: %v", err)
	}

	routeCtx, routeCancel := context.WithCancel(context.Background())
	srv.mu.Lock()
	srv.state = stateRunning
	srv.routeCancel = routeCancel
	srv.mu.Unlock()

	srv.handleCoreUnexpectedExit(io.ErrUnexpectedEOF)

	select {
	case <-routeCtx.Done():
	case <-time.After(time.Second):
		t.Fatalf("expected routeCtx to be canceled on unexpected core exit")
	}
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("expected core-ready.json to be removed, stat err=%v", err)
	}
	srv.mu.Lock()
	st := srv.state
	lastErr := srv.lastError
	srv.mu.Unlock()
	if st != stateError || lastErr == "" {
		t.Fatalf("expected state=error with lastError, got state=%s lastError=%q", st, lastErr)
	}
}
