// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"aurora-proxy-daemon/policy"
)

type daemonState string

const (
	stateStopped  daemonState = "stopped"
	stateStarting daemonState = "starting"
	stateRunning  daemonState = "running"
	stateStopping daemonState = "stopping"
	stateError    daemonState = "error"
)

type startRequest struct {
	ProfileID           string          `json:"profile_id"`
	ProfileYAML         string          `json:"profile_yaml"`
	Subscription        bool            `json:"subscription"`
	Overrides           json.RawMessage `json:"overrides,omitempty"`
	Policy              json.RawMessage `json:"policy"`
	ApplicationUIDs     []int           `json:"application_uids"`
	ExemptUIDs          []int           `json:"exempt_uids"`
	FirewallBlockedUIDs []int           `json:"firewall_blocked_uids,omitempty"`
	BypassNetworks      []string        `json:"bypass_networks"`
	SkipRouting         bool            `json:"skip_routing,omitempty"` // testing/core-only fallback
}

type reloadRequest struct {
	ProfileYAML  string          `json:"profile_yaml"`
	Subscription bool            `json:"subscription"`
	Overrides    json.RawMessage `json:"overrides,omitempty"`
}

type inspectRequest struct {
	ProfileYAML  string `json:"profile_yaml"`
	Subscription bool   `json:"subscription"`
}

type compileRequest struct {
	ProfileYAML  string          `json:"profile_yaml"`
	Subscription bool            `json:"subscription"`
	Overrides    json.RawMessage `json:"overrides,omitempty"`
	Validate     bool            `json:"validate"`
}

type statusResponse struct {
	State          daemonState         `json:"state"`
	ProfileID      string              `json:"profile_id,omitempty"`
	CoreRunning    bool                `json:"core_running"`
	CorePID        int                 `json:"core_pid,omitempty"`
	CoreUptimeSec  int64               `json:"core_uptime_sec"`
	RoutingActive  bool                `json:"routing_active"`
	RouteTable     int                 `json:"route_table,omitempty"`
	RulePriority   int                 `json:"rule_priority,omitempty"`
	StealthSummary stealthInfo         `json:"stealth"`
	Capabilities   policy.Capabilities `json:"capabilities"`
	LastError      string              `json:"last_error,omitempty"`
}

type stealthInfo struct {
	UsesVpnService bool   `json:"uses_vpn_service"`
	CreatesTunIf   bool   `json:"creates_tun_interface"`
	SetsHttpProxy  bool   `json:"sets_global_http_proxy"`
	TProxyFwmark   string `json:"tproxy_fwmark"`
}

type daemonServer struct {
	stateDir string
	core     *coreSupervisor

	lifecycleMu   sync.Mutex
	mu            sync.Mutex
	state         daemonState
	profileID     string
	routingActive bool
	routeTable    int
	rulePriority  int
	lastError     string
	routeCancel   context.CancelFunc
	routeDone     chan error
	dnsPort       int // 0 = default, -1 = core DNS disabled (no redirect)

	coreTransport *http.Transport
	coreProxy     *httputil.ReverseProxy
}

func newDaemonServer(stateDir, coreBin string, coreUID, coreGID int) *daemonServer {
	sup := newCoreSupervisor(coreBin, stateDir, coreUID, coreGID)
	d := &daemonServer{
		stateDir: stateDir,
		core:     sup,
		state:    stateStopped,
	}
	// Without this callback a crashed core leaves TPROXY rules attached and the phone offline.
	sup.onExit = d.handleCoreUnexpectedExit
	target, _ := url.Parse("http://aurora-core.local")
	rp := httputil.NewSingleHostReverseProxy(target)
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sup.coreSocketPath())
		},
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	rp.Transport = transport
	rp.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "core unreachable: " + err.Error()})
	}
	d.coreTransport = transport
	d.coreProxy = rp
	return d
}

func (d *daemonServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", d.handleStatus)
	mux.HandleFunc("POST /v1/start", d.handleStart)
	mux.HandleFunc("POST /v1/stop", d.handleStop)
	mux.HandleFunc("POST /v1/reload", d.handleReload)
	mux.HandleFunc("POST /v1/routing/refresh", d.handleRefreshRouting)
	mux.HandleFunc("POST /v1/profile/inspect", d.handleInspect)
	mux.HandleFunc("POST /v1/profile/compile", d.handleCompile)
	mux.HandleFunc("POST /v1/recover", d.handleRecover)
	mux.HandleFunc("/v1/core/", d.handleCoreProxy)
	return peerAuthMiddleware(mux)
}

func (d *daemonServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	running, pid, uptime, coreErr := d.core.Status()
	caps := policy.ProbeCapabilities(r.Context())

	d.mu.Lock()
	resp := statusResponse{
		State:         d.state,
		ProfileID:     d.profileID,
		CoreRunning:   running,
		CorePID:       pid,
		CoreUptimeSec: uptime,
		RoutingActive: d.routingActive,
		RouteTable:    d.routeTable,
		RulePriority:  d.rulePriority,
		Capabilities:  caps,
		LastError:     d.lastError,
		StealthSummary: stealthInfo{
			UsesVpnService: false,
			CreatesTunIf:   false,
			SetsHttpProxy:  false,
			TProxyFwmark:   "0x10000000/0x10000000",
		},
	}
	if resp.LastError == "" && coreErr != "" {
		resp.LastError = coreErr
	}
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, resp)
}

func (d *daemonServer) handleStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.ProfileYAML) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "profile_yaml is required"})
		return
	}

	// Validate per-app policy before touching core or routing.
	policyRaw := req.Policy
	if len(bytesTrimSpace(policyRaw)) == 0 {
		policyRaw = json.RawMessage(`{"version":1,"mode":"default-direct","rules":[]}`)
	}
	normalizedPolicy, err := policy.Normalize(policyRaw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid policy: " + err.Error()})
		return
	}

	bypassPrefixes := make([]netip.Prefix, 0, len(req.BypassNetworks))
	for _, cidr := range req.BypassNetworks {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid bypass CIDR: " + cidr})
			return
		}
		bypassPrefixes = append(bypassPrefixes, p)
	}

	compiled, err := d.core.CompileProfile(r.Context(), []byte(req.ProfileYAML), req.Subscription, req.Overrides, true)
	if err != nil {
		if !isOfflineRetryableCompileError(err) {
			// Surface syntax/schema/missing-proxy errors directly instead of letting the core exit later.
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "profile compile failed: " + err.Error()})
			return
		}
		// Fall back to offline structural compilation when `--validate` fails due to missing
		// geodata / unreachable remote rule-providers so an offline device can still start.
		var offlineErr error
		compiled, offlineErr = d.core.CompileProfile(r.Context(), []byte(req.ProfileYAML), req.Subscription, req.Overrides, false)
		if offlineErr != nil {
			// Pre-flight compile failure must not clobber an already running healthy session.
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": "profile compile failed: " + err.Error()})
			return
		}
	}

	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()

	dnsPort := 0
	if !dnsEnabledInProfile(compiled) {
		dnsPort = -1
	}

	d.mu.Lock()
	if d.state == stateStarting || d.state == stateStopping {
		d.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "daemon transition already in progress"})
		return
	}
	coreAlive, _, _, _ := d.core.Status()
	if d.state == stateRunning || d.state == stateError || coreAlive {
		d.mu.Unlock()
		// Clean stop first before restarting with new profile/policy.
		if err := d.stopInternal(r.Context()); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to stop active session: " + err.Error()})
			return
		}
		d.mu.Lock()
	}
	d.state = stateStarting
	d.lastError = ""
	d.mu.Unlock()

	pid, err := d.core.Start(r.Context(), compiled)
	if err != nil {
		d.setError(err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	if !req.SkipRouting {
		opts := policy.RoutingOptions{
			CoreUID:             d.core.coreUID,
			ExemptUIDs:          req.ExemptUIDs,
			ApplicationUIDs:     req.ApplicationUIDs,
			FirewallBlockedUIDs: req.FirewallBlockedUIDs,
			Bypass:              bypassPrefixes,
			DNSPort:             dnsPort,
			CoreAlive:           d.core.Alive,
		}
		routeCtx, routeCancel := context.WithCancel(context.Background())
		routeDone := make(chan error, 1)
		readyCh := make(chan struct{})
		var readyOnce sync.Once
		readyFile, readySession := d.core.readiness()

		// Publish cancel/done before starting the goroutine so an unexpected core exit
		// during activation can cancel routing immediately.
		d.mu.Lock()
		d.routeCancel = routeCancel
		d.routeDone = routeDone
		d.mu.Unlock()

		go func() {
			err := policy.RunSession(
				routeCtx,
				normalizedPolicy,
				opts,
				pid,
				d.core.coreBin,
				readyFile,
				readySession,
				filepath.Join(d.stateDir, "routing"),
				func(table, prio int) {
					d.mu.Lock()
					d.routeTable = table
					d.rulePriority = prio
					d.routingActive = true
					d.mu.Unlock()
				},
				func() {
					d.mu.Lock()
					d.routingActive = true
					d.mu.Unlock()
					readyOnce.Do(func() { close(readyCh) })
				},
			)
			d.mu.Lock()
			d.routingActive = false
			d.routeTable = 0
			d.rulePriority = 0
			if d.routeDone == routeDone {
				d.routeCancel = nil
				d.routeDone = nil
			}
			failed := err != nil && !errors.Is(err, context.Canceled)
			if failed {
				d.lastError = err.Error()
				d.state = stateError
			}
			d.mu.Unlock()
			if failed {
				// Routing is gone; do not leave an orphan core running.
				_ = d.core.Stop()
				if d.coreTransport != nil {
					d.coreTransport.CloseIdleConnections()
				}
			}
			routeDone <- err
			close(routeDone)
		}()

		select {
		case <-readyCh:
		case err := <-routeDone:
			routeCancel()
			_ = d.core.Stop()
			if err == nil {
				err = errors.New("routing session exited prematurely")
			}
			d.setError(err)
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "routing activation failed: " + err.Error()})
			return
		case <-time.After(15 * time.Second):
			routeCancel()
			<-routeDone
			_ = d.core.Stop()
			err := errors.New("timed out activating TPROXY routing")
			d.setError(err)
			writeJSON(w, http.StatusGatewayTimeout, map[string]any{"error": err.Error()})
			return
		}
	}

	d.mu.Lock()
	d.dnsPort = dnsPort
	d.state = stateRunning
	d.profileID = req.ProfileID
	d.lastError = ""
	d.mu.Unlock()

	d.handleStatus(w, r)
}

func (d *daemonServer) handleStop(w http.ResponseWriter, r *http.Request) {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if err := d.stopInternal(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	d.handleStatus(w, r)
}

func (d *daemonServer) stopInternal(ctx context.Context) error {
	d.mu.Lock()
	if alive, _, _, _ := d.core.Status(); d.state == stateStopped && !alive {
		d.mu.Unlock()
		return nil
	}
	d.state = stateStopping
	cancel := d.routeCancel
	done := d.routeDone
	d.routeCancel = nil
	d.routeDone = nil
	d.mu.Unlock()

	// Always remove OUTPUT/PREROUTING/ip-rule FIRST before terminating core.
	var routeErr error
	if cancel != nil {
		cancel()
		if done != nil {
			select {
			case err := <-done:
				if err != nil && !errors.Is(err, context.Canceled) {
					routeErr = err
				}
			case <-time.After(35 * time.Second):
				routeErr = errors.New("timed out waiting for routing teardown")
			}
		}
	}

	coreErr := d.core.Stop()
	if d.coreTransport != nil {
		d.coreTransport.CloseIdleConnections()
	}
	combined := errors.Join(routeErr, coreErr)

	d.mu.Lock()
	d.routingActive = false
	d.routeTable = 0
	d.rulePriority = 0
	if combined != nil {
		d.state = stateError
		d.lastError = combined.Error()
	} else {
		d.state = stateStopped
		d.lastError = ""
	}
	d.mu.Unlock()
	return combined
}

func (d *daemonServer) handleCoreUnexpectedExit(err error) {
	_ = os.Remove(d.core.coreReadyPath())
	d.mu.Lock()
	cancel := d.routeCancel
	if d.state == stateRunning || d.state == stateStarting {
		d.state = stateError
		if err != nil {
			d.lastError = "core exited unexpectedly: " + err.Error()
		} else {
			d.lastError = "core exited unexpectedly"
		}
	}
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if d.coreTransport != nil {
		d.coreTransport.CloseIdleConnections()
	}
}

func (d *daemonServer) handleReload(w http.ResponseWriter, r *http.Request) {
	var req reloadRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	compiled, err := d.core.CompileProfile(r.Context(), []byte(req.ProfileYAML), req.Subscription, req.Overrides, true)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	if err := d.core.Reload(r.Context(), compiled); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	newDnsPort := 0
	if !dnsEnabledInProfile(compiled) {
		newDnsPort = -1
	}
	d.mu.Lock()
	dnsChanged := d.dnsPort != newDnsPort
	d.dnsPort = newDnsPort
	d.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"reloaded": true, "dns_changed": dnsChanged})
}

func (d *daemonServer) handleRefreshRouting(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	policyRaw := req.Policy
	if len(bytesTrimSpace(policyRaw)) == 0 {
		policyRaw = json.RawMessage(`{"version":1,"mode":"default-direct","rules":[]}`)
	}
	normalizedPolicy, err := policy.Normalize(policyRaw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid policy: " + err.Error()})
		return
	}
	bypassPrefixes := make([]netip.Prefix, 0, len(req.BypassNetworks))
	for _, cidr := range req.BypassNetworks {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid bypass CIDR: " + cidr})
			return
		}
		bypassPrefixes = append(bypassPrefixes, p)
	}

	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()

	coreAlive, pid, _, _ := d.core.Status()
	d.mu.Lock()
	running := d.state == stateRunning && coreAlive && pid > 0
	cancel := d.routeCancel
	done := d.routeDone
	dnsPort := d.dnsPort
	d.mu.Unlock()
	if !running {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "proxy is not running"})
		return
	}

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}

	opts := policy.RoutingOptions{
		CoreUID:             d.core.coreUID,
		ExemptUIDs:          req.ExemptUIDs,
		ApplicationUIDs:     req.ApplicationUIDs,
		FirewallBlockedUIDs: req.FirewallBlockedUIDs,
		Bypass:              bypassPrefixes,
		DNSPort:             dnsPort,
		CoreAlive:           d.core.Alive,
	}
	routeCtx, routeCancel := context.WithCancel(context.Background())
	routeDone := make(chan error, 1)
	readyCh := make(chan struct{})
	var readyOnce sync.Once

	d.mu.Lock()
	d.routeCancel = routeCancel
	d.routeDone = routeDone
	d.mu.Unlock()

	readyFile, readySession := d.core.readiness()
	go func() {
		err := policy.RunSession(
			routeCtx,
			normalizedPolicy,
			opts,
			pid,
			d.core.coreBin,
			readyFile,
			readySession,
			filepath.Join(d.stateDir, "routing"),
			func(table, prio int) {
				d.mu.Lock()
				d.routeTable = table
				d.rulePriority = prio
				d.routingActive = true
				d.mu.Unlock()
			},
			func() {
				d.mu.Lock()
				d.routingActive = true
				d.mu.Unlock()
				readyOnce.Do(func() { close(readyCh) })
			},
		)
		d.mu.Lock()
		d.routingActive = false
		d.routeTable = 0
		d.rulePriority = 0
		if d.routeDone == routeDone {
			d.routeCancel = nil
			d.routeDone = nil
		}
		failed := err != nil && !errors.Is(err, context.Canceled)
		if failed {
			d.lastError = err.Error()
			d.state = stateError
		}
		d.mu.Unlock()
		if failed {
			_ = d.core.Stop()
			if d.coreTransport != nil {
				d.coreTransport.CloseIdleConnections()
			}
		}
		routeDone <- err
		close(routeDone)
	}()

	select {
	case <-readyCh:
		d.handleStatus(w, r)
	case err := <-routeDone:
		if err == nil {
			err = errors.New("routing session exited prematurely")
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
	case <-r.Context().Done():
		writeJSON(w, http.StatusRequestTimeout, map[string]any{"error": "routing refresh canceled"})
	}
}

func (d *daemonServer) handleInspect(w http.ResponseWriter, r *http.Request) {
	var req inspectRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	raw, err := d.core.InspectProfile(r.Context(), []byte(req.ProfileYAML), req.Subscription)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (d *daemonServer) handleCompile(w http.ResponseWriter, r *http.Request) {
	var req compileRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	compiled, err := d.core.CompileProfile(r.Context(), []byte(req.ProfileYAML), req.Subscription, req.Overrides, req.Validate)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"compiled_yaml": string(compiled)})
}

func (d *daemonServer) handleRecover(w http.ResponseWriter, r *http.Request) {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	d.mu.Lock()
	st := d.state
	d.mu.Unlock()
	if st == stateStarting || st == stateRunning || st == stateStopping {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "cannot recover while daemon is " + string(st)})
		return
	}
	if err := policy.Recover(r.Context(), filepath.Join(d.stateDir, "routing")); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovered": true})
}

// handleCoreProxy transparently forwards HTTP REST and WebSocket upgrade requests
// from /v1/core/<path> to Mihomo's Unix Domain Socket controller.
func (d *daemonServer) handleCoreProxy(w http.ResponseWriter, r *http.Request) {
	subpath := strings.TrimPrefix(r.URL.Path, "/v1/core")
	if subpath == "" {
		subpath = "/"
	}
	rawSubpath := ""
	if r.URL.RawPath != "" {
		rawSubpath = strings.TrimPrefix(r.URL.RawPath, "/v1/core")
		if rawSubpath == "" {
			rawSubpath = "/"
		}
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		d.proxyWebSocket(w, r, subpath)
		return
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path = subpath
	r2.URL.RawPath = rawSubpath
	r2.RequestURI = ""
	d.coreProxy.ServeHTTP(w, r2)
}

func (d *daemonServer) proxyWebSocket(w http.ResponseWriter, r *http.Request, subpath string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hijacking not supported"})
		return
	}
	backendConn, err := net.DialTimeout("unix", d.core.coreSocketPath(), 5*time.Second)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "core websocket unreachable: " + err.Error()})
		return
	}
	defer backendConn.Close()

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	r2 := r.Clone(r.Context())
	r2.URL.Path = subpath
	r2.RequestURI = ""
	if err := r2.Write(backendConn); err != nil {
		return
	}
	// Flush any buffered bytes from the client.
	if clientBuf.Reader.Buffered() > 0 {
		if _, err := io.CopyN(backendConn, clientBuf, int64(clientBuf.Reader.Buffered())); err != nil {
			return
		}
	}

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(backendConn, bufio.NewReader(clientConn))
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(clientConn, backendConn)
		errCh <- err
	}()
	<-errCh
}

func (d *daemonServer) setError(err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.state = stateError
	if err != nil {
		d.lastError = err.Error()
	}
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 10*1024*1024))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func bytesTrimSpace(raw []byte) []byte {
	return []byte(strings.TrimSpace(string(raw)))
}

func checkNoLocalError(err error) bool {
	return err == nil || errors.Is(err, os.ErrNotExist)
}

func isOfflineRetryableCompileError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"dial disallowed",
		"timeout",
		"deadline exceeded",
		"no such host",
		"connection refused",
		"network is unreachable",
		"geoip",
		"geosite",
		"mmdb",
		"provider",
		"配置校验超时",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// dnsEnabledInProfile reports whether the compiled Mihomo profile runs its DNS server.
// When the profile disables it, the daemon must not redirect port 53 to it, or every
// lookup on the phone is black-holed.
func dnsEnabledInProfile(compiled []byte) bool {
	inDNS := false
	for _, line := range strings.Split(string(compiled), "\n") {
		trimmed := strings.TrimRight(line, " \t\r")
		if trimmed == "" || strings.HasPrefix(strings.TrimSpace(trimmed), "#") {
			continue
		}
		if !strings.HasPrefix(trimmed, " ") && !strings.HasPrefix(trimmed, "\t") {
			inDNS = trimmed == "dns:"
			continue
		}
		if inDNS {
			switch strings.TrimSpace(trimmed) {
			case "enable: false", "enable: \"false\"", "enable: 'false'":
				return false
			}
		}
	}
	return true
}
