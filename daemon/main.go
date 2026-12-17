// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"aurora-proxy-daemon/policy"
)

const (
	defaultStateDir = "/data/misc/aurora_proxy"
	initSocketEnv   = "ANDROID_SOCKET_aurora_proxy"
)

func main() {
	stateDir := flag.String("state-dir", defaultStateDir, "private daemon state directory")
	coreBin := flag.String("core-bin", policy.DefaultCoreExecutable, "path to aurora_proxy_core binary")
	socketPath := flag.String("socket", "", "unix socket path (ignored if ANDROID_SOCKET_aurora_proxy is set)")
	coreUID := flag.Int("core-uid", defaultCoreUID, "UID to run aurora_proxy_core under")
	coreGID := flag.Int("core-gid", defaultCoreGID, "GID to run aurora_proxy_core under")
	recoverOnly := flag.Bool("recover-only", false, "clean up any stale routing lease and exit")
	flag.Parse()

	if err := os.MkdirAll(*stateDir, 0o750); err != nil {
		fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: mkdir %s: %v\n", *stateDir, err)
		os.Exit(1)
	}
	routingDir := filepath.Join(*stateDir, "routing")
	if err := os.MkdirAll(routingDir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: mkdir %s: %v\n", routingDir, err)
		os.Exit(1)
	}
	_ = os.Chmod(routingDir, 0o700)

	// Best-effort startup recovery of any interrupted TPROXY lease from a prior crash/reboot.
	if os.Geteuid() == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := policy.Recover(ctx, routingDir)
		cancel()
		if *recoverOnly {
			if err != nil {
				fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: recover failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: startup recover warning: %v\n", err)
		}
	} else if *recoverOnly {
		fmt.Fprintln(os.Stderr, "aurora_proxy_daemon: recover-only requires root")
		os.Exit(1)
	}

	listener, err := openControlListener(*socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: open socket: %v\n", err)
		os.Exit(1)
	}
	defer listener.Close()

	daemon := newDaemonServer(*stateDir, *coreBin, *coreUID, *coreGID)
	httpServer := &http.Server{
		Handler:           daemon.routes(),
		ConnContext:       connContextWithPeerCred,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	shutdownDone := make(chan struct{})
	var shutdownTriggered atomic.Bool
	go func() {
		<-sigCh
		shutdownTriggered.Store(true)
		defer close(shutdownDone)
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		defer cancel()
		// Drain in-flight HTTP requests and reject new /v1/start calls first,
		// then tear down routing and stop core before main() exits.
		_ = httpServer.Shutdown(ctx)
		_ = daemon.stopInternal(ctx)
	}()

	if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: serve error: %v\n", err)
		os.Exit(1)
	}
	if shutdownTriggered.Load() {
		<-shutdownDone
	}
}

type peerCredContextKey struct{}

func readPeerCred(conn net.Conn) (*syscall.Ucred, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, nil
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		ucred *syscall.Ucred
		opErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		ucred, opErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return ucred, opErr
}

// isAllowedPeerUID permits root (0), system (1000), and regular Android app UIDs (>= 10000,
// where SELinux enforces aurora_proxy_socket access for platform_app), while rejecting
// untrusted non-platform system/shell UIDs such as shell (2000).
func isAllowedPeerUID(uid uint32) bool {
	return uid == 0 || uid == 1000 || uid >= 10000
}

func connContextWithPeerCred(ctx context.Context, conn net.Conn) context.Context {
	ucred, err := readPeerCred(conn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: SO_PEERCRED error: %v\n", err)
		return ctx
	}
	if ucred != nil {
		fmt.Fprintf(os.Stderr, "aurora_proxy_daemon: peer connected uid=%d gid=%d pid=%d\n", ucred.Uid, ucred.Gid, ucred.Pid)
		return context.WithValue(ctx, peerCredContextKey{}, ucred)
	}
	return ctx
}

func peerCredFromContext(ctx context.Context) (*syscall.Ucred, bool) {
	ucred, ok := ctx.Value(peerCredContextKey{}).(*syscall.Ucred)
	return ucred, ok && ucred != nil
}

func peerAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ucred, ok := peerCredFromContext(r.Context()); ok && !isAllowedPeerUID(ucred.Uid) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("unauthorized peer uid %d", ucred.Uid),
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func openControlListener(explicitPath string) (net.Listener, error) {
	if fdStr := os.Getenv(initSocketEnv); fdStr != "" {
		fd, err := strconv.Atoi(fdStr)
		if err != nil {
			return nil, fmt.Errorf("invalid %s=%q: %w", initSocketEnv, fdStr, err)
		}
		// Android init's CreateSocket binds the Unix socket without calling listen().
		if err := syscall.Listen(fd, 128); err != nil && err != syscall.EINVAL {
			return nil, fmt.Errorf("listen init socket fd %d: %w", fd, err)
		}
		file := os.NewFile(uintptr(fd), "aurora_proxy")
		if file == nil {
			return nil, fmt.Errorf("failed to wrap init socket fd %d", fd)
		}
		defer file.Close()
		return net.FileListener(file)
	}
	if explicitPath == "" {
		explicitPath = "/dev/socket/aurora_proxy"
	}
	_ = os.Remove(explicitPath)
	l, err := net.Listen("unix", explicitPath)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(explicitPath, 0o660)
	return l, nil
}
