// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/updater"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/rules/provider"
	"go.uber.org/automaxprocs/maxprocs"
)

func main() {
	// Android system CA certificates live under Conscrypt APEX / system/etc/security/cacerts
	// rather than Linux /etc/ssl/certs. Ensure Go's pure-Go x509 verifier finds them.
	if os.Getenv("SSL_CERT_DIR") == "" {
		_ = os.Setenv("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts")
	}
	_, _ = maxprocs.Set(maxprocs.Logger(func(string, ...any) {}))

	// Install defensive resolver guard BEFORE compile/inspect so `--validate` never
	// hangs trying to download missing Geo/ruleset files over direct internet.
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		return nil, fmt.Errorf("direct net.DefaultResolver dial disallowed in aurora_proxy_core")
	}

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "compile":
			os.Exit(runCompileSubcommand(os.Args[2:]))
		case "inspect":
			os.Exit(runInspectSubcommand(os.Args[2:]))
		case "convert-ruleset":
			provider.ConvertMain(os.Args[2:])
			return
		}
	}

	var (
		homeDir                string
		configFile             string
		externalControllerUnix string
		geodataMode            bool
		testConfig             bool
		showVersion            bool
	)
	fs := flag.NewFlagSet("aurora_proxy_core", flag.ExitOnError)
	fs.StringVar(&homeDir, "d", os.Getenv("CLASH_HOME_DIR"), "configuration directory")
	fs.StringVar(&configFile, "f", os.Getenv("CLASH_CONFIG_FILE"), "configuration file")
	fs.StringVar(&externalControllerUnix, "ext-ctl-unix", os.Getenv("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX"), "unix socket path for external controller")
	fs.BoolVar(&geodataMode, "m", false, "enable geodata mode")
	fs.BoolVar(&testConfig, "t", false, "test configuration and exit")
	fs.BoolVar(&showVersion, "v", false, "show core version")
	_ = fs.Parse(os.Args[1:])

	if showVersion {
		fmt.Printf("AuroraProxy Core (Mihomo %s %s %s)\n", C.Version, runtime.GOOS, runtime.GOARCH)
		if tags := features.Tags(); len(tags) != 0 {
			fmt.Printf("Tags: %s\n", strings.Join(tags, ", "))
		}
		return
	}

	if homeDir != "" {
		if !filepath.IsAbs(homeDir) {
			if cwd, err := os.Getwd(); err == nil {
				homeDir = filepath.Join(cwd, homeDir)
			}
		}
		C.SetHomeDir(homeDir)
	}
	if geodataMode {
		geodata.SetGeodataMode(true)
	}
	if configFile != "" {
		if !filepath.IsAbs(configFile) {
			if cwd, err := os.Getwd(); err == nil {
				configFile = filepath.Join(cwd, configFile)
			}
		}
	} else {
		configFile = filepath.Join(C.Path.HomeDir(), C.Path.Config())
	}
	C.SetConfig(configFile)
	if err := config.Init(C.Path.HomeDir()); err != nil {
		log.Fatalln("Initial configuration directory error: %s", err.Error())
	}

	if testConfig {
		if _, err := executor.Parse(); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			os.Exit(1)
		}
		fmt.Printf("configuration file %s test is successful\n", C.Path.Config())
		return
	}

	var options []hub.Option
	if externalControllerUnix != "" {
		_ = os.Remove(externalControllerUnix)
		options = append(options, hub.WithExternalControllerUnix(externalControllerUnix))
	}
	if err := hub.Parse(nil, options...); err != nil {
		log.Fatalln("Parse config error: %s", err.Error())
	}
	if externalControllerUnix != "" {
		// 0660 allows aurora_proxy_daemon (in net_raw group, without CAP_DAC_OVERRIDE)
		// to dial core.sock while keeping all non-net_raw apps out.
		_ = os.Chmod(externalControllerUnix, 0o660)
	}
	if updater.GeoAutoUpdate() {
		updater.RegisterGeoUpdater()
	}

	// Publish a per-start readiness attestation after the inbounds are bound. The daemon's
	// health check falls back to it when /proc/self/net is not readable under the current
	// SELinux policy; the token ensures a stale file from an earlier core is never accepted.
	readyPath := filepath.Join(C.Path.HomeDir(), "core-ready.json")
	if session := os.Getenv("AURORA_PROXY_CORE_SESSION"); session != "" {
		payload, _ := json.Marshal(map[string]any{
			"version": 1,
			"session": session,
			"pid":     os.Getpid(),
			"uid":     os.Geteuid(),
		})
		tmp := readyPath + ".tmp"
		if err := os.WriteFile(tmp, payload, 0o660); err == nil {
			_ = os.Chmod(tmp, 0o660)
			if err := os.Rename(tmp, readyPath); err != nil {
				_ = os.Remove(tmp)
			} else {
				defer os.Remove(readyPath)
			}
		}
	}

	defer executor.Shutdown()

	// The daemon terminates the core by closing the core's stdin. It runs as root but has
	// no CAP_KILL against this dedicated-UID process, so signals are not a usable channel.
	var stdinClosed <-chan struct{}
	if os.Getenv("AURORA_PROXY_CORE_EXIT_ON_STDIN_EOF") == "1" {
		ch := make(chan struct{})
		go func() {
			buf := make([]byte, 64)
			for {
				if _, err := os.Stdin.Read(buf); err != nil {
					close(ch)
					return
				}
			}
		}()
		stdinClosed = ch
	}

	termSign := make(chan os.Signal, 1)
	hupSign := make(chan os.Signal, 1)
	signal.Notify(termSign, syscall.SIGINT, syscall.SIGTERM)
	signal.Notify(hupSign, syscall.SIGHUP)
	for {
		select {
		case <-termSign:
			return
		case <-stdinClosed:
			log.Infoln("daemon closed core stdin, shutting down")
			return
		case <-hupSign:
			if err := hub.Parse(nil, options...); err != nil {
				log.Errorln("Reload config error: %s", err.Error())
			} else if externalControllerUnix != "" {
				_ = os.Chmod(externalControllerUnix, 0o660)
			}
		}
	}
}

func runCompileSubcommand(args []string) int {
	// Never let Mihomo's info logs pollute stdout when compiling/validating YAML.
	log.SetLevel(log.SILENT)
	fs := flag.NewFlagSet("compile", flag.ContinueOnError)
	inputPath := fs.String("input", "", "raw profile or subscription path (default stdin)")
	outputPath := fs.String("output", "", "compiled YAML output path (default stdout)")
	overridePath := fs.String("overrides", "", "optional FlClashOverride JSON file")
	subscription := fs.Bool("subscription", false, "force V2Ray/Base64 subscription parsing")
	validate := fs.Bool("validate", false, "validate compiled YAML through Mihomo executor")
	homeDir := fs.String("d", "", "home directory for validation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(*inputPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	ov, err := loadOverrideFile(*overridePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	compiled, err := compileProfile(raw, *subscription, ov)
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if *validate {
		if *homeDir != "" {
			C.SetHomeDir(*homeDir)
		}
		if _, err := executor.ParseWithBytes(compiled); err != nil {
			fmt.Fprintf(os.Stderr, "validation failed: %v\n", err)
			return 1
		}
	}
	if *outputPath != "" {
		if err := writeAtomic(*outputPath, compiled); err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 1
		}
		return 0
	}
	_, _ = os.Stdout.Write(compiled)
	return 0
}

func runInspectSubcommand(args []string) int {
	log.SetLevel(log.SILENT)
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	inputPath := fs.String("input", "", "raw profile or subscription path (default stdin)")
	subscription := fs.Bool("subscription", false, "force V2Ray/Base64 subscription parsing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(*inputPath)
	if err != nil {
		_ = json.NewEncoder(os.Stdout).Encode(ProfileSummary{Valid: false, Error: err.Error()})
		return 1
	}
	summary := inspectProfile(raw, *subscription)
	_ = json.NewEncoder(os.Stdout).Encode(summary)
	if !summary.Valid {
		return 1
	}
	return 0
}

func readInput(path string) ([]byte, error) {
	if path == "" || path == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxProfileBytes+1))
		if err != nil || len(raw) > maxProfileBytes {
			return nil, fmt.Errorf("invalid input size")
		}
		return raw, nil
	}
	return os.ReadFile(path)
}
