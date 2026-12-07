package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"vial-mt/internal/adaptive"
	"vial-mt/internal/config"
	"vial-mt/internal/desync"
	"vial-mt/internal/proxy"
)

type combinedObserver struct {
	*adaptive.Controller
	desyncEngine *desync.Engine
}

func (o *combinedObserver) OnAuthPreServerHello(clientAddr *net.TCPAddr) {
	if o.desyncEngine != nil {
		o.desyncEngine.EnableForPeer(clientAddr)
	}
}

func (o *combinedObserver) SnapshotStats() any {
	return map[string]any{
		"controller": o.Controller.SnapshotStats(),
		"desync_l4":  o.desyncEngine.Stats(),
	}
}

func main() {
	cfgPath := flag.String("config", "config.json", "path to JSON config file")
	genSecret := flag.Bool("gen-secret", false, "generate a random 16-byte hex user secret and exit")
	printLinks := flag.Bool("links", false, "print tg://proxy links and exit")
	printLinksAlias := flag.Bool("print-links", false, "print tg://proxy links and exit")
	selfTest := flag.Bool("selftest", false, "run live MTProto e2e self-test and exit")
	selfTestTarget := flag.String("target", "", "override host:port for -selftest")
	selfTestDomain := flag.String("domain", "", "override SNI domain for -selftest (defaults to all configured tls_domains)")
	selfTestUser := flag.String("user", "", "specific username from config for -selftest")
	flag.Parse()

	if *genSecret {
		sec, err := config.GenerateSecretHex()
		if err != nil {
			log.Fatalf("generate secret failed: %v", err)
		}
		fmt.Println(sec)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config %s: %v", *cfgPath, err)
	}

	if *printLinks || *printLinksAlias {
		entries := cfg.AllProxyLinks()
		multiDom := len(cfg.AllowedDomains()) > 1
		for _, e := range entries {
			if multiDom {
				fmt.Printf("%s (%s): %s\n", e.User, e.Domain, e.Link)
			} else {
				fmt.Printf("%s: %s\n", e.User, e.Link)
			}
		}
		return
	}

	if *selfTest {
		users, err := cfg.ParsedUsers()
		if err != nil {
			log.Fatalf("parse users: %v", err)
		}
		var sec [16]byte
		chosenUser := *selfTestUser
		if chosenUser != "" {
			uSec, ok := users[chosenUser]
			if !ok {
				log.Fatalf("user %q not found in config", chosenUser)
			}
			sec = uSec
		} else {
			names := make([]string, 0, len(users))
			for k := range users {
				names = append(names, k)
			}
			sort.Strings(names)
			chosenUser = names[0]
			sec = users[chosenUser]
		}

		target := *selfTestTarget
		if target == "" {
			target = fmt.Sprintf("127.0.0.1:%d", cfg.PublicPort)
		}

		var testDomains []string
		if strings.TrimSpace(*selfTestDomain) != "" {
			testDomains = []string{strings.ToLower(strings.TrimSpace(*selfTestDomain))}
		} else {
			testDomains = cfg.AllowedDomains()
		}

		for _, dom := range testDomains {
			if err := proxy.RunSelfTest(target, dom, sec); err != nil {
				log.Fatalf("[selftest] FAILED against %s (user=%s, sni=%s): %v", target, chosenUser, dom, err)
			}
			log.Printf("[selftest] PASSED against %s (user=%s, sni=%s)! 6x MLKEM768 FakeTLS + Obfuscated2 + MiddleProxy -> resPQ verified!",
				target, chosenUser, dom)
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrl := adaptive.NewController(cfg.Desync.DefaultStrategy, cfg.Desync.Adaptive, cfg.StateFile)
	desyncEng := desync.NewEngine(cfg.Desync, ctrl)
	if err := desyncEng.Start(ctx); err != nil {
		log.Printf("[desync] warning: could not start NFQUEUE engine (%v); continuing in L7-only mode", err)
	}
	defer desyncEng.Close()

	ln, err := net.Listen("tcp4", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("listen %s failed: %v", cfg.ListenAddr, err)
	}

	obs := &combinedObserver{Controller: ctrl, desyncEngine: desyncEng}
	srv, err := proxy.NewServer(cfg, obs)
	if err != nil {
		_ = ln.Close()
		log.Fatalf("failed to init server: %v", err)
	}

	domains := cfg.AllowedDomains()
	log.Printf("[vial-mt] v2.0.0 listening on %s (public %s:%d, tls_domains=%v, default_strategy=%s, adaptive=%v)",
		cfg.ListenAddr, cfg.PublicHost, cfg.PublicPort, domains, cfg.Desync.DefaultStrategy, cfg.Desync.Adaptive)
	for _, e := range cfg.AllProxyLinks() {
		if len(domains) > 1 {
			log.Printf("[vial-mt] link (%s@%s): %s", e.User, e.Domain, e.Link)
		} else {
			log.Printf("[vial-mt] link (%s): %s", e.User, e.Link)
		}
	}

	var statsSrv *http.Server
	if cfg.StatsAddr != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/stats", srv.StatsHandler)
		statsSrv = &http.Server{Addr: cfg.StatsAddr, Handler: mux}
		go func() {
			log.Printf("[vial-mt] stats endpoint listening on http://%s/stats", cfg.StatsAddr)
			if err := statsSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("[vial-mt] stats server error: %v", err)
			}
		}()
	}

	reloadCh := make(chan os.Signal, 1)
	signal.Notify(reloadCh, syscall.SIGHUP)
	go func() {
		for range reloadCh {
			added, updated, removed, kicked, newLinks, rerr := srv.ReloadConfig(*cfgPath)
			if rerr != nil {
				log.Printf("[vial-mt] SIGHUP reload failed (keeping previous config): %v", rerr)
				continue
			}
			log.Printf("[vial-mt] SIGHUP reload OK: users added=%d updated=%d removed=%d kicked_sessions=%d (active_links=%d)",
				added, updated, removed, kicked, len(newLinks))
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("[vial-mt] shutting down...")
		if err := ctrl.SaveState(); err != nil {
			log.Printf("[adaptive] save state on shutdown warning: %v", err)
		}
		cancel()
		desyncEng.Close()
		_ = ln.Close()
		if statsSrv != nil {
			sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer scancel()
			_ = statsSrv.Shutdown(sctx)
		}
	}()

	if err := srv.Serve(ln); err != nil {
		log.Fatalf("serve error: %v", err)
	}
}
