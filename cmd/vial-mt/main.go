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

func (o *combinedObserver) SnapshotStats() any {
	return map[string]any{
		"controller": o.Controller.SnapshotStats(),
		"desync_l4":  o.desyncEngine.Stats(),
	}
}

func main() {
	cfgPath := flag.String("config", "config.json", "path to JSON config file")
	printLinks := flag.Bool("links", false, "print tg://proxy links and exit")
	selfTest := flag.Bool("selftest", false, "run live MTProto e2e self-test and exit")
	selfTestTarget := flag.String("target", "", "override host:port for -selftest")
	flag.Parse()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config %s: %v", *cfgPath, err)
	}

	if *selfTest {
		users, err := cfg.ParsedUsers()
		if err != nil {
			log.Fatalf("parse users: %v", err)
		}
		var sec [16]byte
		for _, v := range users {
			sec = v
			break
		}
		target := *selfTestTarget
		if target == "" {
			target = fmt.Sprintf("127.0.0.1:%d", cfg.PublicPort)
		}
		if err := proxy.RunSelfTest(target, cfg.TLSDomain, sec); err != nil {
			log.Fatalf("[selftest] FAILED against %s: %v", target, err)
		}
		log.Printf("[selftest] PASSED against %s! FakeTLS ee + Obfuscated2 + MiddleProxy -> Telegram DC2 resPQ verified!", target)
		return
	}

	links := cfg.ProxyLinks()
	if *printLinks {
		for user, link := range links {
			fmt.Printf("%s: %s\n", user, link)
		}
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ctrl := adaptive.NewController(cfg.Desync.DefaultStrategy, cfg.Desync.Adaptive)
	desyncEng := desync.NewEngine(cfg.Desync, ctrl)
	if err := desyncEng.Start(ctx); err != nil {
		log.Printf("[desync] warning: could not start NFQUEUE engine (%v); continuing in L7-only mode", err)
	}
	defer desyncEng.Close()

	obs := &combinedObserver{Controller: ctrl, desyncEngine: desyncEng}
	srv, err := proxy.NewServer(cfg, obs)
	if err != nil {
		log.Fatalf("failed to init server: %v", err)
	}

	ln, err := net.Listen("tcp4", cfg.ListenAddr)
	if err != nil {
		log.Fatalf("listen %s failed: %v", cfg.ListenAddr, err)
	}
	log.Printf("[vial-mt] listening on %s (public %s:%d, tls_domain=%s, default_strategy=%s, adaptive=%v)",
		cfg.ListenAddr, cfg.PublicHost, cfg.PublicPort, cfg.TLSDomain, cfg.Desync.DefaultStrategy, cfg.Desync.Adaptive)
	for user, link := range links {
		log.Printf("[vial-mt] link (%s): %s", user, link)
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

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Printf("[vial-mt] shutting down...")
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
