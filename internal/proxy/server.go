package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"vial-mt/internal/config"
	"vial-mt/internal/faketls"
	"vial-mt/internal/mtproto"
)

type TelemetryObserver interface {
	OnAuthPreServerHello(clientAddr *net.TCPAddr)
	OnHandshakeFailure(clientAddr *net.TCPAddr, reason string)
	OnSessionEstablished(clientAddr *net.TCPAddr, rawConn *net.TCPConn)
	OnSessionClosed(clientAddr *net.TCPAddr, rawConn *net.TCPConn, sentBytes, recvBytes int64, dur time.Duration)
	SnapshotStats() any
}

type userMetrics struct {
	activeConns  atomic.Int64
	totalAuthOK  atomic.Int64
	bytesUp      atomic.Int64
	bytesDown    atomic.Int64
	lastSeenNano atomic.Int64
}

type Server struct {
	cfg      *config.Config
	replay   *faketls.ReplayCache
	mePool   *mtproto.MiddleProxyPool
	observer TelemetryObserver

	stateMu       sync.RWMutex
	users         map[string][16]byte
	userStats     map[string]*userMetrics
	activeByUser  map[string]map[net.Conn]struct{}
	geoms         map[string]*faketls.DomainGeometry
	maskTargets   map[string]string
	passthrough   map[string]string
	primaryDomain string
	domainsOrder  []string

	activeConns      atomic.Int64
	totalAccepted    atomic.Int64
	totalAuthOK      atomic.Int64
	totalMasked      atomic.Int64
	totalPassthrough atomic.Int64
	totalHSTimeouts  atomic.Int64
	totalEarlyEOF    atomic.Int64
	totalBytesUp     atomic.Int64
	totalBytesDown   atomic.Int64
}

func NewServer(cfg *config.Config, obs TelemetryObserver) (*Server, error) {
	users, err := cfg.ParsedUsers()
	if err != nil {
		return nil, err
	}

	domains := cfg.AllowedDomains()
	geoms := make(map[string]*faketls.DomainGeometry, len(domains))
	maskTargets := make(map[string]string, len(domains))
	for _, dom := range domains {
		target := cfg.MaskTargetFor(dom)
		maskTargets[dom] = target
		g := faketls.NewDefaultGeometry()
		if cfg.Shaper.CloneShadowTLS {
			if err := g.ProbeDomainGeometry(dom, target); err != nil {
				log.Printf("[shadow-tls] probe %s (%s) warning (using fallback geometry): %v", dom, target, err)
			} else {
				rev, encLen := g.Snapshot()
				log.Printf("[shadow-tls] cloned TLS 1.3 geometry from %s (%s: reversed_ext=%v, approx_cert_flight=%dB)", dom, target, rev, encLen)
			}
		}
		geoms[dom] = g
	}

	uStats := make(map[string]*userMetrics, len(users))
	activeMap := make(map[string]map[net.Conn]struct{}, len(users))
	for uname := range users {
		uStats[uname] = &userMetrics{}
		activeMap[uname] = make(map[net.Conn]struct{})
	}

	var mePool *mtproto.MiddleProxyPool
	if cfg.UseMiddleProxy {
		pool, err := mtproto.NewMiddleProxyPool(cfg.PublicHost, cfg.ProxySecretPath, cfg.ProxyConfigPath)
		if err != nil {
			log.Printf("[me] MiddleProxy init failed (%v); running Direct DC only", err)
		} else {
			mePool = pool
			log.Printf("[me] MiddleProxy pool initialized")
		}
	}

	return &Server{
		cfg:           cfg,
		replay:        faketls.NewReplayCache(),
		mePool:        mePool,
		observer:      obs,
		users:         users,
		userStats:     uStats,
		activeByUser:  activeMap,
		geoms:         geoms,
		maskTargets:   maskTargets,
		passthrough:   cfg.NormalizedPassthrough(),
		primaryDomain: domains[0],
		domainsOrder:  domains,
	}, nil
}

// ReloadConfig hot-reloads users, tls_domains, and sni_passthrough from disk on SIGHUP without restarting the listener.
// Any user removed or rotated has their active TCP sessions immediately closed while unchanged users stay connected.
func (s *Server) ReloadConfig(cfgPath string) (added, updated, removed, kicked int, links []config.LinkEntry, err error) {
	newCfg, err := config.Load(cfgPath)
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	newUsers, err := newCfg.ParsedUsers()
	if err != nil {
		return 0, 0, 0, 0, nil, err
	}
	newDomains := newCfg.AllowedDomains()
	newPassthrough := newCfg.NormalizedPassthrough()

	// Pre-probe any newly added TLS domains outside the write lock
	s.stateMu.RLock()
	existingGeoms := make(map[string]*faketls.DomainGeometry, len(s.geoms))
	for k, v := range s.geoms {
		existingGeoms[k] = v
	}
	s.stateMu.RUnlock()

	nextGeoms := make(map[string]*faketls.DomainGeometry, len(newDomains))
	nextMaskTargets := make(map[string]string, len(newDomains))
	for _, dom := range newDomains {
		target := newCfg.MaskTargetFor(dom)
		nextMaskTargets[dom] = target
		if g, ok := existingGeoms[dom]; ok {
			nextGeoms[dom] = g
			continue
		}
		g := faketls.NewDefaultGeometry()
		if newCfg.Shaper.CloneShadowTLS {
			if perr := g.ProbeDomainGeometry(dom, target); perr != nil {
				log.Printf("[shadow-tls] hot-reload probe %s (%s) warning: %v", dom, target, perr)
			} else {
				rev, encLen := g.Snapshot()
				log.Printf("[shadow-tls] hot-reload cloned TLS 1.3 geometry from %s (reversed_ext=%v, approx_cert_flight=%dB)", dom, rev, encLen)
			}
		}
		nextGeoms[dom] = g
	}

	var toClose []net.Conn

	s.stateMu.Lock()
	for uname, oldSec := range s.users {
		newSec, stillExists := newUsers[uname]
		if !stillExists {
			removed++
			for c := range s.activeByUser[uname] {
				toClose = append(toClose, c)
			}
			delete(s.activeByUser, uname)
			delete(s.userStats, uname)
		} else if newSec != oldSec {
			updated++
			for c := range s.activeByUser[uname] {
				toClose = append(toClose, c)
			}
			s.activeByUser[uname] = make(map[net.Conn]struct{})
		}
	}
	for uname := range newUsers {
		if _, existed := s.users[uname]; !existed {
			added++
			s.userStats[uname] = &userMetrics{}
			s.activeByUser[uname] = make(map[net.Conn]struct{})
		}
	}
	s.users = newUsers
	s.geoms = nextGeoms
	s.maskTargets = nextMaskTargets
	s.passthrough = newPassthrough
	s.primaryDomain = newDomains[0]
	s.domainsOrder = newDomains
	s.stateMu.Unlock()

	for _, c := range toClose {
		_ = c.Close()
		kicked++
	}
	return added, updated, removed, kicked, newCfg.AllProxyLinks(), nil
}

func (s *Server) snapshotAuthConfig() (
	users map[string][16]byte,
	geoms map[string]*faketls.DomainGeometry,
	maskTargets map[string]string,
	passthrough map[string]string,
	primaryDomain string,
) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()

	users = make(map[string][16]byte, len(s.users))
	for k, v := range s.users {
		users[k] = v
	}
	geoms = make(map[string]*faketls.DomainGeometry, len(s.geoms))
	for k, v := range s.geoms {
		geoms[k] = v
	}
	maskTargets = make(map[string]string, len(s.maskTargets))
	for k, v := range s.maskTargets {
		maskTargets[k] = v
	}
	if len(s.passthrough) > 0 {
		passthrough = make(map[string]string, len(s.passthrough))
		for k, v := range s.passthrough {
			passthrough[k] = v
		}
	}
	return users, geoms, maskTargets, passthrough, s.primaryDomain
}

func (s *Server) registerUserSession(username string, expectedSec [16]byte, rawConn net.Conn) (*userMetrics, bool) {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()

	curSec, ok := s.users[username]
	if !ok || curSec != expectedSec {
		return nil, false
	}
	um := s.userStats[username]
	if um == nil {
		um = &userMetrics{}
		s.userStats[username] = um
	}
	if s.activeByUser[username] == nil {
		s.activeByUser[username] = make(map[net.Conn]struct{})
	}
	s.activeByUser[username][rawConn] = struct{}{}
	um.activeConns.Add(1)
	um.totalAuthOK.Add(1)
	um.lastSeenNano.Store(time.Now().UnixNano())
	return um, true
}

func (s *Server) unregisterUserSession(username string, um *userMetrics, rawConn net.Conn, sent, recv int64) {
	if um != nil {
		um.activeConns.Add(-1)
		um.bytesDown.Add(sent)
		um.bytesUp.Add(recv)
		um.lastSeenNano.Store(time.Now().UnixNano())
	}
	s.stateMu.Lock()
	if conns, ok := s.activeByUser[username]; ok {
		delete(conns, rawConn)
	}
	s.stateMu.Unlock()
}

func (s *Server) StatsHandler(w http.ResponseWriter, r *http.Request) {
	s.stateMu.RLock()
	primaryDom := s.primaryDomain
	domains := append([]string(nil), s.domainsOrder...)
	primaryGeom := s.geoms[primaryDom]
	geomMap := make(map[string]any, len(s.geoms))
	for dom, g := range s.geoms {
		rev, enc := g.Snapshot()
		geomMap[dom] = map[string]any{
			"reversed_extensions": rev,
			"approx_flight_bytes": enc,
		}
	}
	usersSnap := make(map[string]any, len(s.userStats))
	for uname, um := range s.userStats {
		var lastSeen string
		if ns := um.lastSeenNano.Load(); ns > 0 {
			lastSeen = time.Unix(0, ns).Format(time.RFC3339)
		}
		usersSnap[uname] = map[string]any{
			"active_connections": um.activeConns.Load(),
			"total_auth_ok":      um.totalAuthOK.Load(),
			"bytes_up":           um.bytesUp.Load(),
			"bytes_down":         um.bytesDown.Load(),
			"last_seen":          lastSeen,
		}
	}
	passthroughRoutes := make(map[string]string, len(s.passthrough))
	for k, v := range s.passthrough {
		passthroughRoutes[k] = v
	}
	s.stateMu.RUnlock()

	var rev bool
	var encLen int
	if primaryGeom != nil {
		rev, encLen = primaryGeom.Snapshot()
	}

	var adaptiveStats any
	if s.observer != nil {
		adaptiveStats = s.observer.SnapshotStats()
	}

	resp := map[string]any{
		"active_connections": s.activeConns.Load(),
		"total_accepted":     s.totalAccepted.Load(),
		"total_auth_ok":      s.totalAuthOK.Load(),
		"total_masked":       s.totalMasked.Load(),
		"total_passthrough":  s.totalPassthrough.Load(),
		"total_hs_timeouts":  s.totalHSTimeouts.Load(),
		"total_early_eof":    s.totalEarlyEOF.Load(),
		"bytes_up":           s.totalBytesUp.Load(),
		"bytes_down":         s.totalBytesDown.Load(),
		"tls_domain":         primaryDom,
		"tls_domains":        domains,
		"sni_passthrough":    passthroughRoutes,
		"shadow_geometry": map[string]any{
			"reversed_extensions": rev,
			"approx_flight_bytes": encLen,
			"domains":             geomMap,
		},
		"users":    usersSnap,
		"adaptive": adaptiveStats,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		s.totalAccepted.Add(1)
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(rawConn net.Conn) {
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)

	tcpConn, _ := rawConn.(*net.TCPConn)
	if tcpConn != nil {
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(45 * time.Second)
	}
	clientAddr, _ := rawConn.RemoteAddr().(*net.TCPAddr)

	hsTimeout := time.Duration(s.cfg.HandshakeTimeout) * time.Second
	_ = rawConn.SetDeadline(time.Now().Add(hsTimeout))

	shaper := faketls.ShaperOptions{
		Enabled:           s.cfg.Shaper.Enabled,
		StartupBurstBytes: s.cfg.Shaper.StartupBurstBytes,
		MinRecordBytes:    s.cfg.Shaper.MinRecordBytes,
		MaxRecordBytes:    s.cfg.Shaper.MaxRecordBytes,
		MaxJitterMillis:   s.cfg.Shaper.MaxJitterMillis,
	}

	users, geoms, maskTargets, passthrough, primaryDom := s.snapshotAuthConfig()

	hsRes, err := faketls.AcceptOrMask(rawConn, geoms, passthrough, users, s.replay, shaper, func() {
		if s.observer != nil && clientAddr != nil {
			s.observer.OnAuthPreServerHello(clientAddr)
		}
	})
	if err != nil {
		_ = rawConn.SetDeadline(time.Time{})
		if hsRes != nil && hsRes.PassthroughTarget != "" {
			s.totalPassthrough.Add(1)
			faketls.PipeToMaskTarget(rawConn, hsRes.RawHello, hsRes.PassthroughTarget)
			return
		}
		if hsRes != nil && len(hsRes.RawHello) > 0 {
			target := maskTargets[primaryDom]
			if t, ok := maskTargets[hsRes.SNI]; ok {
				target = t
			}
			maskedN := s.totalMasked.Add(1)
			if maskedN <= 20 || maskedN%50 == 0 {
				log.Printf("[mask] %v -> %s (err=%v, sni=%q, len=%d)", clientAddr, target, err, hsRes.SNI, len(hsRes.RawHello))
			}
			faketls.PipeToMaskTarget(rawConn, hsRes.RawHello, target)
			return
		}

		if errors.Is(err, faketls.ErrEarlyEOF) {
			s.totalEarlyEOF.Add(1)
			if s.observer != nil && clientAddr != nil {
				s.observer.OnHandshakeFailure(clientAddr, "client_early_eof")
			}
			_ = rawConn.Close()
			return
		}

		s.totalHSTimeouts.Add(1)
		reason := "ccs_timeout"
		dropWithRST := false
		switch {
		case errors.Is(err, faketls.ErrHelloIdleTimeout):
			reason = "hello_idle_timeout"
			dropWithRST = true
		case errors.Is(err, faketls.ErrClientHelloPartialDrop):
			reason = "client_hello_partial_drop"
			dropWithRST = true
		case errors.Is(err, faketls.ErrCCSTimeout):
			reason = "ccs_timeout"
		}
		if s.observer != nil && clientAddr != nil {
			s.observer.OnHandshakeFailure(clientAddr, reason)
		}
		if dropWithRST && tcpConn != nil {
			// Immediately drop blackholed/scanner sockets via RST instead of piling up FIN-WAIT-1
			_ = tcpConn.SetLinger(0)
		}
		_ = rawConn.Close()
		return
	}

	obfs, err := mtproto.AcceptClientObfuscated2(hsRes.WrappedConn, hsRes.Secret)
	if err != nil {
		s.totalHSTimeouts.Add(1)
		if s.observer != nil && clientAddr != nil {
			s.observer.OnHandshakeFailure(clientAddr, "obfuscated2_hs_timeout")
		}
		_ = rawConn.Close()
		return
	}

	um, ok := s.registerUserSession(hsRes.Username, hsRes.Secret, rawConn)
	if !ok {
		// User was revoked concurrently during handshake
		_ = rawConn.Close()
		return
	}

	_ = rawConn.SetDeadline(time.Time{})
	s.totalAuthOK.Add(1)
	startTime := time.Now()
	if s.observer != nil && clientAddr != nil {
		s.observer.OnSessionEstablished(clientAddr, tcpConn)
	}
	defer func() {
		sent, recv := hsRes.WrappedConn.BytesTransferred()
		s.totalBytesDown.Add(sent)
		s.totalBytesUp.Add(recv)
		s.unregisterUserSession(hsRes.Username, um, rawConn, sent, recv)
		if s.observer != nil && clientAddr != nil {
			s.observer.OnSessionClosed(clientAddr, tcpConn, sent, recv, time.Since(startTime))
		}
		_ = rawConn.Close()
	}()

	// Route via MiddleProxy first (required for non-Premium media / DC203), with Direct DC fallback.
	if s.mePool != nil {
		sess, err := s.mePool.OpenSession(obfs.DCID, obfs.Tag, rawConn.RemoteAddr(), s.cfg.PublicPort)
		if err == nil {
			s.relayMiddleProxy(obfs, sess)
			return
		}
		log.Printf("[relay] ME DC %d failed (%v), falling back to Direct DC", obfs.DCID, err)
		if !s.cfg.DirectFallback {
			return
		}
	}

	directConn, err := mtproto.DialDirectDC(obfs.DCID, 6*time.Second)
	if err != nil {
		log.Printf("[relay] Direct DC %d failed: %v", obfs.DCID, err)
		return
	}
	defer directConn.Close()
	s.relayDirect(obfs, directConn)
}

func (s *Server) relayMiddleProxy(client *mtproto.Obfuscated2Stream, me *mtproto.MESession) {
	defer me.Close()
	done := make(chan struct{}, 2)

	// Client -> ME
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			pkt, quickAck, err := client.ReadPacket()
			if err != nil {
				return
			}
			if err := me.ForwardPacket(pkt, quickAck); err != nil {
				return
			}
		}
	}()

	// ME -> Client
	go func() {
		defer func() { done <- struct{}{} }()
		for ev := range me.Events() {
			if ev.Closed {
				return
			}
			if ev.IsSimpleAck {
				if err := client.WriteSimpleAck(ev.SimpleAck); err != nil {
					return
				}
				continue
			}
			if len(ev.Payload) > 0 {
				if err := client.WritePacket(ev.Payload); err != nil {
					return
				}
			}
		}
	}()

	<-done
}

func (s *Server) relayDirect(client *mtproto.Obfuscated2Stream, dc *mtproto.DirectDCConn) {
	done := make(chan struct{}, 2)

	go func() {
		defer func() { done <- struct{}{} }()
		for {
			pkt, quickAck, err := client.ReadPacket()
			if err != nil && !errors.Is(err, io.EOF) {
				return
			}
			if len(pkt) == 0 {
				return
			}
			if err := dc.SendPacket(pkt, quickAck); err != nil {
				return
			}
		}
	}()

	go func() {
		defer func() { done <- struct{}{} }()
		for {
			pkt, isAck, ackVal, err := dc.ReadPacket()
			if err != nil {
				return
			}
			if isAck {
				if err := client.WriteSimpleAck(ackVal); err != nil {
					return
				}
				continue
			}
			if err := client.WritePacket(pkt); err != nil {
				return
			}
		}
	}()

	<-done
}
