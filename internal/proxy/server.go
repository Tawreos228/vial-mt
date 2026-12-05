package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"vial-mt/internal/config"
	"vial-mt/internal/faketls"
	"vial-mt/internal/mtproto"
)

// TelemetryObserver will be implemented by Phase 4's Adaptive Controller & Phase 2's Desync Engine.
type TelemetryObserver interface {
	OnHandshakeFailure(clientAddr *net.TCPAddr, reason string)
	OnSessionEstablished(clientAddr *net.TCPAddr, rawConn *net.TCPConn)
	OnSessionClosed(clientAddr *net.TCPAddr, rawConn *net.TCPConn, sentBytes, recvBytes int64, dur time.Duration)
	SnapshotStats() any
}

type Server struct {
	cfg      *config.Config
	users    map[string][16]byte
	replay   *faketls.ReplayCache
	geom     *faketls.DomainGeometry
	mePool   *mtproto.MiddleProxyPool
	observer TelemetryObserver

	activeConns     atomic.Int64
	totalAccepted   atomic.Int64
	totalAuthOK     atomic.Int64
	totalMasked     atomic.Int64
	totalHSTimeouts atomic.Int64
	totalBytesUp    atomic.Int64
	totalBytesDown  atomic.Int64
}

func NewServer(cfg *config.Config, obs TelemetryObserver) (*Server, error) {
	users, err := cfg.ParsedUsers()
	if err != nil {
		return nil, err
	}
	geom := faketls.NewDefaultGeometry()
	if cfg.Shaper.CloneShadowTLS {
		if err := geom.ProbeDomainGeometry(cfg.TLSDomain, cfg.MaskTarget); err != nil {
			log.Printf("[shadow-tls] probe %s warning (using fallback geometry): %v", cfg.MaskTarget, err)
		} else {
			rev, encLen := geom.Snapshot()
			log.Printf("[shadow-tls] cloned TLS 1.3 geometry from %s (reversed_ext=%v, approx_cert_flight=%dB)", cfg.MaskTarget, rev, encLen)
		}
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
		cfg:      cfg,
		users:    users,
		replay:   faketls.NewReplayCache(),
		geom:     geom,
		mePool:   mePool,
		observer: obs,
	}, nil
}

func (s *Server) StatsHandler(w http.ResponseWriter, r *http.Request) {
	rev, encLen := s.geom.Snapshot()
	var adaptiveStats any
	if s.observer != nil {
		adaptiveStats = s.observer.SnapshotStats()
	}
	resp := map[string]any{
		"active_connections": s.activeConns.Load(),
		"total_accepted":     s.totalAccepted.Load(),
		"total_auth_ok":      s.totalAuthOK.Load(),
		"total_masked":       s.totalMasked.Load(),
		"total_hs_timeouts":  s.totalHSTimeouts.Load(),
		"bytes_up":           s.totalBytesUp.Load(),
		"bytes_down":         s.totalBytesDown.Load(),
		"tls_domain":         s.cfg.TLSDomain,
		"shadow_geometry": map[string]any{
			"reversed_extensions": rev,
			"approx_flight_bytes": encLen,
		},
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

	hsRes, err := faketls.AcceptOrMask(rawConn, s.cfg.TLSDomain, s.users, s.replay, s.geom, shaper)
	if err != nil {
		_ = rawConn.SetDeadline(time.Time{})
		if hsRes != nil && len(hsRes.RawHello) > 0 {
			maskedN := s.totalMasked.Add(1)
			if maskedN <= 20 || maskedN%50 == 0 {
				log.Printf("[mask] %v -> %s (err=%v, sni=%q, len=%d)", clientAddr, s.cfg.MaskTarget, err, hsRes.SNI, len(hsRes.RawHello))
			}
			faketls.PipeToMaskTarget(rawConn, hsRes.RawHello, s.cfg.MaskTarget)
			return
		}
		s.totalHSTimeouts.Add(1)
		if s.observer != nil && clientAddr != nil {
			s.observer.OnHandshakeFailure(clientAddr, "faketls_hs_timeout")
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
