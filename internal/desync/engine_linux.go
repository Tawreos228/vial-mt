//go:build linux

package desync

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"golang.org/x/sys/unix"

	"vial-mt/internal/adaptive"
	"vial-mt/internal/config"
)

const (
	bypassMark     = 0x40000000
	pawsTSValDelta = -600000 // -600s in 1ms ticks: dropped silently by client PAWS (RFC 7323)
	badAckDelta    = -66000  // out-of-window ACK offset: dropped by client TCP (RFC 5961)
)

// Benign TLS 1.3 ApplicationData decoy record (never FIN/RST so TCP state cannot be torn down)
var fakeTLSAlertPayload = []byte{0x17, 0x03, 0x03, 0x00, 0x14, 'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P', '/', '1', '.', '1', '\r', '\n', '\r', '\n', 0x00, 0x00}

type Engine struct {
	cfg      config.DesyncConfig
	ctrl     *adaptive.Controller
	rawFD    int
	rawMu    sync.Mutex
	synQueue *nfqueue.Nfqueue
	outQueue *nfqueue.Nfqueue
	cancel   context.CancelFunc

	peerMu       sync.Mutex
	allowedPeers map[string]time.Time

	ipIDSeq           atomic.Uint32
	synCaptured       atomic.Int64
	shIntercepted     atomic.Int64
	selectiveBypassed atomic.Int64
	decoysInjected    atomic.Int64
	pawsDecoys        atomic.Int64
	badAckDecoys      atomic.Int64
	seqOvlHellos      atomic.Int64
	segmentsInjected  atomic.Int64
}

func NewEngine(cfg config.DesyncConfig, ctrl *adaptive.Controller) *Engine {
	e := &Engine{
		cfg:          cfg,
		ctrl:         ctrl,
		rawFD:        -1,
		allowedPeers: make(map[string]time.Time),
	}
	e.ipIDSeq.Store(uint32(time.Now().UnixNano() & 0xffff))
	return e
}

// EnableForPeer whitelists an authenticated FakeTLS client IP:port for ServerHello L4 desync.
// Used when SelectiveDesync is active (e.g. sharing port 443 with real HTTPS websites via sni_passthrough).
func (e *Engine) EnableForPeer(addr *net.TCPAddr) {
	if !e.cfg.Enabled || addr == nil || addr.IP == nil {
		return
	}
	ip4 := addr.IP.To4()
	if ip4 == nil {
		return
	}
	key := fmt.Sprintf("%s:%d", ip4.String(), addr.Port)
	now := time.Now()
	exp := now.Add(20 * time.Second)

	e.peerMu.Lock()
	if len(e.allowedPeers) > 256 {
		for k, deadline := range e.allowedPeers {
			if now.After(deadline) {
				delete(e.allowedPeers, k)
			}
		}
	}
	e.allowedPeers[key] = exp
	e.peerMu.Unlock()
}

func (e *Engine) isPeerAllowed(dstIP [4]byte, dstPort uint16) bool {
	if !e.cfg.SelectiveDesync {
		return true
	}
	key := fmt.Sprintf("%d.%d.%d.%d:%d", dstIP[0], dstIP[1], dstIP[2], dstIP[3], dstPort)
	now := time.Now()
	e.peerMu.Lock()
	defer e.peerMu.Unlock()
	exp, ok := e.allowedPeers[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(e.allowedPeers, key)
		return false
	}
	return true
}

func (e *Engine) Start(parentCtx context.Context) error {
	if !e.cfg.Enabled {
		return nil
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("open SOCK_RAW: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_HDRINCL, 1); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("set IP_HDRINCL: %w", err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, bypassMark); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("set SO_MARK: %w", err)
	}
	e.rawFD = fd

	ctx, cancel := context.WithCancel(parentCtx)
	e.cancel = cancel

	synQ, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      e.cfg.SynQueueNum,
		MaxPacketLen: 128,
		MaxQueueLen:  2048,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
		AfFamily:     unix.AF_INET,
		WriteTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		e.Close()
		return fmt.Errorf("open syn nfqueue %d: %w", e.cfg.SynQueueNum, err)
	}
	e.synQueue = synQ

	outQ, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      e.cfg.OutQueueNum,
		MaxPacketLen: 4096,
		MaxQueueLen:  4096,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
		AfFamily:     unix.AF_INET,
		WriteTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		e.Close()
		return fmt.Errorf("open out nfqueue %d: %w", e.cfg.OutQueueNum, err)
	}
	e.outQueue = outQ

	if err := synQ.RegisterWithErrorFunc(ctx, e.onSynPacket, func(err error) int { return 0 }); err != nil {
		e.Close()
		return fmt.Errorf("register syn nfqueue: %w", err)
	}
	if err := outQ.RegisterWithErrorFunc(ctx, e.onOutPacket, func(err error) int { return 0 }); err != nil {
		e.Close()
		return fmt.Errorf("register out nfqueue: %w", err)
	}

	if err := e.installIPTablesRules(); err != nil {
		e.Close()
		return fmt.Errorf("install iptables rules: %w", err)
	}

	log.Printf("[desync] L4 NFQUEUE engine active on port %d (syn_q=%d, out_q=%d, selective=%v, syn_ack_mss=%d, mark=0x%x)",
		e.cfg.Port, e.cfg.SynQueueNum, e.cfg.OutQueueNum, e.cfg.SelectiveDesync, e.cfg.SynAckMSS, bypassMark)
	return nil
}

func (e *Engine) Close() {
	e.removeIPTablesRules()
	if e.cancel != nil {
		e.cancel()
	}
	if e.synQueue != nil {
		_ = e.synQueue.Close()
		e.synQueue = nil
	}
	if e.outQueue != nil {
		_ = e.outQueue.Close()
		e.outQueue = nil
	}
	if e.rawFD >= 0 {
		_ = unix.Close(e.rawFD)
		e.rawFD = -1
	}
}

func (e *Engine) Stats() map[string]any {
	return map[string]any{
		"enabled":              e.cfg.Enabled,
		"selective_desync":     e.cfg.SelectiveDesync,
		"syn_ack_mss":          e.cfg.SynAckMSS,
		"syn_captured":         e.synCaptured.Load(),
		"server_hellos_desync": e.shIntercepted.Load(),
		"selective_bypassed":   e.selectiveBypassed.Load(),
		"decoys_injected":      e.decoysInjected.Load(),
		"paws_decoys":          e.pawsDecoys.Load(),
		"badack_decoys":        e.badAckDecoys.Load(),
		"seqovl_hellos":        e.seqOvlHellos.Load(),
		"segments_injected":    e.segmentsInjected.Load(),
	}
}

func (e *Engine) onSynPacket(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}
	id := *a.PacketID
	if a.Payload != nil && len(*a.Payload) >= 40 {
		if pkt, err := ParseIPv4TCP(*a.Payload); err == nil {
			e.synCaptured.Add(1)
			hops := InferHopCount(pkt.TTL)
			srcIP := net.IPv4(pkt.SrcIP[0], pkt.SrcIP[1], pkt.SrcIP[2], pkt.SrcIP[3])
			e.ctrl.RecordSynTTL(srcIP, pkt.SrcPort, pkt.TTL, hops)
		}
	}
	_ = e.synQueue.SetVerdict(id, nfqueue.NfAccept)
	return 0
}

func (e *Engine) onOutPacket(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}
	id := *a.PacketID
	if a.Payload == nil || len(*a.Payload) < 60 {
		_ = e.outQueue.SetVerdict(id, nfqueue.NfAccept)
		return 0
	}

	rawCopy := append([]byte(nil), (*a.Payload)...)
	pkt, err := ParseIPv4TCP(rawCopy)
	if err != nil || !pkt.IsServerHello() {
		_ = e.outQueue.SetVerdict(id, nfqueue.NfAccept)
		return 0
	}

	if !e.isPeerAllowed(pkt.DstIP, pkt.DstPort) {
		e.selectiveBypassed.Add(1)
		_ = e.outQueue.SetVerdict(id, nfqueue.NfAccept)
		return 0
	}

	dstIP := net.IPv4(pkt.DstIP[0], pkt.DstIP[1], pkt.DstIP[2], pkt.DstIP[3])
	strat, hops := e.ctrl.SelectStrategy(dstIP, pkt.DstPort)
	if strat == adaptive.StrategyPassthrough || dstIP.IsLoopback() {
		_ = e.outQueue.SetVerdict(id, nfqueue.NfAccept)
		return 0
	}

	// Drop kernel's ServerHello and inject our custom L4 desync sequence!
	if err := e.outQueue.SetVerdict(id, nfqueue.NfDrop); err != nil {
		return 0
	}
	e.shIntercepted.Add(1)
	go e.injectServerHello(pkt, strat, hops)
	return 0
}

func (e *Engine) nextIPID() uint16 {
	return uint16(e.ipIDSeq.Add(1) & 0xffff)
}

func (e *Engine) sendRaw(dstIP [4]byte, dstPort uint16, rawPkt []byte) {
	addr := &unix.SockaddrInet4{
		Port: int(dstPort),
		Addr: dstIP,
	}
	e.rawMu.Lock()
	_ = unix.Sendto(e.rawFD, rawPkt, 0, addr)
	e.rawMu.Unlock()
}

func (e *Engine) injectServerHello(pkt *IPv4TCPPacket, strat adaptive.Strategy, hops int) {
	splitAt := 2
	if len(pkt.Payload) <= 12 {
		seg := BuildRawSegment(pkt, pkt.Seq, pkt.Flags, 64, e.nextIPID(), pkt.Payload, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, seg)
		e.segmentsInjected.Add(1)
		return
	}

	part1 := pkt.Payload[:splitAt]
	part2 := pkt.Payload[splitAt:]

	sendSplitInOrder := func() {
		s1 := BuildRawSegment(pkt, pkt.Seq, TCPFlagACK, 64, e.nextIPID(), part1, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, s1)
		e.segmentsInjected.Add(1)
		time.Sleep(2 * time.Millisecond)
		s2 := BuildRawSegment(pkt, pkt.Seq+uint32(splitAt), TCPFlagACK|TCPFlagPSH, 64, e.nextIPID(), part2, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, s2)
		e.segmentsInjected.Add(1)
	}

	sendDisorder := func() {
		// Out-of-order: send second chunk FIRST so linear DPI misses 0x16 0x03 0x03 record start!
		s2 := BuildRawSegment(pkt, pkt.Seq+uint32(splitAt), TCPFlagACK|TCPFlagPSH, 64, e.nextIPID(), part2, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, s2)
		e.segmentsInjected.Add(1)
		time.Sleep(2 * time.Millisecond)
		s1 := BuildRawSegment(pkt, pkt.Seq, TCPFlagACK, 64, e.nextIPID(), part1, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, s1)
		e.segmentsInjected.Add(1)
	}

	sendBadsumDecoy := func() {
		decoy := BuildRawSegment(pkt, pkt.Seq, TCPFlagACK|TCPFlagPSH, 64, e.nextIPID(), fakeTLSAlertPayload, true)
		e.sendRaw(pkt.DstIP, pkt.DstPort, decoy)
		e.decoysInjected.Add(1)
	}

	sendLowTTLDecoy := func() {
		if hops < 11 {
			return
		}
		decoyTTL := hops - 6
		if decoyTTL < 4 {
			decoyTTL = 4
		}
		if decoyTTL > 10 {
			decoyTTL = 10
		}
		decoy := BuildRawSegment(pkt, pkt.Seq, TCPFlagACK|TCPFlagPSH, uint8(decoyTTL), e.nextIPID(), fakeTLSAlertPayload, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, decoy)
		e.decoysInjected.Add(1)
	}

	sendBadAckDecoy := func() {
		decoy := BuildRawSegmentEx(pkt, pkt.Seq, TCPFlagACK|TCPFlagPSH, 64, e.nextIPID(), fakeTLSAlertPayload, SegmentMods{
			AckDelta: badAckDelta,
		})
		e.sendRaw(pkt.DstIP, pkt.DstPort, decoy)
		e.decoysInjected.Add(1)
		e.badAckDecoys.Add(1)
	}

	sendPAWSTSDecoy := func() {
		if _, _, _, hasTS := HasTCPTimestamp(pkt.TCPOptions); !hasTS {
			// Fallback to RFC 5961 out-of-window ACK fooling if client disabled TCP Timestamps
			sendBadAckDecoy()
			return
		}
		decoy := BuildRawSegmentEx(pkt, pkt.Seq, TCPFlagACK|TCPFlagPSH, 64, e.nextIPID(), fakeTLSAlertPayload, SegmentMods{
			TSValDelta: pawsTSValDelta,
		})
		e.sendRaw(pkt.DstIP, pkt.DstPort, decoy)
		e.decoysInjected.Add(1)
		e.pawsDecoys.Add(1)
	}

	sendSeqOvlDisorder := func() {
		// zapret2-style sequence overlap + disorder:
		// 1) Send second segment FIRST starting at seq+2 (within window, > ISN) with 4 fake leading bytes
		//    overlapping bytes [2..6] of ServerHello, followed by real bytes [6..end].
		// 2) Send real bytes [0..6] at seq=pkt.Seq, advancing client RCV.NXT to seq+6 so client OS trims
		//    the 4 overlapping fake bytes from the queued out-of-order segment and reassembles clean ServerHello!
		const ovlSplit = 6
		const ovlLen = 4
		ovlPayload := make([]byte, ovlLen+len(pkt.Payload[ovlSplit:]))
		copy(ovlPayload[:ovlLen], []byte{0x16, 0x03, 0x01, 0x00})
		copy(ovlPayload[ovlLen:], pkt.Payload[ovlSplit:])

		s2 := BuildRawSegment(pkt, pkt.Seq+uint32(ovlSplit-ovlLen), TCPFlagACK|TCPFlagPSH, 64, e.nextIPID(), ovlPayload, false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, s2)
		e.segmentsInjected.Add(1)

		time.Sleep(2 * time.Millisecond)

		s1 := BuildRawSegment(pkt, pkt.Seq, TCPFlagACK, 64, e.nextIPID(), pkt.Payload[:ovlSplit], false)
		e.sendRaw(pkt.DstIP, pkt.DstPort, s1)
		e.segmentsInjected.Add(1)
		e.seqOvlHellos.Add(1)
	}

	switch strat {
	case adaptive.StrategySplit:
		sendSplitInOrder()
	case adaptive.StrategyDisorder:
		sendDisorder()
	case adaptive.StrategyBadsumDecoy:
		sendBadsumDecoy()
		time.Sleep(1 * time.Millisecond)
		sendDisorder()
	case adaptive.StrategyLowTTLDecoy:
		sendLowTTLDecoy()
		time.Sleep(2 * time.Millisecond)
		sendDisorder()
	case adaptive.StrategyComboStealth:
		sendBadsumDecoy()
		sendLowTTLDecoy()
		time.Sleep(2 * time.Millisecond)
		sendDisorder()
	case adaptive.StrategyPAWSTSDecoy:
		sendPAWSTSDecoy()
		time.Sleep(2 * time.Millisecond)
		sendDisorder()
	case adaptive.StrategySeqOvlDisorder:
		sendSeqOvlDisorder()
	case adaptive.StrategyBadAckDecoy:
		sendBadAckDecoy()
		time.Sleep(2 * time.Millisecond)
		sendDisorder()
	default:
		sendDisorder()
	}
}

func (e *Engine) iptablesSpecs() [][]string {
	port := strconv.Itoa(e.cfg.Port)
	synQ := strconv.Itoa(int(e.cfg.SynQueueNum))
	outQ := strconv.Itoa(int(e.cfg.OutQueueNum))
	markHex := fmt.Sprintf("0x%x/0x%x", bypassMark, bypassMark)

	specs := [][]string{
		{"raw", "OUTPUT", "-p", "tcp", "--sport", port, "-m", "mark", "--mark", markHex, "-j", "CT", "--notrack"},
		{"mangle", "PREROUTING", "!", "-i", "lo", "-p", "tcp", "--dport", port, "--syn", "-j", "NFQUEUE", "--queue-num", synQ, "--queue-bypass"},
	}
	if e.cfg.SynAckMSS > 0 {
		// Advertise small SYN-ACK MSS (default 88 on dedicated proxy ports) so client TCP stacks segment
		// 1800B post-quantum MLKEM768 ClientHellos (server->client downloads still use client's full SYN MSS).
		// Disabled (0) when sharing port 443 with real HTTPS sites via sni_passthrough.
		mssStr := strconv.Itoa(e.cfg.SynAckMSS)
		specs = append(specs, []string{
			"mangle", "OUTPUT", "!", "-o", "lo", "-p", "tcp", "--sport", port, "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", mssStr,
		})
	}
	specs = append(specs, []string{
		"mangle", "OUTPUT", "!", "-o", "lo", "-p", "tcp", "--sport", port, "-m", "mark", "!", "--mark", markHex, "-j", "NFQUEUE", "--queue-num", outQ, "--queue-bypass",
	})
	return specs
}

func (e *Engine) legacyIPTablesSpecs() [][]string {
	port := strconv.Itoa(e.cfg.Port)
	synQ := strconv.Itoa(int(e.cfg.SynQueueNum))
	outQ := strconv.Itoa(int(e.cfg.OutQueueNum))
	markHex := fmt.Sprintf("0x%x/0x%x", bypassMark, bypassMark)
	return [][]string{
		{"mangle", "PREROUTING", "-p", "tcp", "--dport", port, "--syn", "-j", "NFQUEUE", "--queue-num", synQ, "--queue-bypass"},
		{"mangle", "OUTPUT", "-p", "tcp", "--sport", port, "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--set-mss", "88"},
		{"mangle", "OUTPUT", "-p", "tcp", "--sport", port, "-m", "mark", "!", "--mark", markHex, "-j", "NFQUEUE", "--queue-num", outQ, "--queue-bypass"},
	}
}

func (e *Engine) installIPTablesRules() error {
	// Always clear our own rules first so rule ordering (TCPMSS strictly BEFORE NFQUEUE in mangle OUTPUT,
	// since NF_ACCEPT from NFQUEUE terminates the current mangle chain!) is guaranteed on every startup.
	e.removeIPTablesRules()
	for _, spec := range e.iptablesSpecs() {
		tbl, chain, rest := spec[0], spec[1], spec[2:]
		chk := append([]string{"-t", tbl, "-C", chain}, rest...)
		if exec.Command("iptables", chk...).Run() == nil {
			continue
		}
		add := append([]string{"-t", tbl, "-A", chain}, rest...)
		if out, err := exec.Command("iptables", add...).CombinedOutput(); err != nil {
			return fmt.Errorf("iptables %v: %v (%s)", add, err, string(out))
		}
	}
	return nil
}

func (e *Engine) removeIPTablesRules() {
	if !e.cfg.Enabled {
		return
	}
	for _, spec := range e.iptablesSpecs() {
		tbl, chain, rest := spec[0], spec[1], spec[2:]
		del := append([]string{"-t", tbl, "-D", chain}, rest...)
		_ = exec.Command("iptables", del...).Run()
	}
	for _, spec := range e.legacyIPTablesSpecs() {
		tbl, chain, rest := spec[0], spec[1], spec[2:]
		del := append([]string{"-t", tbl, "-D", chain}, rest...)
		_ = exec.Command("iptables", del...).Run()
	}
}
