package faketls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	MaxTLSRecordPayload = 16384
	maxTimestampFuture  = 120
	maxTimestampPast    = 900
	replayTTL           = 30 * time.Minute
)

var (
	ErrNotFakeTLS             = errors.New("not a valid faketls client hello")
	ErrSNIPassthrough         = errors.New("sni passthrough route")
	ErrReplay                 = errors.New("replayed client random")
	ErrBadTimestamp           = errors.New("client timestamp out of window")
	ErrBadAuth                = errors.New("client hmac mismatch")
	ErrEarlyEOF               = errors.New("client closed before sending hello")
	ErrHelloIdleTimeout       = errors.New("idle timeout before first tls byte")
	ErrClientHelloPartialDrop = errors.New("incomplete client hello (partial drop/timeout)")
	ErrCCSTimeout             = errors.New("timeout or error waiting for client ChangeCipherSpec")
)

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// DomainGeometry stores cloned TLS 1.3 handshake geometry from the real domain.
type DomainGeometry struct {
	mu                       sync.RWMutex
	ReversedExtensionOrder   bool
	EncryptedHandshakeLength int
	ClonedFromLive           bool
}

func NewDefaultGeometry() *DomainGeometry {
	return &DomainGeometry{
		ReversedExtensionOrder:   false,
		EncryptedHandshakeLength: 2650,
	}
}

// ProbeDomainGeometry connects to maskTarget with a real TLS 1.3 ClientHello
// and clones the exact extension ordering & post-ServerHello encrypted bytes size.
func (g *DomainGeometry) ProbeDomainGeometry(domain, maskTarget string) error {
	conn, err := net.DialTimeout("tcp", maskTarget, 4*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	hello, err := buildProbeClientHello(domain)
	if err != nil {
		return err
	}
	if _, err := conn.Write(hello); err != nil {
		return err
	}

	buf := make([]byte, 16384)
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	total := 0
	for total < len(buf) {
		n, rerr := conn.Read(buf[total:])
		if n > 0 {
			total += n
			// Give server a brief moment to deliver Certificate/Finished records
			_ = conn.SetReadDeadline(time.Now().Add(180 * time.Millisecond))
		}
		if rerr != nil {
			break
		}
	}
	if total < 90 {
		return fmt.Errorf("short probe response (%d bytes)", total)
	}

	reversed, encSize, ok := parseServerResponseGeometry(buf[:total])
	if !ok {
		return errors.New("could not parse server TLS 1.3 geometry")
	}

	g.mu.Lock()
	g.ReversedExtensionOrder = reversed
	g.EncryptedHandshakeLength = encSize
	g.ClonedFromLive = true
	g.mu.Unlock()
	return nil
}

func (g *DomainGeometry) Snapshot() (reversed bool, encLen int) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	enc := g.EncryptedHandshakeLength
	if !g.ClonedFromLive || enc < 512 {
		enc = 2400 + mathrand.IntN(900)
	} else {
		// Small natural jitter (+/- 16 bytes) matching dynamic cert/ticket padding
		enc += mathrand.IntN(33) - 16
		if enc > 12000 {
			enc = 12000
		}
		if enc < 512 {
			enc = 512
		}
	}
	return g.ReversedExtensionOrder, enc
}

func buildProbeClientHello(domain string) ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()

	var random [32]byte
	var sid [32]byte
	_, _ = rand.Read(random[:])
	_, _ = rand.Read(sid[:])

	var exts bytes.Buffer
	// 1. SNI (0x0000)
	domBytes := []byte(domain)
	var sni bytes.Buffer
	_ = binary.Write(&sni, binary.BigEndian, uint16(len(domBytes)+3))
	sni.WriteByte(0x00)
	_ = binary.Write(&sni, binary.BigEndian, uint16(len(domBytes)))
	sni.Write(domBytes)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sni.Len()))
	exts.Write(sni.Bytes())

	// 2. supported_groups (0x000a) -> x25519 (0x001d), secp256r1 (0x0017)
	exts.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	// 3. signature_algorithms (0x000d)
	exts.Write([]byte{0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01})
	// 4. supported_versions (0x002b) -> TLS 1.3 (0x0304), TLS 1.2 (0x0303)
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03})
	// 5. key_share (0x0033) -> x25519 (0x001d)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(2+2+2+len(pub)))
	_ = binary.Write(&exts, binary.BigEndian, uint16(2+2+len(pub)))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(pub)))
	exts.Write(pub)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version
	body.Write(random[:])
	body.WriteByte(32)
	body.Write(sid[:])
	// cipher_suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	body.Write([]byte{0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03})
	body.Write([]byte{0x01, 0x00}) // compression_methods
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(4+hsLen))
	rec.WriteByte(0x01) // ClientHello
	rec.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	rec.Write(body.Bytes())
	return rec.Bytes(), nil
}

func parseServerResponseGeometry(data []byte) (reversed bool, encBytes int, ok bool) {
	if len(data) < 90 || data[0] != 0x16 || data[1] != 0x03 {
		return false, 0, false
	}
	shRecLen := int(binary.BigEndian.Uint16(data[3:5]))
	if 5+shRecLen > len(data) || data[5] != 0x02 {
		return false, 0, false
	}
	// Parse ServerHello extensions order (0x0033 vs 0x002b)
	sh := data[5 : 5+shRecLen]
	pos := 4 + 2 + 32
	if pos >= len(sh) {
		return false, 0, false
	}
	sidLen := int(sh[pos])
	pos += 1 + sidLen + 2 + 1 // cipher_suite (2) + comp (1)
	if pos+2 <= len(sh) {
		extTotal := int(binary.BigEndian.Uint16(sh[pos : pos+2]))
		pos += 2
		end := pos + extTotal
		if end > len(sh) {
			end = len(sh)
		}
		first2B := -1
		first33 := -1
		idx := 0
		for pos+4 <= end {
			eid := int(binary.BigEndian.Uint16(sh[pos : pos+2]))
			elen := int(binary.BigEndian.Uint16(sh[pos+2 : pos+4]))
			if eid == 0x002b && first2B == -1 {
				first2B = idx
			}
			if eid == 0x0033 && first33 == -1 {
				first33 = idx
			}
			pos += 4 + elen
			idx++
		}
		if first2B != -1 && first33 != -1 && first2B < first33 {
			reversed = true
		}
	}

	// Sum ApplicationData payload bytes in initial flight
	rem := data[5+shRecLen:]
	for len(rem) >= 5 {
		rtype := rem[0]
		rlen := int(binary.BigEndian.Uint16(rem[3:5]))
		if 5+rlen > len(rem) {
			encBytes += len(rem) - 5
			break
		}
		if rtype == 0x17 {
			encBytes += rlen
		}
		rem = rem[5+rlen:]
	}
	if encBytes < 256 {
		encBytes = 2650
	}
	return reversed, encBytes, true
}

// ReplayCache prevents active replay probes (TSPU Revisor) using seen client_random prefixes.
type ReplayCache struct {
	mu    sync.Mutex
	items map[[16]byte]time.Time
}

func NewReplayCache() *ReplayCache {
	rc := &ReplayCache{items: make(map[[16]byte]time.Time, 1024)}
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for now := range t.C {
			rc.mu.Lock()
			for k, exp := range rc.items {
				if now.After(exp) {
					delete(rc.items, k)
				}
			}
			rc.mu.Unlock()
		}
	}()
	return rc
}

func (r *ReplayCache) CheckAndAdd(clientRandom []byte) bool {
	var key [16]byte
	copy(key[:], clientRandom[:16])
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if exp, exists := r.items[key]; exists && now.Before(exp) {
		return true
	}
	r.items[key] = now.Add(replayTTL)
	return false
}

type ShaperOptions struct {
	Enabled           bool
	StartupBurstBytes int
	MinRecordBytes    int
	MaxRecordBytes    int
	MaxJitterMillis   int
}

type HandshakeResult struct {
	Username          string
	Secret            [16]byte
	SNI               string
	PassthroughTarget string
	RawHello          []byte
	WrappedConn       *Conn
}

func defaultPassthroughTarget(passthrough map[string]string) string {
	if len(passthrough) == 0 {
		return ""
	}
	if t := passthrough["default"]; t != "" {
		return t
	}
	return passthrough["*"]
}

// AcceptOrMask reads the initial TLS record.
// - If SNI matches passthrough, returns ErrSNIPassthrough with RawHello and PassthroughTarget.
// - If SNI matches allowedDomains and HMAC authenticates, invokes onAuthOK (enabling selective L4 desync),
//   sends the ServerHello flight, consumes client's dummy ChangeCipherSpec, and returns a TLS-record Conn.
// - Otherwise returns RawHello (for active probe masking or default passthrough) or a classified handshake error.
func AcceptOrMask(
	rawConn net.Conn,
	allowedDomains map[string]*DomainGeometry,
	passthrough map[string]string,
	users map[string][16]byte,
	replay *ReplayCache,
	shaper ShaperOptions,
	onAuthOK func(),
) (*HandshakeResult, error) {
	var hdr [5]byte
	nHdr, err := io.ReadFull(rawConn, hdr[:])
	if err != nil {
		if nHdr == 0 {
			if isTimeoutErr(err) {
				return nil, ErrHelloIdleTimeout
			}
			return nil, ErrEarlyEOF
		}
		return nil, fmt.Errorf("%w: %v", ErrClientHelloPartialDrop, err)
	}

	// Check TLS Handshake record header (0x16 0x03 0x01..0x03)
	if hdr[0] != 0x16 || hdr[1] != 0x03 || hdr[2] < 0x01 || hdr[2] > 0x03 {
		raw := append([]byte(nil), hdr[:]...)
		if def := defaultPassthroughTarget(passthrough); def != "" {
			return &HandshakeResult{RawHello: raw, PassthroughTarget: def}, ErrSNIPassthrough
		}
		return &HandshakeResult{RawHello: raw}, ErrNotFakeTLS
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 40 || recLen > MaxTLSRecordPayload {
		buf := make([]byte, 5+min(recLen, MaxTLSRecordPayload))
		copy(buf, hdr[:])
		n, _ := io.ReadAtLeast(rawConn, buf[5:], min(recLen, MaxTLSRecordPayload))
		if def := defaultPassthroughTarget(passthrough); def != "" {
			return &HandshakeResult{RawHello: buf[:5+n], PassthroughTarget: def}, ErrSNIPassthrough
		}
		return &HandshakeResult{RawHello: buf[:5+n]}, ErrNotFakeTLS
	}

	hello := make([]byte, 5+recLen)
	copy(hello[:5], hdr[:])
	if _, err := io.ReadFull(rawConn, hello[5:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrClientHelloPartialDrop, err)
	}

	sni, ok := extractSNI(hello)
	normSNI := strings.ToLower(strings.TrimSpace(sni))

	if ok && normSNI != "" {
		if target, exists := passthrough[normSNI]; exists && target != "" {
			return &HandshakeResult{
				RawHello:          hello,
				SNI:               normSNI,
				PassthroughTarget: target,
			}, ErrSNIPassthrough
		}
	}

	if !ok || normSNI == "" {
		if def := defaultPassthroughTarget(passthrough); def != "" {
			return &HandshakeResult{RawHello: hello, PassthroughTarget: def}, ErrSNIPassthrough
		}
		return &HandshakeResult{RawHello: hello}, ErrNotFakeTLS
	}

	geom, allowed := allowedDomains[normSNI]
	if !allowed {
		if def := defaultPassthroughTarget(passthrough); def != "" {
			return &HandshakeResult{RawHello: hello, SNI: normSNI, PassthroughTarget: def}, ErrSNIPassthrough
		}
		return &HandshakeResult{RawHello: hello, SNI: normSNI}, ErrNotFakeTLS
	}
	if geom == nil {
		geom = NewDefaultGeometry()
	}

	var clientRandom [32]byte
	copy(clientRandom[:], hello[11:43])

	zeroed := make([]byte, len(hello))
	copy(zeroed, hello)
	clear(zeroed[11:43])

	var matchedUser string
	var matchedSecret [16]byte
	var expectedRandom [32]byte
	found := false
	for uname, sec := range users {
		mac := hmac.New(sha256.New, sec[:])
		mac.Write(zeroed)
		sum := mac.Sum(nil)
		if hmac.Equal(sum[:28], clientRandom[:28]) {
			matchedUser = uname
			matchedSecret = sec
			copy(expectedRandom[:], sum)
			found = true
			break
		}
	}
	if !found {
		return &HandshakeResult{RawHello: hello, SNI: normSNI}, ErrBadAuth
	}

	if replay.CheckAndAdd(clientRandom[:]) {
		return &HandshakeResult{RawHello: hello, SNI: normSNI}, ErrReplay
	}

	ts := int64(int32(binary.LittleEndian.Uint32(expectedRandom[28:32]) ^ binary.LittleEndian.Uint32(clientRandom[28:32])))
	now := time.Now().Unix()
	if ts > now+maxTimestampFuture || ts < now-maxTimestampPast {
		return &HandshakeResult{RawHello: hello, SNI: normSNI}, ErrBadTimestamp
	}

	cipherID, ok := pickCipherSuiteID(hello)
	if !ok {
		return &HandshakeResult{RawHello: hello, SNI: normSNI}, ErrNotFakeTLS
	}

	resp, err := buildServerHelloFlight(clientRandom[:], hello[44:76], cipherID, matchedSecret, geom)
	if err != nil {
		return nil, err
	}
	if onAuthOK != nil {
		onAuthOK()
	}
	// Send the 127-byte ServerHello record as a distinct write first so TCP_NODELAY emits
	// a clean single packet (never coalesced into a >1500B GSO super-packet for NFQUEUE),
	// pause briefly so NFQUEUE injects the desynced ServerHello before seq 128+ leaves the NIC,
	// then flush the remaining CCS + FakeCert flight in <=1320B PMTU-safe chunks.
	if _, err := rawConn.Write(resp[:127]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCCSTimeout, err)
	}
	time.Sleep(8 * time.Millisecond)
	remFlight := resp[127:]
	for len(remFlight) > 0 {
		n := min(len(remFlight), 1320)
		if _, err := rawConn.Write(remFlight[:n]); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCCSTimeout, err)
		}
		remFlight = remFlight[n:]
	}

	// Read client's 6-byte dummy ChangeCipherSpec: 14 03 03 00 01 01
	var ccs [6]byte
	if _, err := io.ReadFull(rawConn, ccs[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCCSTimeout, err)
	}
	if !bytes.Equal(ccs[:], []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01}) {
		return nil, fmt.Errorf("%w: bad client dummy ChangeCipherSpec", ErrCCSTimeout)
	}

	return &HandshakeResult{
		Username:    matchedUser,
		Secret:      matchedSecret,
		SNI:         normSNI,
		WrappedConn: newTLSRecordConn(rawConn, shaper),
	}, nil
}

func extractSNI(hello []byte) (string, bool) {
	pos := 11 + 32
	if pos >= len(hello) {
		return "", false
	}
	sidLen := int(hello[pos])
	pos += 1 + sidLen
	if pos+2 > len(hello) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hello) {
		return "", false
	}
	compLen := int(hello[pos])
	pos += 1 + compLen
	if pos+2 > len(hello) {
		return "", false
	}
	extTotal := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(hello) {
		return "", false
	}
	for pos+4 <= end {
		extID := binary.BigEndian.Uint16(hello[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hello[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return "", false
		}
		if extID == 0x0000 {
			if extLen < 5 {
				return "", false
			}
			listLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
			if listLen != extLen-2 || hello[pos+2] != 0x00 {
				return "", false
			}
			dLen := int(binary.BigEndian.Uint16(hello[pos+3 : pos+5]))
			if dLen != extLen-5 {
				return "", false
			}
			return string(hello[pos+5 : pos+5+dLen]), true
		}
		pos += extLen
	}
	return "", false
}

func pickCipherSuiteID(hello []byte) (byte, bool) {
	if len(hello) < 78 || hello[43] != 32 {
		return 0x01, len(hello) >= 78
	}
	pos := 76
	csLen := int(binary.BigEndian.Uint16(hello[pos : pos+2]))
	pos += 2
	if pos+csLen > len(hello) {
		return 0, false
	}
	for csLen >= 2 && (hello[pos]&0x0f) == 0x0a && (hello[pos+1]&0x0f) == 0x0a {
		csLen -= 2
		pos += 2
	}
	if csLen < 2 || hello[pos] != 0x13 || hello[pos+1] < 0x01 || hello[pos+1] > 0x03 {
		return 0x01, true
	}
	return hello[pos+1], true
}

func buildServerHelloFlight(clientRandom, sessionID []byte, cipherID byte, secret [16]byte, geom *DomainGeometry) ([]byte, error) {
	reversed, encSize := geom.Snapshot()

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()

	respSize := 127 + 6 + 5 + encSize
	buf := make([]byte, 32+respSize)
	copy(buf[:32], clientRandom)
	resp := buf[32:]

	copy(resp[0:11], []byte{0x16, 0x03, 0x03, 0x00, 0x7a, 0x02, 0x00, 0x00, 0x76, 0x03, 0x03})
	// resp[11:43] stays zero for HMAC calculation
	resp[43] = 0x20
	copy(resp[44:76], sessionID[:32])
	copy(resp[76:81], []byte{0x13, cipherID, 0x00, 0x00, 0x2e})

	pos := 81
	writeKeyShare := func() {
		copy(resp[pos:pos+8], []byte{0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20})
		copy(resp[pos+8:pos+40], pub)
		pos += 40
	}
	writeSupVer := func() {
		copy(resp[pos:pos+6], []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04})
		pos += 6
	}
	if reversed {
		writeSupVer()
		writeKeyShare()
	} else {
		writeKeyShare()
		writeSupVer()
	}

	// ChangeCipherSpec + ApplicationData header
	copy(resp[127:136], []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03})
	binary.BigEndian.PutUint16(resp[136:138], uint16(encSize))
	_, _ = rand.Read(resp[138 : 138+encSize])

	mac := hmac.New(sha256.New, secret[:])
	mac.Write(buf)
	serverRandom := mac.Sum(nil)
	copy(resp[11:43], serverRandom[:32])
	return resp, nil
}

// PipeToMaskTarget transparently relays a passthrough or unauthenticated/probe TCP stream to maskTarget.
func PipeToMaskTarget(clientConn net.Conn, initialBytes []byte, maskTarget string) {
	defer clientConn.Close()
	up, err := net.DialTimeout("tcp", maskTarget, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	if tc, ok := up.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(45 * time.Second)
	}

	if len(initialBytes) > 0 {
		_ = up.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := up.Write(initialBytes); err != nil {
			return
		}
		_ = up.SetWriteDeadline(time.Time{})
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, clientConn)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = up.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, up)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = clientConn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	wg.Wait()
}

// Conn wraps a net.Conn with TLS 1.3 ApplicationData (0x17 0x03 0x03) record framing & shaping.
type Conn struct {
	net.Conn
	rmu       sync.Mutex
	readLeft  int
	wmu       sync.Mutex
	shaper    ShaperOptions
	sentBytes int64
	recvBytes int64
}

func newTLSRecordConn(c net.Conn, shaper ShaperOptions) *Conn {
	if shaper.MinRecordBytes <= 0 {
		shaper.MinRecordBytes = 180
	}
	if shaper.MaxRecordBytes <= shaper.MinRecordBytes {
		shaper.MaxRecordBytes = 1320
	}
	if shaper.StartupBurstBytes <= 0 {
		shaper.StartupBurstBytes = 16384
	}
	return &Conn{Conn: c, shaper: shaper}
}

func (c *Conn) RawTCPConn() *net.TCPConn {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc
	}
	return nil
}

func (c *Conn) BytesTransferred() (sent, recv int64) {
	return c.sentBytes, c.recvBytes
}

func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	for c.readLeft == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		rlen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if hdr[1] != 0x03 || rlen > MaxTLSRecordPayload+256 {
			return 0, fmt.Errorf("invalid TLS record header %x (len=%d)", hdr[:3], rlen)
		}
		if hdr[0] == 0x14 {
			// Skip extra dummy ChangeCipherSpec if any
			if rlen > 0 {
				_, err := io.CopyN(io.Discard, c.Conn, int64(rlen))
				if err != nil {
					return 0, err
				}
			}
			continue
		}
		if hdr[0] != 0x17 {
			return 0, fmt.Errorf("unexpected TLS record type 0x%02x", hdr[0])
		}
		c.readLeft = rlen
	}

	toRead := len(p)
	if toRead > c.readLeft {
		toRead = c.readLeft
	}
	n, err := c.Conn.Read(p[:toRead])
	c.readLeft -= n
	c.recvBytes += int64(n)
	return n, err
}

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	totalWritten := 0
	rem := p
	for len(rem) > 0 {
		chunkSize := len(rem)
		if c.shaper.Enabled && c.sentBytes < int64(c.shaper.StartupBurstBytes) {
			// Behavioral camouflage during first StartupBurstBytes: randomized browser-like chunks < PMTU
			span := c.shaper.MaxRecordBytes - c.shaper.MinRecordBytes
			limit := c.shaper.MinRecordBytes + mathrand.IntN(span+1)
			if chunkSize > limit {
				chunkSize = limit
			}
		} else if chunkSize > 1340 {
			// Keep records below 1360 MSS to avoid PMTU >1400 blackhole
			chunkSize = 1340
		}

		frame := make([]byte, 5+chunkSize)
		frame[0] = 0x17
		frame[1] = 0x03
		frame[2] = 0x03
		binary.BigEndian.PutUint16(frame[3:5], uint16(chunkSize))
		copy(frame[5:], rem[:chunkSize])

		if _, err := c.Conn.Write(frame); err != nil {
			return totalWritten, err
		}
		totalWritten += chunkSize
		c.sentBytes += int64(chunkSize)
		rem = rem[chunkSize:]

		if len(rem) > 0 && c.shaper.Enabled && c.shaper.MaxJitterMillis > 0 && c.sentBytes < int64(c.shaper.StartupBurstBytes) {
			time.Sleep(time.Duration(1+mathrand.IntN(c.shaper.MaxJitterMillis)) * time.Millisecond)
		}
	}
	return totalWritten, nil
}
