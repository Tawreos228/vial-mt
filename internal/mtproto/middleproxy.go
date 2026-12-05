package mtproto

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	rpcNonce          int32 = 0x7acb87aa
	rpcHandshake      int32 = 0x7682eef5
	rpcPing           int32 = 0x5730a2df
	rpcPong           int32 = -0x7baee9e0 // 0x84511620
	rpcProxyReq       int32 = 0x36cef1ee
	rpcProxyAns       int32 = 0x4403da0d
	rpcCloseConn      int32 = 0x1fcf425d
	rpcCloseExt       int32 = 0x5eb634a2
	rpcSimpleAck      int32 = 0x3bac409b
	rpcParamHash      int32 = 0x00620b93
	rpcCryptoAES      int32 = 1
	rpcCryptoAESDH    int32 = 3
	rpcFlagUseCRC32C  int32 = 2048

	codeReqPQ          uint32 = 0x60469778
	codeReqPQMulti     uint32 = 0xbe7e8ef1
	codeReqDHParams    uint32 = 0xd712e4be
	codeSetClientDH    uint32 = 0xf5045f1f
)

var rpcDHPrimeBytes = []byte{
	0x89, 0x52, 0x13, 0x1b, 0x1e, 0x3a, 0x69, 0xba, 0x5f, 0x85, 0xcf, 0x8b, 0xd2, 0x66, 0xc1, 0x2b,
	0x13, 0x83, 0x16, 0x13, 0xbd, 0x2a, 0x4e, 0xf8, 0x35, 0xa4, 0xd5, 0x3f, 0x9d, 0xbb, 0x42, 0x48,
	0x2d, 0xbd, 0x46, 0x2b, 0x31, 0xd8, 0x6c, 0x81, 0x6c, 0x59, 0x77, 0x52, 0x0f, 0x11, 0x70, 0x73,
	0x9e, 0xd2, 0xdd, 0xd6, 0xd8, 0x1b, 0x9e, 0xb6, 0x5f, 0xaa, 0xac, 0x14, 0x87, 0x53, 0xc9, 0xe4,
	0xf0, 0x72, 0xdc, 0x11, 0xa4, 0x92, 0x73, 0x06, 0x83, 0xfa, 0x00, 0x67, 0x82, 0x6b, 0x18, 0xc5,
	0x1d, 0x7e, 0xcb, 0xa5, 0x2b, 0x82, 0x60, 0x75, 0xc0, 0xb9, 0x55, 0xe5, 0xac, 0xaf, 0xdd, 0x74,
	0xc3, 0x79, 0x5f, 0xd9, 0x52, 0x0b, 0x48, 0x0f, 0x3b, 0xe3, 0xba, 0x06, 0x65, 0x33, 0x8a, 0x49,
	0x8c, 0xa5, 0xda, 0xf1, 0x01, 0x76, 0x05, 0x09, 0xa3, 0x8c, 0x49, 0xe3, 0x00, 0x74, 0x64, 0x08,
	0x77, 0x4b, 0xb3, 0xed, 0x26, 0x18, 0x1a, 0x64, 0x55, 0x76, 0x6a, 0xe9, 0x49, 0x7b, 0xb9, 0xc3,
	0xa3, 0xad, 0x5c, 0xba, 0xf7, 0x6b, 0x73, 0x84, 0x5f, 0xbb, 0x96, 0xbb, 0x6d, 0x0f, 0x68, 0x4f,
	0x95, 0xd2, 0xd3, 0x9c, 0xcb, 0xb4, 0xa9, 0x04, 0xfa, 0xb1, 0xde, 0x43, 0x49, 0xce, 0x1c, 0x20,
	0x87, 0xb6, 0xc9, 0x51, 0xed, 0x99, 0xf9, 0x52, 0xe3, 0x4f, 0xd1, 0xa3, 0xfd, 0x14, 0x83, 0x35,
	0x75, 0x41, 0x47, 0x29, 0xa3, 0x8b, 0xe8, 0x68, 0xa4, 0xf9, 0xec, 0x62, 0x3a, 0x5d, 0x24, 0x62,
	0x1a, 0xba, 0x01, 0xb2, 0x55, 0xc7, 0xe8, 0x38, 0x5d, 0x16, 0xac, 0x93, 0xb0, 0x2d, 0x2a, 0x54,
	0x0a, 0x76, 0x42, 0x98, 0x2d, 0x22, 0xad, 0xa3, 0xcc, 0xde, 0x5c, 0x8d, 0x26, 0x6f, 0xaa, 0x25,
	0xdd, 0x2d, 0xe9, 0xf6, 0xd4, 0x91, 0x04, 0x16, 0x2f, 0x68, 0x5c, 0x45, 0xfe, 0x34, 0xdd, 0xab,
}

var (
	rpcDHPrime = new(big.Int).SetBytes(rpcDHPrimeBytes)
	rpcDHGen   = big.NewInt(3)
	crc32cTab  = crc32.MakeTable(crc32.Castagnoli)
)

type MEEvent struct {
	Payload     []byte
	SimpleAck   int32
	IsSimpleAck bool
	Closed      bool
}

type MiddleProxyPool struct {
	mu           sync.RWMutex
	secret       []byte
	defaultDC    int16
	dcTargets    map[int16][]string
	publicIP     net.IP
	startUTime   int32
	pid          uint16
	nextExtConn  atomic.Int64
	connsMu      sync.Mutex
	dcConns      map[int16]*meClientConn
}

func NewMiddleProxyPool(publicHost, secretPath, configPath string) (*MiddleProxyPool, error) {
	pubIP := net.ParseIP(publicHost)
	if pubIP == nil {
		ips, _ := net.LookupIP(publicHost)
		for _, ip := range ips {
			if v4 := ip.To4(); v4 != nil {
				pubIP = v4
				break
			}
		}
	}
	if pubIP != nil {
		pubIP = pubIP.To4()
	}

	p := &MiddleProxyPool{
		dcTargets:  make(map[int16][]string),
		publicIP:   pubIP,
		startUTime: int32(time.Now().Unix()),
		pid:        uint16(os.Getpid() & 0xffff),
		dcConns:    make(map[int16]*meClientConn),
	}
	p.nextExtConn.Store(time.Now().UnixNano() & 0x0fffffffffffffff)

	if err := p.Reload(secretPath, configPath); err != nil {
		// Attempt online fetch from core.telegram.org
		if ferr := p.FetchFromTelegram(); ferr != nil {
			return nil, fmt.Errorf("load ME files failed (%v) and online fetch failed (%v)", err, ferr)
		}
	}

	go p.autoRefreshLoop()
	return p, nil
}

func (p *MiddleProxyPool) Reload(secretPath, configPath string) error {
	sec, err := os.ReadFile(secretPath)
	if err != nil {
		return err
	}
	if len(sec) < 32 || len(sec) > 256 {
		return fmt.Errorf("invalid proxy-secret length %d", len(sec))
	}
	cfgBytes, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	targets, defDC, err := parseProxyMultiConf(string(cfgBytes))
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.secret = sec
	p.dcTargets = targets
	p.defaultDC = defDC
	p.mu.Unlock()
	return nil
}

func (p *MiddleProxyPool) FetchFromTelegram() error {
	client := &http.Client{Timeout: 8 * time.Second}
	rSec, err := client.Get("https://core.telegram.org/getProxySecret")
	if err != nil {
		return err
	}
	defer rSec.Body.Close()
	sec, err := io.ReadAll(io.LimitReader(rSec.Body, 512))
	if err != nil || len(sec) < 32 || len(sec) > 256 {
		return errors.New("bad proxy-secret from telegram")
	}

	rCfg, err := client.Get("https://core.telegram.org/getProxyConfig")
	if err != nil {
		return err
	}
	defer rCfg.Body.Close()
	cfgBytes, err := io.ReadAll(io.LimitReader(rCfg.Body, 65536))
	if err != nil {
		return err
	}
	targets, defDC, err := parseProxyMultiConf(string(cfgBytes))
	if err != nil {
		return err
	}

	p.mu.Lock()
	p.secret = sec
	p.dcTargets = targets
	p.defaultDC = defDC
	p.mu.Unlock()
	return nil
}

func (p *MiddleProxyPool) autoRefreshLoop() {
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for range t.C {
		if err := p.FetchFromTelegram(); err != nil {
			log.Printf("[me] periodic refresh warning: %v", err)
		}
	}
}

func parseProxyMultiConf(text string) (map[int16][]string, int16, error) {
	targets := make(map[int16][]string)
	var defDC int16 = 2
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSuffix(line, ";")
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "default" {
			if v, err := strconv.Atoi(fields[1]); err == nil {
				defDC = int16(v)
			}
		} else if len(fields) >= 3 && fields[0] == "proxy_for" {
			if v, err := strconv.Atoi(fields[1]); err == nil {
				targets[int16(v)] = append(targets[int16(v)], fields[2])
			}
		}
	}
	if len(targets) == 0 {
		return nil, 0, errors.New("no proxy_for targets parsed")
	}
	return targets, defDC, nil
}

type MESession struct {
	conn      *meClientConn
	extConnID int64
	tag       uint32
	ch        chan MEEvent
	clientIP  net.IP
	clientPrt uint16
	ourPort   uint16
}

func (p *MiddleProxyPool) OpenSession(dcID int16, tag uint32, clientAddr net.Addr, ourPort int) (*MESession, error) {
	mc, err := p.getOrDialConn(dcID)
	if err != nil {
		return nil, err
	}
	extID := p.nextExtConn.Add(1)
	ch := make(chan MEEvent, 64)
	mc.regMu.Lock()
	if mc.closed.Load() {
		mc.regMu.Unlock()
		return nil, errors.New("me connection closed")
	}
	mc.sessions[extID] = ch
	mc.regMu.Unlock()

	var cIP net.IP
	var cPort uint16
	if ta, ok := clientAddr.(*net.TCPAddr); ok {
		cIP = ta.IP
		cPort = uint16(ta.Port)
	}
	return &MESession{
		conn:      mc,
		extConnID: extID,
		tag:       tag,
		ch:        ch,
		clientIP:  cIP,
		clientPrt: cPort,
		ourPort:   uint16(ourPort),
	}, nil
}

func (s *MESession) Events() <-chan MEEvent { return s.ch }

func (s *MESession) ForwardPacket(payload []byte, quickAck bool) error {
	if len(payload) < 28 || (len(payload)&3) != 0 {
		return errors.New("invalid mtproto packet size for ME")
	}
	authKeyID := int64(binary.LittleEndian.Uint64(payload[0:8]))
	// Match official MTProxy ext_rpcs_execute + forward_tcp_query RPC flags:
	// 0x1000 | RPC_F_EXTMODE2 (0x20000) | RPC_F_MEDIUM/COMPACT | RPC_F_QUICKACK (0x80000000)
	uflags := uint32(0x1000) | uint32(0x20000)
	if s.tag == TagAbridged {
		uflags |= 0x40000000
	} else {
		uflags |= 0x20000000
	}
	if quickAck {
		uflags |= 0x80000000
	}
	if authKeyID == 0 {
		op := binary.LittleEndian.Uint32(payload[20:24])
		if op != codeReqPQ && op != codeReqPQMulti && op != codeReqDHParams && op != codeSetClientDH {
			return fmt.Errorf("disallowed unencrypted MTProto op 0x%08x", op)
		}
		uflags |= 2
	}
	flags := int32(uflags)

	var buf bytes.Buffer
	buf.Grow(64 + len(payload))
	_ = binary.Write(&buf, binary.LittleEndian, rpcProxyReq)
	_ = binary.Write(&buf, binary.LittleEndian, flags)
	_ = binary.Write(&buf, binary.LittleEndian, s.extConnID)

	writeMappedAddr(&buf, s.clientIP, int32(s.clientPrt))
	writeMappedAddr(&buf, s.conn.publicIP, int32(s.ourPort))
	buf.Write(payload)

	return s.conn.sendRPCPacket(buf.Bytes())
}

func (s *MESession) Close() {
	s.conn.regMu.Lock()
	_, existed := s.conn.sessions[s.extConnID]
	delete(s.conn.sessions, s.extConnID)
	s.conn.regMu.Unlock()
	if existed && !s.conn.closed.Load() {
		var buf [12]byte
		binary.LittleEndian.PutUint32(buf[0:4], uint32(rpcCloseConn))
		binary.LittleEndian.PutUint64(buf[4:12], uint64(s.extConnID))
		_ = s.conn.sendRPCPacket(buf[:])
	}
}

func writeMappedAddr(buf *bytes.Buffer, ip net.IP, port int32) {
	if v4 := ip.To4(); v4 != nil {
		var raw [16]byte
		raw[10] = 0xff
		raw[11] = 0xff
		copy(raw[12:16], v4)
		buf.Write(raw[:])
	} else if v6 := ip.To16(); v6 != nil {
		buf.Write(v6)
	} else {
		var zero [16]byte
		buf.Write(zero[:])
	}
	_ = binary.Write(buf, binary.LittleEndian, port)
}

func (p *MiddleProxyPool) getOrDialConn(dcID int16) (*meClientConn, error) {
	p.connsMu.Lock()
	if existing, ok := p.dcConns[dcID]; ok && !existing.closed.Load() {
		p.connsMu.Unlock()
		return existing, nil
	}
	p.connsMu.Unlock()

	p.mu.RLock()
	targets := append([]string(nil), p.dcTargets[dcID]...)
	if len(targets) == 0 {
		absDC := dcID
		if absDC < 0 {
			absDC = -absDC
		}
		targets = append([]string(nil), p.dcTargets[absDC]...)
		if len(targets) == 0 {
			targets = append([]string(nil), p.dcTargets[p.defaultDC]...)
		}
	}
	secret := append([]byte(nil), p.secret...)
	pubIP := p.publicIP
	pid := p.pid
	utime := p.startUTime
	p.mu.RUnlock()

	if len(targets) == 0 {
		return nil, fmt.Errorf("no ME targets for DC %d", dcID)
	}
	mathrand.Shuffle(len(targets), func(i, j int) { targets[i], targets[j] = targets[j], targets[i] })

	var lastErr error
	for _, target := range targets {
		mc, err := dialMEConn(target, secret, pubIP, pid, utime)
		if err == nil {
			p.connsMu.Lock()
			if cur, ok := p.dcConns[dcID]; ok && !cur.closed.Load() {
				p.connsMu.Unlock()
				mc.close()
				return cur, nil
			}
			p.dcConns[dcID] = mc
			p.connsMu.Unlock()
			return mc, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("dial ME DC %d failed: %w", dcID, lastErr)
}

type meClientConn struct {
	netConn    net.Conn
	publicIP   net.IP
	writeMu    sync.Mutex
	outPktNum  int32
	inPktNum   int32
	useCRC32C  bool
	encCBC     cipher.BlockMode
	decCBC     cipher.BlockMode
	encrypted  bool
	readLeft   []byte
	closed     atomic.Bool
	regMu      sync.RWMutex
	sessions   map[int64]chan MEEvent
}

func dialMEConn(addr string, secret []byte, publicIP net.IP, pid uint16, utime int32) (*meClientConn, error) {
	conn, err := net.DialTimeout("tcp4", addr, 4*time.Second)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

	mc := &meClientConn{
		netConn:   conn,
		publicIP:  publicIP,
		outPktNum: -2,
		inPktNum:  -2,
		sessions:  make(map[int64]chan MEEvent),
	}

	localAddr := conn.LocalAddr().(*net.TCPAddr)
	remoteAddr := conn.RemoteAddr().(*net.TCPAddr)
	ourIP := publicIP
	if ourIP == nil {
		ourIP = localAddr.IP.To4()
	}

	// 1. Send packet -2: RPC_NONCE with 2048-bit DH (RPC_CRYPTO_AES_DH)
	var clientNonce [16]byte
	_, _ = rand.Read(clientNonce[:])
	clientTS := int32(time.Now().Unix())
	keySelect := int32(binary.LittleEndian.Uint32(secret[0:4]))

	gA, dhExp, err := createDHKeyPair()
	if err != nil {
		conn.Close()
		return nil, err
	}

	var nonceOut bytes.Buffer
	_ = binary.Write(&nonceOut, binary.LittleEndian, rpcNonce)
	_ = binary.Write(&nonceOut, binary.LittleEndian, keySelect)
	_ = binary.Write(&nonceOut, binary.LittleEndian, rpcCryptoAESDH)
	_ = binary.Write(&nonceOut, binary.LittleEndian, clientTS)
	nonceOut.Write(clientNonce[:])
	_ = binary.Write(&nonceOut, binary.LittleEndian, int32(0)) // extra_keys_count = 0
	_ = binary.Write(&nonceOut, binary.LittleEndian, rpcParamHash)
	nonceOut.Write(gA[:])

	if err := mc.sendRPCPacket(nonceOut.Bytes()); err != nil {
		conn.Close()
		return nil, err
	}

	// 2. Read server RPC_NONCE (-2)
	pktNum, srvNonceBody, err := mc.readRPCPacket()
	if err != nil || pktNum != -2 || len(srvNonceBody) < 32 {
		conn.Close()
		return nil, fmt.Errorf("bad server RPC_NONCE (num=%d, err=%v)", pktNum, err)
	}
	if int32(binary.LittleEndian.Uint32(srvNonceBody[0:4])) != rpcNonce {
		conn.Close()
		return nil, errors.New("expected RPC_NONCE op")
	}
	schema := int32(binary.LittleEndian.Uint32(srvNonceBody[8:12]))
	var serverNonce [16]byte
	copy(serverNonce[:], srvNonceBody[16:32])

	var tempDH []byte
	if schema == rpcCryptoAESDH {
		extraCount := int(int32(binary.LittleEndian.Uint32(srvNonceBody[32:36])))
		dhOffset := 36 + 4*extraCount
		if len(srvNonceBody) < dhOffset+4+256 {
			conn.Close()
			return nil, errors.New("truncated server DH nonce")
		}
		paramSel := int32(binary.LittleEndian.Uint32(srvNonceBody[dhOffset : dhOffset+4]))
		if paramSel != rpcParamHash {
			conn.Close()
			return nil, errors.New("server DH param hash mismatch")
		}
		gB := srvNonceBody[dhOffset+4 : dhOffset+4+256]
		shared, ok := computeDHShared(gB, dhExp)
		if !ok {
			conn.Close()
			return nil, errors.New("invalid server g_b")
		}
		tempDH = shared[:]
	} else if schema != rpcCryptoAES {
		conn.Close()
		return nil, fmt.Errorf("unsupported server crypto schema %d", schema)
	}

	// 3. Derive AES-256-CBC keys & activate encryption
	rKey, rIV, wKey, wIV := deriveMEKeys(
		serverNonce[:],
		clientNonce[:],
		clientTS,
		remoteAddr.IP.To4(),
		uint16(remoteAddr.Port),
		ourIP,
		uint16(localAddr.Port),
		secret,
		tempDH,
	)
	rBlk, err := aes.NewCipher(rKey[:])
	if err != nil {
		conn.Close()
		return nil, err
	}
	wBlk, err := aes.NewCipher(wKey[:])
	if err != nil {
		conn.Close()
		return nil, err
	}
	mc.decCBC = cipher.NewCBCDecrypter(rBlk, rIV[:])
	mc.encCBC = cipher.NewCBCEncrypter(wBlk, wIV[:])
	mc.encrypted = true

	// 4. Send packet -1: RPC_HANDSHAKE
	var hsOut bytes.Buffer
	_ = binary.Write(&hsOut, binary.LittleEndian, rpcHandshake)
	_ = binary.Write(&hsOut, binary.LittleEndian, rpcFlagUseCRC32C)
	// sender_pid
	_ = binary.Write(&hsOut, binary.LittleEndian, binary.BigEndian.Uint32(ourIP))
	_ = binary.Write(&hsOut, binary.LittleEndian, int16(0))
	_ = binary.Write(&hsOut, binary.LittleEndian, pid)
	_ = binary.Write(&hsOut, binary.LittleEndian, utime)
	// peer_pid
	_ = binary.Write(&hsOut, binary.LittleEndian, binary.BigEndian.Uint32(remoteAddr.IP.To4()))
	_ = binary.Write(&hsOut, binary.LittleEndian, int16(remoteAddr.Port))
	_ = binary.Write(&hsOut, binary.LittleEndian, uint16(0))
	_ = binary.Write(&hsOut, binary.LittleEndian, int32(0))

	if err := mc.sendRPCPacket(hsOut.Bytes()); err != nil {
		conn.Close()
		return nil, err
	}

	// 5. Read server RPC_HANDSHAKE (-1)
	pktNum, srvHS, err := mc.readRPCPacket()
	if err != nil || pktNum != -1 || len(srvHS) < 32 {
		conn.Close()
		return nil, fmt.Errorf("bad server RPC_HANDSHAKE (num=%d, err=%v)", pktNum, err)
	}
	if int32(binary.LittleEndian.Uint32(srvHS[0:4])) != rpcHandshake {
		conn.Close()
		return nil, errors.New("server rejected RPC_HANDSHAKE")
	}
	srvFlags := int32(binary.LittleEndian.Uint32(srvHS[4:8]))
	if srvFlags&rpcFlagUseCRC32C != 0 {
		mc.useCRC32C = true
	}

	_ = conn.SetDeadline(time.Time{})
	go mc.readLoop()
	go mc.pingLoop()
	return mc, nil
}

func (mc *meClientConn) checksum(data []byte) uint32 {
	if mc.useCRC32C {
		return crc32.Checksum(data, crc32cTab)
	}
	return crc32.ChecksumIEEE(data)
}

func (mc *meClientConn) sendRPCPacket(payload []byte) error {
	if (len(payload) & 3) != 0 {
		return errors.New("rpc payload not 4-byte aligned")
	}
	mc.writeMu.Lock()
	defer mc.writeMu.Unlock()

	pktLen := 12 + len(payload)
	pktNum := mc.outPktNum
	mc.outPktNum++

	padBytes := 0
	if mc.encrypted && (pktLen%16) != 0 {
		padBytes = 16 - (pktLen % 16)
	}
	buf := make([]byte, pktLen+padBytes)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(pktLen))
	binary.LittleEndian.PutUint32(buf[4:8], uint32(pktNum))
	copy(buf[8:8+len(payload)], payload)
	crc := mc.checksum(buf[:8+len(payload)])
	binary.LittleEndian.PutUint32(buf[8+len(payload):pktLen], crc)

	for off := pktLen; off < len(buf); off += 4 {
		binary.LittleEndian.PutUint32(buf[off:off+4], 4) // 4-byte no-op padding
	}
	if mc.encrypted {
		mc.encCBC.CryptBlocks(buf, buf)
	}
	_ = mc.netConn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := mc.netConn.Write(buf)
	_ = mc.netConn.SetWriteDeadline(time.Time{})
	if err != nil {
		mc.close()
	}
	return err
}

func (mc *meClientConn) readPlainOrDecrypted(n int) ([]byte, error) {
	if !mc.encrypted {
		out := make([]byte, n)
		_, err := io.ReadFull(mc.netConn, out)
		return out, err
	}
	for len(mc.readLeft) < n {
		need := n - len(mc.readLeft)
		blocks := ((need + 15) / 16) * 16
		if blocks < 64 {
			blocks = 64
		}
		cipherBuf := make([]byte, blocks)
		got, err := io.ReadAtLeast(mc.netConn, cipherBuf, ((need+15)/16)*16)
		if err != nil {
			return nil, err
		}
		// Ensure full 16-byte blocks
		rem := got % 16
		if rem != 0 {
			if _, err := io.ReadFull(mc.netConn, cipherBuf[got:got+(16-rem)]); err != nil {
				return nil, err
			}
			got += 16 - rem
		}
		mc.decCBC.CryptBlocks(cipherBuf[:got], cipherBuf[:got])
		mc.readLeft = append(mc.readLeft, cipherBuf[:got]...)
	}
	out := make([]byte, n)
	copy(out, mc.readLeft[:n])
	mc.readLeft = mc.readLeft[n:]
	return out, nil
}

func (mc *meClientConn) readRPCPacket() (int32, []byte, error) {
	for {
		lenBytes, err := mc.readPlainOrDecrypted(4)
		if err != nil {
			return 0, nil, err
		}
		pktLen := int(int32(binary.LittleEndian.Uint32(lenBytes)))
		if pktLen == 4 {
			continue // 4-byte block alignment padding
		}
		if pktLen < 16 || (pktLen&3) != 0 || pktLen > MaxPacketLen+1024 {
			return 0, nil, fmt.Errorf("invalid ME packet len %d", pktLen)
		}
		rest, err := mc.readPlainOrDecrypted(pktLen - 4)
		if err != nil {
			return 0, nil, err
		}
		full := make([]byte, pktLen)
		copy(full[0:4], lenBytes)
		copy(full[4:], rest)

		gotCRC := binary.LittleEndian.Uint32(full[pktLen-4 : pktLen])
		expCRC := mc.checksum(full[:pktLen-4])
		if gotCRC != expCRC {
			return 0, nil, fmt.Errorf("ME crc mismatch: got %08x want %08x", gotCRC, expCRC)
		}
		pktNum := int32(binary.LittleEndian.Uint32(full[4:8]))
		if pktNum != mc.inPktNum {
			return 0, nil, fmt.Errorf("ME seq mismatch: got %d want %d", pktNum, mc.inPktNum)
		}
		mc.inPktNum++
		return pktNum, full[8 : pktLen-4], nil
	}
}

func (mc *meClientConn) readLoop() {
	defer mc.close()
	for !mc.closed.Load() {
		_, body, err := mc.readRPCPacket()
		if err != nil || len(body) < 4 {
			return
		}
		op := int32(binary.LittleEndian.Uint32(body[0:4]))
		switch op {
		case rpcPing:
			if len(body) >= 12 {
				var pong [12]byte
				binary.LittleEndian.PutUint32(pong[0:4], 0x84511620)
				copy(pong[4:12], body[4:12])
				_ = mc.sendRPCPacket(pong[:])
			}
		case rpcPong:
			// keepalive ok
		case rpcProxyAns:
			if len(body) >= 16 {
				extID := int64(binary.LittleEndian.Uint64(body[8:16]))
				data := append([]byte(nil), body[16:]...)
				mc.dispatch(extID, MEEvent{Payload: data})
			}
		case rpcSimpleAck:
			if len(body) >= 16 {
				extID := int64(binary.LittleEndian.Uint64(body[4:12]))
				confirm := int32(binary.LittleEndian.Uint32(body[12:16]))
				mc.dispatch(extID, MEEvent{IsSimpleAck: true, SimpleAck: confirm})
			}
		case rpcCloseExt:
			if len(body) >= 12 {
				extID := int64(binary.LittleEndian.Uint64(body[4:12]))
				mc.dispatch(extID, MEEvent{Closed: true})
			}
		}
	}
}

func (mc *meClientConn) dispatch(extID int64, ev MEEvent) {
	mc.regMu.RLock()
	ch, ok := mc.sessions[extID]
	mc.regMu.RUnlock()
	if !ok {
		if !ev.Closed {
			var buf [12]byte
			binary.LittleEndian.PutUint32(buf[0:4], uint32(rpcCloseConn))
			binary.LittleEndian.PutUint64(buf[4:12], uint64(extID))
			_ = mc.sendRPCPacket(buf[:])
		}
		return
	}
	select {
	case ch <- ev:
	default:
	}
}

func (mc *meClientConn) pingLoop() {
	t := time.NewTicker(25 * time.Second)
	defer t.Stop()
	for range t.C {
		if mc.closed.Load() {
			return
		}
		var ping [12]byte
		binary.LittleEndian.PutUint32(ping[0:4], uint32(rpcPing))
		binary.LittleEndian.PutUint64(ping[4:12], uint64(time.Now().UnixNano()))
		if err := mc.sendRPCPacket(ping[:]); err != nil {
			return
		}
	}
}

func (mc *meClientConn) close() {
	if mc.closed.CompareAndSwap(false, true) {
		_ = mc.netConn.Close()
		mc.regMu.Lock()
		for _, ch := range mc.sessions {
			select {
			case ch <- MEEvent{Closed: true}:
			default:
			}
		}
		clear(mc.sessions)
		mc.regMu.Unlock()
	}
}

func isGoodDHBin(data []byte) bool {
	nonZero := false
	for i := 0; i < 8; i++ {
		if data[i] != 0 {
			nonZero = true
			break
		}
	}
	if !nonZero {
		return false
	}
	for i := 0; i < 8; i++ {
		if data[i] > rpcDHPrimeBytes[i] {
			return false
		}
		if data[i] < rpcDHPrimeBytes[i] {
			return true
		}
	}
	return false
}

func createDHKeyPair() (gA [256]byte, exp *big.Int, err error) {
	var aBytes [256]byte
	for {
		if _, err := rand.Read(aBytes[:]); err != nil {
			return gA, nil, err
		}
		a := new(big.Int).SetBytes(aBytes[:])
		val := new(big.Int).Exp(rpcDHGen, a, rpcDHPrime)
		vb := val.Bytes()
		if len(vb) <= 240 || len(vb) > 256 {
			continue
		}
		clear(gA[:])
		copy(gA[256-len(vb):], vb)
		if isGoodDHBin(gA[:]) {
			return gA, a, nil
		}
	}
}

func computeDHShared(gB []byte, exp *big.Int) ([256]byte, bool) {
	var out [256]byte
	if len(gB) != 256 || !isGoodDHBin(gB) {
		return out, false
	}
	base := new(big.Int).SetBytes(gB)
	shared := new(big.Int).Exp(base, exp, rpcDHPrime)
	sb := shared.Bytes()
	if len(sb) <= 240 || len(sb) > 256 {
		return out, false
	}
	copy(out[256-len(sb):], sb)
	return out, true
}

func deriveMEKeys(
	nonceSrv, nonceCli []byte,
	cliTS int32,
	srvIP net.IP, srvPort uint16,
	cliIP net.IP, cliPort uint16,
	secret []byte,
	tempDH []byte,
) (readKey [32]byte, readIV [16]byte, writeKey [32]byte, writeIV [16]byte) {
	var str [600]byte
	copy(str[0:16], nonceSrv[:16])
	copy(str[16:32], nonceCli[:16])
	binary.LittleEndian.PutUint32(str[32:36], uint32(cliTS))
	binary.LittleEndian.PutUint32(str[36:40], binary.BigEndian.Uint32(srvIP.To4()))
	binary.LittleEndian.PutUint16(str[40:42], cliPort)
	copy(str[42:48], "CLIENT")
	binary.LittleEndian.PutUint32(str[48:52], binary.BigEndian.Uint32(cliIP.To4()))
	binary.LittleEndian.PutUint16(str[52:54], srvPort)
	copy(str[54:54+len(secret)], secret)
	copy(str[54+len(secret):70+len(secret)], nonceSrv[:16])
	strLen := 70 + len(secret)
	copy(str[strLen:strLen+16], nonceCli[:16])
	strLen += 16

	if len(tempDH) > 0 {
		for i := 0; i < len(tempDH); i++ {
			str[i] ^= tempDH[i]
		}
		if strLen < len(tempDH) {
			strLen = len(tempDH)
		}
	}

	m1 := md5.Sum(str[1:strLen])
	s1 := sha1.Sum(str[0:strLen])
	m2 := md5.Sum(str[2:strLen])
	copy(writeKey[0:12], m1[0:12])
	copy(writeKey[12:32], s1[0:20])
	writeIV = m2

	str[42] ^= 'C' ^ 'S'
	str[43] ^= 'L' ^ 'E'
	str[44] ^= 'I' ^ 'R'
	str[45] ^= 'E' ^ 'V'
	str[46] ^= 'N' ^ 'E'
	str[47] ^= 'T' ^ 'R'
	m1r := md5.Sum(str[1:strLen])
	s1r := sha1.Sum(str[0:strLen])
	m2r := md5.Sum(str[2:strLen])
	copy(readKey[0:12], m1r[0:12])
	copy(readKey[12:32], s1r[0:20])
	readIV = m2r
	return
}
