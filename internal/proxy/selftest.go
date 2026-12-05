package proxy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"vial-mt/internal/mtproto"
)

const codeResPQ uint32 = 0x05162463

// RunSelfTest dials a running vial-mt listener with 6 concurrent genuine Telegram FakeTLS (ee)
// + post-quantum X25519MLKEM768-sized ClientHello + Obfuscated2 connections across multiple DCs
// and verifies Telegram's resPQ reply on every stream!
func RunSelfTest(addr string, tlsDomain string, secret [16]byte) error {
	dcs := []int16{2, -2, 2, 4, 1, 5}
	errCh := make(chan error, len(dcs))
	var wg sync.WaitGroup
	for _, dc := range dcs {
		wg.Add(1)
		go func(dcID int16) {
			defer wg.Done()
			if err := runSingleSelfTest(addr, tlsDomain, secret, dcID); err != nil {
				errCh <- fmt.Errorf("DC %d: %w", dcID, err)
			}
		}(dc)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	return nil
}

func runSingleSelfTest(addr string, tlsDomain string, secret [16]byte, dcID int16) error {
	conn, err := net.DialTimeout("tcp4", addr, 5*time.Second)
	if err != nil {
		return fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// 1. Build authentic Telegram FakeTLS ClientHello
	hello, clientRandom, err := buildFakeTLSClientHello(tlsDomain, secret)
	if err != nil {
		return err
	}
	if _, err := conn.Write(hello); err != nil {
		return fmt.Errorf("write ClientHello: %w", err)
	}

	// 2. Read ServerHello + ChangeCipherSpec + EncryptedCert flight and verify server_random HMAC
	var shHdr [5]byte
	if _, err := io.ReadFull(conn, shHdr[:]); err != nil {
		return fmt.Errorf("read ServerHello hdr: %w", err)
	}
	if shHdr[0] != 0x16 || shHdr[1] != 0x03 || shHdr[2] != 0x03 {
		return fmt.Errorf("unexpected ServerHello hdr %x", shHdr)
	}
	shLen := int(binary.BigEndian.Uint16(shHdr[3:5]))
	shBody := make([]byte, shLen)
	if _, err := io.ReadFull(conn, shBody); err != nil {
		return fmt.Errorf("read ServerHello body: %w", err)
	}

	var ccsAndAppHdr [11]byte
	if _, err := io.ReadFull(conn, ccsAndAppHdr[:]); err != nil {
		return fmt.Errorf("read CCS+AppData hdr: %w", err)
	}
	if !bytes.Equal(ccsAndAppHdr[:9], []byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03}) {
		return fmt.Errorf("unexpected CCS+AppData hdr %x", ccsAndAppHdr)
	}
	encLen := int(binary.BigEndian.Uint16(ccsAndAppHdr[9:11]))
	encBody := make([]byte, encLen)
	if _, err := io.ReadFull(conn, encBody); err != nil {
		return fmt.Errorf("read fake cert body: %w", err)
	}

	// Verify server_random HMAC
	fullResp := make([]byte, 0, 5+shLen+11+encLen)
	fullResp = append(fullResp, shHdr[:]...)
	fullResp = append(fullResp, shBody...)
	fullResp = append(fullResp, ccsAndAppHdr[:]...)
	fullResp = append(fullResp, encBody...)

	var gotServerRand [32]byte
	copy(gotServerRand[:], fullResp[11:43])
	clear(fullResp[11:43])

	mac := hmac.New(sha256.New, secret[:])
	mac.Write(clientRandom[:])
	mac.Write(fullResp)
	expServerRand := mac.Sum(nil)
	if !hmac.Equal(gotServerRand[:], expServerRand[:32]) {
		return errors.New("ServerHello HMAC verification failed")
	}

	// 3. Send dummy ChangeCipherSpec + first ApplicationData containing salted Obfuscated2 header + req_pq_multi
	obfsHdr, cliEnc, cliDec, err := buildClientSaltedObfuscated2(secret, dcID)
	if err != nil {
		return err
	}

	// Build unencrypted MTProto req_pq_multi (40 bytes):
	// auth_key_id(8B=0) + msg_id(8B) + msg_len(4B=20) + op(4B=0xbe7e8ef1) + nonce(16B)
	var reqPQ [40]byte
	msgID := (time.Now().Unix() << 32) | 4
	binary.LittleEndian.PutUint64(reqPQ[8:16], uint64(msgID))
	binary.LittleEndian.PutUint32(reqPQ[16:20], 20)
	binary.LittleEndian.PutUint32(reqPQ[20:24], 0xbe7e8ef1)
	var pqNonce [16]byte
	_, _ = rand.Read(pqNonce[:])
	copy(reqPQ[24:40], pqNonce[:])

	// Frame reqPQ in padded-intermediate Obfuscated2 ([4B len=40][40B payload])
	obfsPayload := make([]byte, 44)
	binary.LittleEndian.PutUint32(obfsPayload[0:4], 40)
	copy(obfsPayload[4:44], reqPQ[:])
	cliEnc.XORKeyStream(obfsPayload, obfsPayload)

	firstAppPayload := append(obfsHdr[:], obfsPayload...)
	var outFlight bytes.Buffer
	outFlight.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
	outFlight.Write([]byte{0x17, 0x03, 0x03})
	_ = binary.Write(&outFlight, binary.BigEndian, uint16(len(firstAppPayload)))
	outFlight.Write(firstAppPayload)

	if _, err := conn.Write(outFlight.Bytes()); err != nil {
		return fmt.Errorf("write Obfuscated2+req_pq_multi: %w", err)
	}

	// 4. Read TLS ApplicationData stream from server, unwrap, decrypt Obfuscated2, check resPQ!
	var decStream bytes.Buffer
	for decStream.Len() < 44 {
		var rHdr [5]byte
		if _, err := io.ReadFull(conn, rHdr[:]); err != nil {
			return fmt.Errorf("read reply TLS hdr: %w", err)
		}
		if rHdr[0] != 0x17 {
			return fmt.Errorf("unexpected reply TLS type 0x%02x", rHdr[0])
		}
		rLen := int(binary.BigEndian.Uint16(rHdr[3:5]))
		chunk := make([]byte, rLen)
		if _, err := io.ReadFull(conn, chunk); err != nil {
			return fmt.Errorf("read reply TLS payload: %w", err)
		}
		cliDec.XORKeyStream(chunk, chunk)
		decStream.Write(chunk)
	}

	respBytes := decStream.Bytes()
	pktLen := int(binary.LittleEndian.Uint32(respBytes[0:4]) &^ mtproto.QuickAckMask)
	for len(respBytes) < 4+pktLen {
		var rHdr [5]byte
		if _, err := io.ReadFull(conn, rHdr[:]); err != nil {
			return fmt.Errorf("read more reply TLS hdr: %w", err)
		}
		rLen := int(binary.BigEndian.Uint16(rHdr[3:5]))
		chunk := make([]byte, rLen)
		if _, err := io.ReadFull(conn, chunk); err != nil {
			return fmt.Errorf("read more reply TLS payload: %w", err)
		}
		cliDec.XORKeyStream(chunk, chunk)
		decStream.Write(chunk)
		respBytes = decStream.Bytes()
	}

	mtReply := respBytes[4 : 4+(pktLen&-4)]
	if len(mtReply) < 40 {
		return fmt.Errorf("short MTProto reply (%d bytes)", len(mtReply))
	}
	replyOp := binary.LittleEndian.Uint32(mtReply[20:24])
	if replyOp != codeResPQ {
		return fmt.Errorf("unexpected MTProto reply op 0x%08x (want resPQ 0x05162463)", replyOp)
	}
	if !bytes.Equal(mtReply[24:40], pqNonce[:]) {
		return errors.New("resPQ nonce mismatch")
	}
	return nil
}

func buildFakeTLSClientHello(domain string, secret [16]byte) ([]byte, [32]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, [32]byte{}, err
	}
	pub := priv.PublicKey().Bytes()

	var sid [32]byte
	_, _ = rand.Read(sid[:])

	var exts bytes.Buffer
	domBytes := []byte(domain)
	var sni bytes.Buffer
	_ = binary.Write(&sni, binary.BigEndian, uint16(len(domBytes)+3))
	sni.WriteByte(0x00)
	_ = binary.Write(&sni, binary.BigEndian, uint16(len(domBytes)))
	sni.Write(domBytes)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sni.Len()))
	exts.Write(sni.Bytes())

	exts.Write([]byte{0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xec, 0x00, 0x1d})
	exts.Write([]byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04})
	// Simulate Chrome/Telegram Desktop 2026 post-quantum X25519MLKEM768 key_share (~1216B + X25519 32B)
	// so total ClientHello is ~1600 bytes (>1320B MSS) with SNI placed BEFORE key_share!
	mlkemShare := make([]byte, 1216)
	_, _ = rand.Read(mlkemShare)
	ksListLen := (2 + 2 + len(mlkemShare)) + (2 + 2 + len(pub))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x0033))
	_ = binary.Write(&exts, binary.BigEndian, uint16(2+ksListLen))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ksListLen))
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x11ec))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(mlkemShare)))
	exts.Write(mlkemShare)
	_ = binary.Write(&exts, binary.BigEndian, uint16(0x001d))
	_ = binary.Write(&exts, binary.BigEndian, uint16(len(pub)))
	exts.Write(pub)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32)) // zero client_random placeholder
	body.WriteByte(32)
	body.Write(sid[:])
	body.Write([]byte{0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03})
	body.Write([]byte{0x01, 0x00})
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	hsLen := body.Len()
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(4+hsLen))
	rec.WriteByte(0x01)
	rec.Write([]byte{byte(hsLen >> 16), byte(hsLen >> 8), byte(hsLen)})
	rec.Write(body.Bytes())

	hello := rec.Bytes()
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(hello)
	digest := mac.Sum(nil)

	var clientRandom [32]byte
	copy(clientRandom[:28], digest[:28])
	ts := uint32(time.Now().Unix()) ^ binary.LittleEndian.Uint32(digest[28:32])
	binary.LittleEndian.PutUint32(clientRandom[28:32], ts)
	copy(hello[11:43], clientRandom[:])
	return hello, clientRandom, nil
}

func buildClientSaltedObfuscated2(secret [16]byte, dcID int16) ([64]byte, cipher.Stream, cipher.Stream, error) {
	var hdr [64]byte
	_, _ = rand.Read(hdr[:])
	binary.LittleEndian.PutUint32(hdr[56:60], mtproto.TagPaddedIntermediate)
	binary.LittleEndian.PutUint16(hdr[60:62], uint16(dcID))

	var k [48]byte
	copy(k[:32], hdr[8:40])
	copy(k[32:48], secret[:])
	encKey := sha256.Sum256(k[:])
	var encIV [16]byte
	copy(encIV[:], hdr[40:56])

	var rev [32]byte
	for i := 0; i < 32; i++ {
		rev[i] = hdr[55-i]
	}
	copy(k[:32], rev[:])
	copy(k[32:48], secret[:])
	decKey := sha256.Sum256(k[:])
	var decIV [16]byte
	for i := 0; i < 16; i++ {
		decIV[i] = hdr[23-i]
	}

	eBlk, err := aes.NewCipher(encKey[:])
	if err != nil {
		return hdr, nil, nil, err
	}
	dBlk, err := aes.NewCipher(decKey[:])
	if err != nil {
		return hdr, nil, nil, err
	}
	enc := cipher.NewCTR(eBlk, encIV[:])
	dec := cipher.NewCTR(dBlk, decIV[:])

	var encHdr [64]byte
	enc.XORKeyStream(encHdr[:], hdr[:])
	copy(hdr[56:64], encHdr[56:64])
	return hdr, enc, dec, nil
}
