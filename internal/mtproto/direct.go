package mtproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

var defaultDirectDCs = map[int16][]string{
	1:    {"149.154.175.50:443", "149.154.175.55:443"},
	-1:   {"149.154.175.50:443"},
	2:    {"149.154.167.51:443", "149.154.167.50:443"},
	-2:   {"149.154.167.51:443"},
	3:    {"149.154.175.100:443"},
	-3:   {"149.154.175.100:443"},
	4:    {"149.154.167.91:443", "149.154.167.92:443"},
	-4:   {"149.154.167.91:443"},
	5:    {"91.108.56.130:443", "149.154.171.5:443"},
	-5:   {"91.108.56.130:443"},
	203:  {"91.105.192.100:443"},
	-203: {"91.105.192.100:443"},
}

type DirectDCConn struct {
	conn net.Conn
	enc  cipher.Stream
	dec  cipher.Stream
}

// DialDirectDC opens a plain (unsalted) Obfuscated2 padded-intermediate connection directly to a Telegram DC.
func DialDirectDC(dcID int16, timeout time.Duration) (*DirectDCConn, error) {
	targets, ok := defaultDirectDCs[dcID]
	if !ok {
		absDC := dcID
		if absDC < 0 {
			absDC = -absDC
		}
		targets = defaultDirectDCs[absDC]
		if len(targets) == 0 {
			targets = defaultDirectDCs[2]
		}
	}

	var conn net.Conn
	var dialErr error
	for _, addr := range targets {
		conn, dialErr = net.DialTimeout("tcp4", addr, timeout)
		if dialErr == nil {
			break
		}
	}
	if conn == nil {
		return nil, fmt.Errorf("direct DC %d dial failed: %w", dcID, dialErr)
	}

	hdr, enc, dec, err := generatePlainObfuscated2Header(TagPaddedIntermediate, dcID)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(hdr[:]); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetWriteDeadline(time.Time{})

	return &DirectDCConn{conn: conn, enc: enc, dec: dec}, nil
}

func generatePlainObfuscated2Header(tag uint32, dcID int16) ([64]byte, cipher.Stream, cipher.Stream, error) {
	var hdr [64]byte
	for {
		if _, err := rand.Read(hdr[:]); err != nil {
			return hdr, nil, nil, err
		}
		if hdr[0] == 0xef {
			continue
		}
		first4 := binary.LittleEndian.Uint32(hdr[0:4])
		if first4 == 0x44414548 || first4 == 0x54534f50 || first4 == 0x20544547 ||
			first4 == 0x4954504f || first4 == 0xeeeeeeee || first4 == 0xdddddddd || first4 == 0x02010316 {
			continue
		}
		if binary.LittleEndian.Uint32(hdr[4:8]) == 0 {
			continue
		}
		break
	}

	binary.LittleEndian.PutUint32(hdr[56:60], tag)
	binary.LittleEndian.PutUint16(hdr[60:62], uint16(dcID))

	var writeKey [32]byte
	var writeIV [16]byte
	copy(writeKey[:], hdr[8:40])
	copy(writeIV[:], hdr[40:56])

	var readKey [32]byte
	var readIV [16]byte
	for i := 0; i < 32; i++ {
		readKey[i] = hdr[55-i]
	}
	for i := 0; i < 16; i++ {
		readIV[i] = hdr[23-i]
	}

	wBlock, err := aes.NewCipher(writeKey[:])
	if err != nil {
		return hdr, nil, nil, err
	}
	rBlock, err := aes.NewCipher(readKey[:])
	if err != nil {
		return hdr, nil, nil, err
	}

	enc := cipher.NewCTR(wBlock, writeIV[:])
	dec := cipher.NewCTR(rBlock, readIV[:])

	var encHdr [64]byte
	enc.XORKeyStream(encHdr[:], hdr[:])
	copy(hdr[56:64], encHdr[56:64])
	return hdr, enc, dec, nil
}

func (d *DirectDCConn) SendPacket(payload []byte, quickAck bool) error {
	rawLen := uint32(len(payload))
	if quickAck {
		rawLen |= QuickAckMask
	}
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame[0:4], rawLen)
	copy(frame[4:], payload)
	d.enc.XORKeyStream(frame, frame)
	_, err := d.conn.Write(frame)
	return err
}

func (d *DirectDCConn) ReadPacket() (payload []byte, isSimpleAck bool, simpleAck int32, err error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(d.conn, lenBuf[:]); err != nil {
		return nil, false, 0, err
	}
	d.dec.XORKeyStream(lenBuf[:], lenBuf[:])
	rawWord := binary.LittleEndian.Uint32(lenBuf[:])
	if rawWord&QuickAckMask != 0 {
		return nil, true, int32(rawWord), nil
	}
	pktLen := int(rawWord)
	if pktLen < 4 || pktLen > MaxPacketLen {
		return nil, false, 0, errors.New("bad direct DC packet length")
	}
	buf := make([]byte, pktLen)
	if _, err := io.ReadFull(d.conn, buf); err != nil {
		return nil, false, 0, err
	}
	d.dec.XORKeyStream(buf, buf)
	return buf[:pktLen&-4], false, 0, nil
}

func (d *DirectDCConn) Close() error {
	return d.conn.Close()
}
