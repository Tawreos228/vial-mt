package mtproto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"sync"
)

const (
	TagPaddedIntermediate uint32 = 0xdddddddd
	TagIntermediate       uint32 = 0xeeeeeeee
	TagAbridged           uint32 = 0xefefefef

	QuickAckMask uint32 = 0x80000000
	MaxPacketLen int    = 2 * 1024 * 1024
)

type Obfuscated2Stream struct {
	rw       io.ReadWriter
	dec      cipher.Stream
	wmu      sync.Mutex
	enc      cipher.Stream
	Tag      uint32
	DCID     int16
	IsPadded bool
}

// AcceptClientObfuscated2 reads the 64-byte Obfuscated2 header from a FakeTLS client stream,
// derives the salted AES-256-CTR ciphers using userSecret, and extracts tag & target DC ID.
func AcceptClientObfuscated2(rw io.ReadWriter, userSecret [16]byte) (*Obfuscated2Stream, error) {
	var hdr [64]byte
	if _, err := io.ReadFull(rw, hdr[:]); err != nil {
		return nil, err
	}

	var k [48]byte
	copy(k[:32], hdr[8:40])
	copy(k[32:48], userSecret[:])
	readKey := sha256.Sum256(k[:])

	var readIV [16]byte
	copy(readIV[:], hdr[40:56])

	var revKey [32]byte
	for i := 0; i < 32; i++ {
		revKey[i] = hdr[55-i]
	}
	copy(k[:32], revKey[:])
	copy(k[32:48], userSecret[:])
	writeKey := sha256.Sum256(k[:])

	var writeIV [16]byte
	for i := 0; i < 16; i++ {
		writeIV[i] = hdr[23-i]
	}

	rBlock, err := aes.NewCipher(readKey[:])
	if err != nil {
		return nil, err
	}
	wBlock, err := aes.NewCipher(writeKey[:])
	if err != nil {
		return nil, err
	}

	dec := cipher.NewCTR(rBlock, readIV[:])
	enc := cipher.NewCTR(wBlock, writeIV[:])

	var decHdr [64]byte
	dec.XORKeyStream(decHdr[:], hdr[:])

	tag := binary.LittleEndian.Uint32(decHdr[56:60])
	if tag != TagPaddedIntermediate && tag != TagIntermediate && tag != TagAbridged {
		return nil, fmt.Errorf("invalid obfuscated2 tag 0x%08x", tag)
	}
	dcID := int16(binary.LittleEndian.Uint16(decHdr[60:62]))

	return &Obfuscated2Stream{
		rw:       rw,
		dec:      dec,
		enc:      enc,
		Tag:      tag,
		DCID:     dcID,
		IsPadded: tag == TagPaddedIntermediate,
	}, nil
}

// ReadPacket reads a single decrypted MTProto packet (stripping 0..3 random pad bytes if padded intermediate).
func (s *Obfuscated2Stream) ReadPacket() (payload []byte, quickAck bool, err error) {
	if s.Tag == TagAbridged {
		var b [1]byte
		if _, err := io.ReadFull(s.rw, b[:]); err != nil {
			return nil, false, err
		}
		s.dec.XORKeyStream(b[:], b[:])
		v := b[0]
		if v&0x80 != 0 {
			quickAck = true
			v &^= 0x80
		}
		var length int
		if v == 0x7f {
			var ext [3]byte
			if _, err := io.ReadFull(s.rw, ext[:]); err != nil {
				return nil, false, err
			}
			s.dec.XORKeyStream(ext[:], ext[:])
			length = (int(ext[0]) | int(ext[1])<<8 | int(ext[2])<<16) * 4
		} else {
			length = int(v) * 4
		}
		if length < 4 || length > MaxPacketLen {
			return nil, false, fmt.Errorf("bad abridged packet length %d", length)
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(s.rw, buf); err != nil {
			return nil, false, err
		}
		s.dec.XORKeyStream(buf, buf)
		return buf, quickAck, nil
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(s.rw, lenBuf[:]); err != nil {
		return nil, false, err
	}
	s.dec.XORKeyStream(lenBuf[:], lenBuf[:])
	rawLen := binary.LittleEndian.Uint32(lenBuf[:])
	if rawLen&QuickAckMask != 0 {
		quickAck = true
		rawLen &^= QuickAckMask
	}
	pktLen := int(rawLen)
	if pktLen < 4 || pktLen > MaxPacketLen {
		return nil, false, fmt.Errorf("bad intermediate packet length %d", pktLen)
	}
	if !s.IsPadded && (pktLen&3) != 0 {
		return nil, false, fmt.Errorf("unaligned non-padded packet length %d", pktLen)
	}

	buf := make([]byte, pktLen)
	if _, err := io.ReadFull(s.rw, buf); err != nil {
		return nil, false, err
	}
	s.dec.XORKeyStream(buf, buf)
	if s.IsPadded {
		buf = buf[:pktLen&-4]
	}
	return buf, quickAck, nil
}

// WritePacket writes an MTProto packet back to the client (adding 0..3 random pad bytes in padded mode).
func (s *Obfuscated2Stream) WritePacket(payload []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()

	if s.Tag == TagAbridged {
		if len(payload)%4 != 0 {
			return errors.New("abridged payload not 4-byte aligned")
		}
		words := len(payload) / 4
		var frame []byte
		if words < 0x7f {
			frame = make([]byte, 1+len(payload))
			frame[0] = byte(words)
			copy(frame[1:], payload)
		} else {
			frame = make([]byte, 4+len(payload))
			frame[0] = 0x7f
			frame[1] = byte(words)
			frame[2] = byte(words >> 8)
			frame[3] = byte(words >> 16)
			copy(frame[4:], payload)
		}
		s.enc.XORKeyStream(frame, frame)
		_, err := s.rw.Write(frame)
		return err
	}

	padLen := 0
	if s.IsPadded {
		// Official MTProxy net-tcp-rpc-common.c uses (lrand48_j() & 3) -> 0..3 random pad bytes ONLY!
		padLen = mathrand.IntN(4)
	}
	totalPayload := len(payload) + padLen
	frame := make([]byte, 4+totalPayload)
	binary.LittleEndian.PutUint32(frame[0:4], uint32(totalPayload))
	copy(frame[4:4+len(payload)], payload)
	if padLen > 0 {
		_, _ = rand.Read(frame[4+len(payload):])
	}
	s.enc.XORKeyStream(frame, frame)
	_, err := s.rw.Write(frame)
	return err
}

// WriteSimpleAck sends a raw 4-byte quickack confirmation token back to the client
// (matching net-tcp-rpc-common.c \xdd raw 4-byte confirmation, byte-swapped in abridged mode).
func (s *Obfuscated2Stream) WriteSimpleAck(confirm int32) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()

	var buf [4]byte
	if s.Tag == TagAbridged {
		binary.BigEndian.PutUint32(buf[:], uint32(confirm))
	} else {
		binary.LittleEndian.PutUint32(buf[:], uint32(confirm))
	}
	s.enc.XORKeyStream(buf[:], buf[:])
	_, err := s.rw.Write(buf[:])
	return err
}
