package desync

import (
	"encoding/binary"
	"errors"
)

type IPv4TCPPacket struct {
	Raw        []byte
	IPHdrLen   int
	TCPHdrLen  int
	TotalLen   int
	TTL        uint8
	SrcIP      [4]byte
	DstIP      [4]byte
	SrcPort    uint16
	DstPort    uint16
	Seq        uint32
	Ack        uint32
	Flags      uint8
	Window     uint16
	TCPOptions []byte
	Payload    []byte
}

type SegmentMods struct {
	CorruptChecksum bool
	AckDelta        int32 // signed offset applied to tmpl.Ack (RFC 5961 out-of-window ACK fooling)
	TSValDelta      int32 // signed offset applied to TCP Timestamp TSval (RFC 7323 PAWS fooling)
}

const (
	TCPFlagFIN = 0x01
	TCPFlagSYN = 0x02
	TCPFlagRST = 0x04
	TCPFlagPSH = 0x08
	TCPFlagACK = 0x10
)

func ParseIPv4TCP(raw []byte) (*IPv4TCPPacket, error) {
	if len(raw) < 40 || (raw[0]>>4) != 4 {
		return nil, errors.New("not ipv4 packet")
	}
	ipHdrLen := int(raw[0]&0x0f) * 4
	if ipHdrLen < 20 || len(raw) < ipHdrLen+20 {
		return nil, errors.New("short ipv4 header")
	}
	if raw[9] != 6 { // IPPROTO_TCP
		return nil, errors.New("not tcp")
	}
	totalLen := int(binary.BigEndian.Uint16(raw[2:4]))
	if totalLen > len(raw) || totalLen < ipHdrLen+20 {
		totalLen = len(raw)
	}

	tcp := raw[ipHdrLen:totalLen]
	tcpHdrLen := int(tcp[12]>>4) * 4
	if tcpHdrLen < 20 || len(tcp) < tcpHdrLen {
		return nil, errors.New("short tcp header")
	}

	p := &IPv4TCPPacket{
		Raw:       raw[:totalLen],
		IPHdrLen:  ipHdrLen,
		TCPHdrLen: tcpHdrLen,
		TotalLen:  totalLen,
		TTL:       raw[8],
		SrcPort:   binary.BigEndian.Uint16(tcp[0:2]),
		DstPort:   binary.BigEndian.Uint16(tcp[2:4]),
		Seq:       binary.BigEndian.Uint32(tcp[4:8]),
		Ack:       binary.BigEndian.Uint32(tcp[8:12]),
		Flags:     tcp[13],
		Window:    binary.BigEndian.Uint16(tcp[14:16]),
		Payload:   tcp[tcpHdrLen:],
	}
	copy(p.SrcIP[:], raw[12:16])
	copy(p.DstIP[:], raw[16:20])
	if tcpHdrLen > 20 {
		p.TCPOptions = append([]byte(nil), tcp[20:tcpHdrLen]...)
	}
	return p, nil
}

func (p *IPv4TCPPacket) IsSynAck() bool {
	return len(p.Payload) == 0 &&
		(p.Flags&(TCPFlagSYN|TCPFlagACK|TCPFlagRST|TCPFlagFIN)) == (TCPFlagSYN|TCPFlagACK)
}

func (p *IPv4TCPPacket) IsServerHello() bool {
	// TLS 1.2/1.3 ServerHello record starts with: 16 03 03 <len_hi> <len_lo> 02
	return len(p.Payload) >= 40 &&
		p.Payload[0] == 0x16 &&
		p.Payload[1] == 0x03 &&
		p.Payload[2] == 0x03 &&
		p.Payload[5] == 0x02
}

// HasTCPTimestamp locates the RFC 7323 TCP Timestamp option (kind=8, len=10) inside opts.
func HasTCPTimestamp(opts []byte) (tsVal uint32, tsEcr uint32, offset int, ok bool) {
	i := 0
	for i < len(opts) {
		kind := opts[i]
		if kind == 0 { // TCPOPT_EOL
			break
		}
		if kind == 1 { // TCPOPT_NOP
			i++
			continue
		}
		if i+2 > len(opts) {
			break
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			break
		}
		if kind == 8 && optLen == 10 {
			tsVal = binary.BigEndian.Uint32(opts[i+2 : i+6])
			tsEcr = binary.BigEndian.Uint32(opts[i+6 : i+10])
			return tsVal, tsEcr, i, true
		}
		i += optLen
	}
	return 0, 0, -1, false
}

// BuildRawSegment crafts a raw IPv4+TCP packet preserving original TCP options.
func BuildRawSegment(
	tmpl *IPv4TCPPacket,
	seq uint32,
	flags uint8,
	ttl uint8,
	ipID uint16,
	payload []byte,
	corruptTCPChecksum bool,
) []byte {
	return BuildRawSegmentEx(tmpl, seq, flags, ttl, ipID, payload, SegmentMods{
		CorruptChecksum: corruptTCPChecksum,
	})
}

// BuildRawSegmentEx crafts a raw IPv4+TCP packet with optional RFC 7323 TSval / RFC 5961 ACK fooling
// and recalculates valid IPv4 + TCP checksums (unless CorruptChecksum is requested).
func BuildRawSegmentEx(
	tmpl *IPv4TCPPacket,
	seq uint32,
	flags uint8,
	ttl uint8,
	ipID uint16,
	payload []byte,
	mods SegmentMods,
) []byte {
	optLen := len(tmpl.TCPOptions)
	// Pad options to 4-byte boundary if needed
	if rem := optLen % 4; rem != 0 {
		optLen += 4 - rem
	}
	tcpHdrLen := 20 + optLen
	totalLen := 20 + tcpHdrLen + len(payload)

	pkt := make([]byte, totalLen)
	// IPv4 header (20 bytes)
	pkt[0] = 0x45
	pkt[1] = 0x00
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], ipID)
	binary.BigEndian.PutUint16(pkt[6:8], 0x4000) // DF flag
	pkt[8] = ttl
	pkt[9] = 6 // TCP
	copy(pkt[12:16], tmpl.SrcIP[:])
	copy(pkt[16:20], tmpl.DstIP[:])
	binary.BigEndian.PutUint16(pkt[10:12], ipv4Checksum(pkt[0:20]))

	// TCP header
	tcp := pkt[20:]
	ack := uint32(int64(tmpl.Ack) + int64(mods.AckDelta))
	binary.BigEndian.PutUint16(tcp[0:2], tmpl.SrcPort)
	binary.BigEndian.PutUint16(tcp[2:4], tmpl.DstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = uint8((tcpHdrLen / 4) << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], tmpl.Window)
	if len(tmpl.TCPOptions) > 0 {
		copy(tcp[20:20+len(tmpl.TCPOptions)], tmpl.TCPOptions)
		for i := len(tmpl.TCPOptions); i < optLen; i++ {
			tcp[20+i] = 1 // TCPOPT_NOP
		}
		if mods.TSValDelta != 0 {
			if tsVal, _, off, ok := HasTCPTimestamp(tcp[20 : 20+len(tmpl.TCPOptions)]); ok {
				newTS := uint32(int64(tsVal) + int64(mods.TSValDelta))
				binary.BigEndian.PutUint32(tcp[20+off+2:20+off+6], newTS)
			}
		}
	}
	copy(tcp[tcpHdrLen:], payload)

	csum := tcpChecksum(tmpl.SrcIP, tmpl.DstIP, tcp)
	if mods.CorruptChecksum {
		csum ^= 0xbeef
		if csum == 0 {
			csum = 0xdead
		}
	}
	binary.BigEndian.PutUint16(tcp[16:18], csum)
	return pkt
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func tcpChecksum(srcIP, dstIP [4]byte, tcpSeg []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += 6 // IPPROTO_TCP
	sum += uint32(len(tcpSeg))

	i := 0
	for ; i+1 < len(tcpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcpSeg[i : i+2]))
	}
	if i < len(tcpSeg) {
		sum += uint32(tcpSeg[i]) << 8
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// InferHopCount estimates the network hop distance from an observed inbound SYN TTL.
func InferHopCount(observedTTL uint8) int {
	var initTTL int
	switch {
	case observedTTL <= 64:
		initTTL = 64
	case observedTTL <= 128:
		initTTL = 128
	default:
		initTTL = 255
	}
	hops := initTTL - int(observedTTL)
	if hops < 0 {
		return 0
	}
	return hops
}
