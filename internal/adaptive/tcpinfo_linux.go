//go:build linux

package adaptive

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

func hasUnackedRetransmits(tc *net.TCPConn) bool {
	if tc == nil {
		return false
	}
	rawConn, err := tc.SyscallConn()
	if err != nil {
		return false
	}
	stalled := false
	_ = rawConn.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil && info != nil {
			if info.Unacked > 0 && info.Retransmits >= 2 {
				stalled = true
			}
		}
	})
	return stalled
}

func (c *Controller) monitorEarlyStall(ip net.IP, tc *net.TCPConn) {
	for _, delay := range []time.Duration{4 * time.Second, 5 * time.Second} {
		time.Sleep(delay)
		if hasUnackedRetransmits(tc) {
			c.recordFailure(ip, "tcp_info_unacked_stall")
			_ = tc.Close() // Force immediate client reconnect onto rotated strategy!
			return
		}
	}
}
