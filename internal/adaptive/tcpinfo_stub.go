//go:build !linux

package adaptive

import "net"

func hasUnackedRetransmits(_ *net.TCPConn) bool       { return false }
func (c *Controller) monitorEarlyStall(_ net.IP, _ *net.TCPConn) {}
