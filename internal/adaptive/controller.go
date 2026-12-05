package adaptive

import (
	"fmt"
	"log"
	"net"
	"sync"
	"time"
)

type Strategy string

const (
	StrategySplit        Strategy = "S1_SPLIT"
	StrategyDisorder     Strategy = "S2_DISORDER"
	StrategyBadsumDecoy  Strategy = "S3_BADSUM_DECOY"
	StrategyLowTTLDecoy  Strategy = "S4_LOWTTL_DECOY"
	StrategyComboStealth Strategy = "S5_COMBO_STEALTH"
	StrategyPassthrough  Strategy = "S0_PASSTHROUGH"
)

var DefaultRotation = []Strategy{
	StrategyDisorder,
	StrategyComboStealth,
	StrategyLowTTLDecoy,
	StrategyBadsumDecoy,
	StrategySplit,
}

type SubnetState struct {
	Subnet           string    `json:"subnet"`
	CurrentStrategy  Strategy  `json:"current_strategy"`
	StrategyIdx      int       `json:"strategy_idx"`
	LastObservedTTL  uint8     `json:"last_observed_ttl"`
	EstimatedHops    int       `json:"estimated_hops"`
	MinEstimatedHops int       `json:"min_estimated_hops"`
	ConsecFailures   int       `json:"consecutive_failures"`
	TotalSuccesses   int64     `json:"total_successes"`
	TotalFailures    int64     `json:"total_failures"`
	Rotations        int64     `json:"rotations"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type Controller struct {
	mu              sync.RWMutex
	adaptiveEnabled bool
	fixedStrategy   Strategy
	subnets         map[string]*SubnetState
	ttlByPeer       map[string]uint8 // ip:port -> observed SYN TTL
}

func NewController(defaultStrat string, adaptiveEnabled bool) *Controller {
	fixed := StrategyDisorder
	switch Strategy(defaultStrat) {
	case StrategySplit, StrategyDisorder, StrategyBadsumDecoy, StrategyLowTTLDecoy, StrategyComboStealth, StrategyPassthrough:
		fixed = Strategy(defaultStrat)
	case "auto", "":
		fixed = StrategyDisorder
	}
	c := &Controller{
		adaptiveEnabled: adaptiveEnabled,
		fixedStrategy:   fixed,
		subnets:         make(map[string]*SubnetState),
		ttlByPeer:       make(map[string]uint8),
	}
	go c.cleanupLoop()
	return c
}

func subnetKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return fmt.Sprintf("%s/24", masked.String())
	}
	masked := ip.Mask(net.CIDRMask(48, 128))
	return fmt.Sprintf("%s/48", masked.String())
}

func (c *Controller) RecordSynTTL(srcIP net.IP, srcPort uint16, ttl uint8, hops int) {
	key := subnetKey(srcIP)
	peerKey := fmt.Sprintf("%s:%d", srcIP.String(), srcPort)

	c.mu.Lock()
	defer c.mu.Unlock()
	c.ttlByPeer[peerKey] = ttl
	st := c.getOrCreateLocked(key)
	st.LastObservedTTL = ttl
	st.EstimatedHops = hops
	if hops >= 3 && (st.MinEstimatedHops == 0 || hops < st.MinEstimatedHops) {
		st.MinEstimatedHops = hops
	}
	st.UpdatedAt = time.Now()
}

// SelectStrategy returns the active desync strategy and safe minimum hop count for dstIP:dstPort.
func (c *Controller) SelectStrategy(dstIP net.IP, dstPort uint16) (Strategy, int) {
	key := subnetKey(dstIP)
	peerKey := fmt.Sprintf("%s:%d", dstIP.String(), dstPort)

	c.mu.RLock()
	defer c.mu.RUnlock()

	hops := 15
	if st, ok := c.subnets[key]; ok {
		if st.MinEstimatedHops > 0 {
			hops = st.MinEstimatedHops
		} else if st.EstimatedHops > 0 {
			hops = st.EstimatedHops
		}
		if c.adaptiveEnabled {
			return st.CurrentStrategy, hops
		}
	}
	if ttl, ok := c.ttlByPeer[peerKey]; ok && ttl <= 64 {
		hops = int(64 - ttl)
	}
	return c.fixedStrategy, hops
}

func (c *Controller) OnHandshakeFailure(clientAddr *net.TCPAddr, reason string) {
	c.recordFailure(clientAddr.IP, reason)
}

func (c *Controller) OnSessionEstablished(clientAddr *net.TCPAddr, rawConn *net.TCPConn) {
	if rawConn == nil || !c.adaptiveEnabled {
		return
	}
	// Launch early-stall TCP_INFO watchdog (+4s and +9s) to catch TSPU post-handshake blackholes!
	go c.monitorEarlyStall(clientAddr.IP, rawConn)
}

func (c *Controller) OnSessionClosed(clientAddr *net.TCPAddr, rawConn *net.TCPConn, sentBytes, recvBytes int64, dur time.Duration) {
	key := subnetKey(clientAddr.IP)

	// Healthy session: exchanged meaningful traffic in both directions
	if sentBytes >= 2048 && recvBytes >= 512 {
		c.mu.Lock()
		st := c.getOrCreateLocked(key)
		st.ConsecFailures = 0
		st.TotalSuccesses++
		st.UpdatedAt = time.Now()
		c.mu.Unlock()
		return
	}

	// Very short / near-zero-byte session with retransmissions indicates post-handshake DPI drop
	if dur < 20*time.Second && sentBytes < 1500 && hasUnackedRetransmits(rawConn) {
		c.recordFailure(clientAddr.IP, "post_hs_retransmit_stall")
	}
}

func (c *Controller) recordFailure(ip net.IP, reason string) {
	key := subnetKey(ip)
	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getOrCreateLocked(key)
	st.TotalFailures++
	st.ConsecFailures++
	st.UpdatedAt = time.Now()

	if c.adaptiveEnabled && st.ConsecFailures >= 2 {
		old := st.CurrentStrategy
		st.StrategyIdx = (st.StrategyIdx + 1) % len(DefaultRotation)
		st.CurrentStrategy = DefaultRotation[st.StrategyIdx]
		st.ConsecFailures = 0
		st.Rotations++
		log.Printf("[adaptive] subnet %s rotated strategy %s -> %s (reason=%s, hops=%d)",
			key, old, st.CurrentStrategy, reason, st.EstimatedHops)
	}
}

func (c *Controller) getOrCreateLocked(key string) *SubnetState {
	if st, ok := c.subnets[key]; ok {
		return st
	}
	initStrat := c.fixedStrategy
	idx := 0
	for i, s := range DefaultRotation {
		if s == initStrat {
			idx = i
			break
		}
	}
	st := &SubnetState{
		Subnet:          key,
		CurrentStrategy: initStrat,
		StrategyIdx:     idx,
		EstimatedHops:   16,
		UpdatedAt:       time.Now(),
	}
	c.subnets[key] = st
	return st
}

func (c *Controller) SnapshotStats() any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	list := make([]SubnetState, 0, len(c.subnets))
	for _, st := range c.subnets {
		list = append(list, *st)
	}
	return map[string]any{
		"enabled":         c.adaptiveEnabled,
		"tracked_subnets": len(list),
		"subnets":         list,
	}
}

func (c *Controller) cleanupLoop() {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for now := range t.C {
		c.mu.Lock()
		clear(c.ttlByPeer)
		for k, st := range c.subnets {
			if now.Sub(st.UpdatedAt) > 12*time.Hour {
				delete(c.subnets, k)
			}
		}
		c.mu.Unlock()
	}
}
