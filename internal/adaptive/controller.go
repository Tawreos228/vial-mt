package adaptive

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type Strategy string

const (
	StrategyPassthrough    Strategy = "S0_PASSTHROUGH"
	StrategySplit          Strategy = "S1_SPLIT"
	StrategyDisorder       Strategy = "S2_DISORDER"
	StrategyBadsumDecoy    Strategy = "S3_BADSUM_DECOY"
	StrategyLowTTLDecoy    Strategy = "S4_LOWTTL_DECOY"
	StrategyComboStealth   Strategy = "S5_COMBO_STEALTH"
	StrategyPAWSTSDecoy    Strategy = "S6_PAWS_TS_DECOY"
	StrategySeqOvlDisorder Strategy = "S7_SEQOVL_DISORDER"
	StrategyBadAckDecoy    Strategy = "S8_BADACK_DECOY"
)

const (
	baseFailureThreshold   = 4
	stickyFailureThreshold = 6
	stickySuccessMin       = 10
	rotationCooldown       = 15 * time.Second
	subnetStateMaxAge      = 7 * 24 * time.Hour
)

var DefaultRotation = []Strategy{
	StrategyComboStealth,
	StrategyPAWSTSDecoy,
	StrategySeqOvlDisorder,
	StrategyBadAckDecoy,
	StrategyLowTTLDecoy,
	StrategyBadsumDecoy,
	StrategyDisorder,
	StrategySplit,
}

func IsKnownStrategy(s Strategy) bool {
	switch s {
	case StrategyPassthrough, StrategySplit, StrategyDisorder, StrategyBadsumDecoy,
		StrategyLowTTLDecoy, StrategyComboStealth, StrategyPAWSTSDecoy,
		StrategySeqOvlDisorder, StrategyBadAckDecoy:
		return true
	default:
		return false
	}
}

func rotationIndexOf(s Strategy) int {
	for i, item := range DefaultRotation {
		if item == s {
			return i
		}
	}
	return 0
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
	InboundDrops     int64     `json:"inbound_drops,omitempty"`
	Rotations        int64     `json:"rotations"`
	LastRotatedAt    time.Time `json:"last_rotated_at,omitempty"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type persistedState struct {
	SavedAt time.Time               `json:"saved_at"`
	Subnets map[string]*SubnetState `json:"subnets"`
}

type Controller struct {
	mu              sync.RWMutex
	adaptiveEnabled bool
	fixedStrategy   Strategy
	stateFile       string
	subnets         map[string]*SubnetState
	ttlByPeer       map[string]uint8 // ip:port -> observed SYN TTL
	lastInboundLog  map[string]time.Time

	ignoredEarlyEOF    atomic.Int64
	ignoredIdleTimeout atomic.Int64
	ignoredInboundDrop atomic.Int64
	cooldownSkips      atomic.Int64
}

func NewController(defaultStrat string, adaptiveEnabled bool, stateFile string) *Controller {
	fixed := StrategyComboStealth
	cand := Strategy(defaultStrat)
	if IsKnownStrategy(cand) {
		fixed = cand
	} else if defaultStrat == "auto" || defaultStrat == "" {
		fixed = StrategyComboStealth
	}

	c := &Controller{
		adaptiveEnabled: adaptiveEnabled,
		fixedStrategy:   fixed,
		stateFile:       stateFile,
		subnets:         make(map[string]*SubnetState),
		ttlByPeer:       make(map[string]uint8),
		lastInboundLog:  make(map[string]time.Time),
	}
	if stateFile != "" {
		if loaded, err := c.LoadState(stateFile); err != nil {
			if !os.IsNotExist(err) {
				log.Printf("[adaptive] state load warning (%s): %v", stateFile, err)
			}
		} else if loaded > 0 {
			log.Printf("[adaptive] restored %d /24 subnet profiles from %s", loaded, stateFile)
		}
	}
	go c.backgroundLoop()
	return c
}

func (c *Controller) LoadState(path string) (int, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return 0, err
	}
	now := time.Now()
	count := 0

	c.mu.Lock()
	defer c.mu.Unlock()
	for k, st := range ps.Subnets {
		if st == nil || now.Sub(st.UpdatedAt) > subnetStateMaxAge {
			continue
		}
		if !IsKnownStrategy(st.CurrentStrategy) || st.CurrentStrategy == StrategyPassthrough {
			st.CurrentStrategy = c.fixedStrategy
		}
		st.StrategyIdx = rotationIndexOf(st.CurrentStrategy)
		st.ConsecFailures = 0
		c.subnets[k] = st
		count++
	}
	return count, nil
}

func (c *Controller) SaveState() error {
	if c.stateFile == "" {
		return nil
	}
	c.mu.RLock()
	snap := persistedState{
		SavedAt: time.Now(),
		Subnets: make(map[string]*SubnetState, len(c.subnets)),
	}
	for k, st := range c.subnets {
		cp := *st
		snap.Subnets[k] = &cp
	}
	c.mu.RUnlock()

	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.stateFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, c.stateFile)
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
	switch reason {
	case "client_early_eof":
		// Client cancelled spare parallel socket before sending 1 byte; never penalize subnet!
		c.ignoredEarlyEOF.Add(1)
		return
	case "hello_idle_timeout":
		// Silent 0-byte TCP connect (e.g. port scanner); ServerHello was never sent, do not rotate.
		c.ignoredIdleTimeout.Add(1)
		return
	case "client_hello_partial_drop":
		// Inbound ClientHello tail dropped by ISP/TSPU before ServerHello could ever be sent:
		// rotating outbound ServerHello strategies is pointless here and would dislodge a proven strategy.
		c.ignoredInboundDrop.Add(1)
		key := subnetKey(clientAddr.IP)
		now := time.Now()
		c.mu.Lock()
		st := c.getOrCreateLocked(key)
		st.InboundDrops++
		st.UpdatedAt = now
		lastLog := c.lastInboundLog[key]
		shouldLog := now.Sub(lastLog) >= 60*time.Second
		if shouldLog {
			c.lastInboundLog[key] = now
		}
		curStrat := st.CurrentStrategy
		drops := st.InboundDrops
		c.mu.Unlock()
		if shouldLog {
			log.Printf("[adaptive] subnet %s inbound ClientHello drop (inbound_drops=%d) — keeping outbound strategy %s",
				key, drops, curStrat)
		}
		return
	}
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

	// Healthy session: exchanged meaningful bidirectional MTProto traffic
	if sentBytes >= 512 && recvBytes >= 128 {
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
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getOrCreateLocked(key)
	st.TotalFailures++
	st.ConsecFailures++
	st.UpdatedAt = now

	if !c.adaptiveEnabled {
		return
	}

	threshold := baseFailureThreshold
	if st.TotalSuccesses >= stickySuccessMin {
		threshold = stickyFailureThreshold
	}
	if st.ConsecFailures < threshold {
		return
	}

	if !st.LastRotatedAt.IsZero() && now.Sub(st.LastRotatedAt) < rotationCooldown {
		c.cooldownSkips.Add(1)
		return
	}

	old := st.CurrentStrategy
	st.StrategyIdx = (st.StrategyIdx + 1) % len(DefaultRotation)
	st.CurrentStrategy = DefaultRotation[st.StrategyIdx]
	st.ConsecFailures = 0
	st.Rotations++
	st.LastRotatedAt = now

	hops := st.MinEstimatedHops
	if hops == 0 {
		hops = st.EstimatedHops
	}
	log.Printf("[adaptive] subnet %s rotated strategy %s -> %s (reason=%s, min_hops=%d)",
		key, old, st.CurrentStrategy, reason, hops)
}

func (c *Controller) getOrCreateLocked(key string) *SubnetState {
	if st, ok := c.subnets[key]; ok {
		return st
	}
	initStrat := c.fixedStrategy
	st := &SubnetState{
		Subnet:          key,
		CurrentStrategy: initStrat,
		StrategyIdx:     rotationIndexOf(initStrat),
		EstimatedHops:   15,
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
		"enabled":              c.adaptiveEnabled,
		"default_strategy":     c.fixedStrategy,
		"tracked_subnets":      len(list),
		"ignored_early_eof":    c.ignoredEarlyEOF.Load(),
		"ignored_idle_timeout": c.ignoredIdleTimeout.Load(),
		"ignored_inbound_drop": c.ignoredInboundDrop.Load(),
		"cooldown_skips":       c.cooldownSkips.Load(),
		"subnets":              list,
	}
}

func (c *Controller) backgroundLoop() {
	saveTicker := time.NewTicker(5 * time.Minute)
	cleanTicker := time.NewTicker(10 * time.Minute)
	defer saveTicker.Stop()
	defer cleanTicker.Stop()

	for {
		select {
		case <-saveTicker.C:
			if err := c.SaveState(); err != nil {
				log.Printf("[adaptive] periodic state save warning: %v", err)
			}
		case now := <-cleanTicker.C:
			c.mu.Lock()
			clear(c.ttlByPeer)
			for k, st := range c.subnets {
				if now.Sub(st.UpdatedAt) > subnetStateMaxAge {
					delete(c.subnets, k)
				}
			}
			c.mu.Unlock()
		}
	}
}
