package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

type Config struct {
	ListenAddr       string            `json:"listen_addr"`
	PublicHost       string            `json:"public_host"`
	PublicPort       int               `json:"public_port"`
	StatsAddr        string            `json:"stats_addr"`
	StateFile        string            `json:"state_file,omitempty"`
	TLSDomain        string            `json:"tls_domain"`
	TLSDomains       []string          `json:"tls_domains,omitempty"`
	SNIPassthrough   map[string]string `json:"sni_passthrough,omitempty"` // sni (or "default") -> backend host:port
	MaskTarget       string            `json:"mask_target,omitempty"`     // optional override host:port for primary tls_domain
	UseMiddleProxy   bool              `json:"use_middle_proxy"`
	DirectFallback   bool              `json:"direct_fallback"`
	ProxySecretPath  string            `json:"proxy_secret_path"`
	ProxyConfigPath  string            `json:"proxy_config_path"`
	Users            map[string]string `json:"users"` // username -> 32-hex secret
	HandshakeTimeout int               `json:"handshake_timeout_sec"`
	Desync           DesyncConfig      `json:"desync"`
	Shaper           ShaperConfig      `json:"shaper"`
}

type DesyncConfig struct {
	Enabled         bool   `json:"enabled"`
	Interface       string `json:"interface"`
	Port            int    `json:"port"`
	SynQueueNum     uint16 `json:"syn_queue_num"`
	OutQueueNum     uint16 `json:"out_queue_num"`
	DefaultStrategy string `json:"default_strategy"`
	Adaptive        bool   `json:"adaptive"`
	SelectiveDesync bool   `json:"selective_desync,omitempty"`
	SynAckMSS       int    `json:"syn_ack_mss"`
	StateFile       string `json:"state_file,omitempty"`
}

type ShaperConfig struct {
	Enabled           bool `json:"enabled"`
	CloneShadowTLS    bool `json:"clone_shadow_tls"`
	StartupBurstBytes int  `json:"startup_burst_bytes"`
	MinRecordBytes    int  `json:"min_record_bytes"`
	MaxRecordBytes    int  `json:"max_record_bytes"`
	MaxJitterMillis   int  `json:"max_jitter_ms"`
}

type LinkEntry struct {
	User   string `json:"user"`
	Domain string `json:"domain"`
	Link   string `json:"link"`
}

func GenerateSecretHex() (string, error) {
	sec := make([]byte, 16)
	if _, err := rand.Read(sec); err != nil {
		return "", err
	}
	return hex.EncodeToString(sec), nil
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	cfg := &Config{
		ListenAddr:       "0.0.0.0:24444",
		PublicPort:       24444,
		StatsAddr:        "127.0.0.1:9445",
		StateFile:        "adaptive_state.json",
		TLSDomain:        "ubuntu.com",
		UseMiddleProxy:   true,
		DirectFallback:   true,
		ProxySecretPath:  "/etc/mtproxy/proxy-secret",
		ProxyConfigPath:  "/etc/mtproxy/proxy-multi.conf",
		HandshakeTimeout: 12,
		Desync: DesyncConfig{
			Enabled:         true,
			Interface:       "enp0s3",
			Port:            24444,
			SynQueueNum:     243,
			OutQueueNum:     244,
			DefaultStrategy: "S5_COMBO_STEALTH",
			Adaptive:        true,
			SynAckMSS:       88,
		},
		Shaper: ShaperConfig{
			Enabled:           true,
			CloneShadowTLS:    true,
			StartupBurstBytes: 16384,
			MinRecordBytes:    180,
			MaxRecordBytes:    1320,
			MaxJitterMillis:   5,
		},
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}

	domains := cfg.AllowedDomains()
	cfg.TLSDomain = domains[0]
	cfg.TLSDomains = domains

	if cfg.Desync.StateFile != "" && cfg.StateFile == "adaptive_state.json" {
		cfg.StateFile = cfg.Desync.StateFile
	}

	if len(cfg.Users) == 0 {
		secHex, _ := GenerateSecretHex()
		cfg.Users = map[string]string{"main": secHex}
	}
	return cfg, nil
}

// AllowedDomains returns the normalized, deduplicated list of allowed FakeTLS SNI domains.
func (c *Config) AllowedDomains() []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			return
		}
		if _, exists := seen[d]; !exists {
			seen[d] = struct{}{}
			out = append(out, d)
		}
	}
	for _, d := range c.TLSDomains {
		add(d)
	}
	add(c.TLSDomain)
	if len(out) == 0 {
		out = []string{"ubuntu.com"}
	}
	return out
}

// NormalizedPassthrough returns a cleaned lowercase SNI -> backend host:port routing map.
func (c *Config) NormalizedPassthrough() map[string]string {
	if len(c.SNIPassthrough) == 0 {
		return nil
	}
	out := make(map[string]string, len(c.SNIPassthrough))
	for rawKey, rawTarget := range c.SNIPassthrough {
		k := strings.ToLower(strings.TrimSpace(rawKey))
		t := strings.TrimSpace(rawTarget)
		if k != "" && t != "" {
			out[k] = t
		}
	}
	return out
}

// MaskTargetFor returns the TCP host:port to proxy unauthenticated probes for a given allowed domain.
func (c *Config) MaskTargetFor(domain string) string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	primary := c.AllowedDomains()[0]
	if domain == "" {
		domain = primary
	}
	if domain == primary && strings.TrimSpace(c.MaskTarget) != "" {
		return strings.TrimSpace(c.MaskTarget)
	}
	return domain + ":443"
}

func (c *Config) ParsedUsers() (map[string][16]byte, error) {
	out := make(map[string][16]byte, len(c.Users))
	for name, hexSec := range c.Users {
		b, err := hex.DecodeString(strings.TrimSpace(hexSec))
		if err != nil || len(b) != 16 {
			return nil, fmt.Errorf("user %q secret must be 32 hex chars (16 bytes)", name)
		}
		var arr [16]byte
		copy(arr[:], b)
		out[name] = arr
	}
	return out, nil
}

// AllProxyLinks returns deterministic user x domain tg://proxy links.
func (c *Config) AllProxyLinks() []LinkEntry {
	domains := c.AllowedDomains()
	names := make([]string, 0, len(c.Users))
	for name := range c.Users {
		names = append(names, name)
	}
	sort.Strings(names)

	entries := make([]LinkEntry, 0, len(names)*len(domains))
	for _, name := range names {
		hexSec := strings.ToLower(strings.TrimSpace(c.Users[name]))
		for _, dom := range domains {
			domHex := hex.EncodeToString([]byte(dom))
			fullSecret := "ee" + hexSec + domHex
			link := fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s", c.PublicHost, c.PublicPort, fullSecret)
			entries = append(entries, LinkEntry{
				User:   name,
				Domain: dom,
				Link:   link,
			})
		}
	}
	return entries
}

// ProxyLinks preserves single-map convenience (keyed by "user" if 1 domain, or "user@domain" if multiple).
func (c *Config) ProxyLinks() map[string]string {
	entries := c.AllProxyLinks()
	multiDom := len(c.AllowedDomains()) > 1
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		k := e.User
		if multiDom {
			k = fmt.Sprintf("%s@%s", e.User, e.Domain)
		}
		out[k] = e.Link
	}
	return out
}
