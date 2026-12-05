package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type Config struct {
	ListenAddr       string            `json:"listen_addr"`
	PublicHost       string            `json:"public_host"`
	PublicPort       int               `json:"public_port"`
	StatsAddr        string            `json:"stats_addr"`
	TLSDomain        string            `json:"tls_domain"`
	MaskTarget       string            `json:"mask_target"` // optional override host:port, defaults to tls_domain:443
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
}

type ShaperConfig struct {
	Enabled            bool `json:"enabled"`
	CloneShadowTLS     bool `json:"clone_shadow_tls"`
	StartupBurstBytes  int  `json:"startup_burst_bytes"`
	MinRecordBytes     int  `json:"min_record_bytes"`
	MaxRecordBytes     int  `json:"max_record_bytes"`
	MaxJitterMillis    int  `json:"max_jitter_ms"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		ListenAddr:       "0.0.0.0:24444",
		PublicPort:       24444,
		StatsAddr:        "127.0.0.1:9445",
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
			DefaultStrategy: "auto",
			Adaptive:        true,
		},
		Shaper: ShaperConfig{
			Enabled:           true,
			CloneShadowTLS:    true,
			StartupBurstBytes: 16384,
			MinRecordBytes:    180,
			MaxRecordBytes:    1320,
			MaxJitterMillis:   6,
		},
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return nil, err
	}
	cfg.TLSDomain = strings.ToLower(strings.TrimSpace(cfg.TLSDomain))
	if cfg.MaskTarget == "" {
		cfg.MaskTarget = cfg.TLSDomain + ":443"
	}
	if len(cfg.Users) == 0 {
		sec := make([]byte, 16)
		_, _ = rand.Read(sec)
		cfg.Users = map[string]string{"main": hex.EncodeToString(sec)}
	}
	return cfg, nil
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

func (c *Config) ProxyLinks() map[string]string {
	links := make(map[string]string, len(c.Users))
	domHex := hex.EncodeToString([]byte(c.TLSDomain))
	for name, hexSec := range c.Users {
		fullSecret := "ee" + strings.ToLower(strings.TrimSpace(hexSec)) + domHex
		links[name] = fmt.Sprintf("tg://proxy?server=%s&port=%d&secret=%s", c.PublicHost, c.PublicPort, fullSecret)
	}
	return links
}
