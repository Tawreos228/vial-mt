//go:build !linux

package desync

import (
	"context"
	"net"

	"vial-mt/internal/adaptive"
	"vial-mt/internal/config"
)

type Engine struct {
	cfg config.DesyncConfig
}

func NewEngine(cfg config.DesyncConfig, _ *adaptive.Controller) *Engine {
	return &Engine{cfg: cfg}
}

func (e *Engine) Start(_ context.Context) error   { return nil }
func (e *Engine) Close()                          {}
func (e *Engine) EnableForPeer(_ *net.TCPAddr)    {}
func (e *Engine) Stats() map[string]any {
	return map[string]any{"enabled": false, "platform": "non-linux-stub"}
}
