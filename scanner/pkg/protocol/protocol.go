package protocol

import (
	"context"
	"net"
	"time"
)

// Device represents an identified OT asset
type Device struct {
	IP        net.IP            `json:"ip"`
	Protocol  string            `json:"protocol"`
	Model     string            `json:"model"`
	Vendor    string            `json:"vendor"`
	Metadata  map[string]string `json:"metadata"`
	Timestamp time.Time         `json:"timestamp"`
}

// Scanner defines the interface for protocol-specific discovery
type Scanner interface {
	Name() string
	DefaultPort() int
	Probe(ctx context.Context, target string) (*Device, error)
}
