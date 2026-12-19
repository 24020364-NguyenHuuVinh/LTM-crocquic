package quictransport

import (
	"time"

	"github.com/schollz/croc/v11/src/tailcattransport"
)

const (
	// OfferPrefix identifies an authenticated croc QUIC transport offer inside TypeTailcatOffer.
	OfferPrefix = "CROC-QUIC-1:"

	// PunchReadyPrefix carries Receiver's authenticated UDP endpoints inside TypeTailcatStatus.
	PunchReadyPrefix = "ready|"

	// DefaultStreamCount matches croc's default parallel transfer count.
	DefaultStreamCount = 4
	MinStreamCount     = 1
	MaxStreamCount     = 16

	defaultHandshakeTimeout = 10 * time.Second
)

// PathEvent reports QUIC transport lifecycle, telemetry, and migration events.
type PathEvent = tailcattransport.PathEvent

// BundleStats mirrors tailcattransport.BundleStats so croc's transport telemetry works uniformly.
type BundleStats = tailcattransport.BundleStats

// Config configures the QUIC data transport.
type Config struct {
	StreamCount         int
	HandshakeTimeout    time.Duration
	SimLoss             float64
	SimDelay            time.Duration
	SimJitter           time.Duration
	SimBurstLoss        float64
	SimRateBytesPerSec  int64
	MigrateAfter        time.Duration
	AutoMigrate         bool
	AutoMigrateInterval time.Duration
	AutoMigrateProbeFn  func() string
	Allow0RTT           bool
	DisableSTUN         bool
	TicketScope         string
	TicketSecret        []byte
	TicketCacheDir      string
}

func (c Config) normalized() Config {
	if c.StreamCount < MinStreamCount {
		c.StreamCount = DefaultStreamCount
	}
	if c.StreamCount > MaxStreamCount {
		c.StreamCount = MaxStreamCount
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = defaultHandshakeTimeout
	}
	if c.SimLoss < 0 {
		c.SimLoss = 0
	}
	if c.SimLoss > 0.9 {
		c.SimLoss = 0.9
	}
	if c.SimBurstLoss < 0 {
		c.SimBurstLoss = 0
	}
	if c.SimBurstLoss > 0.95 {
		c.SimBurstLoss = 0.95
	}
	if c.SimDelay < 0 {
		c.SimDelay = 0
	}
	if c.SimJitter < 0 {
		c.SimJitter = 0
	}
	if c.SimRateBytesPerSec < 0 {
		c.SimRateBytesPerSec = 0
	}
	if c.AutoMigrateInterval <= 0 {
		c.AutoMigrateInterval = 500 * time.Millisecond
	}
	return c
}

func (c Config) simConfig() SimConfig {
	return SimConfig{
		Loss:            c.SimLoss,
		BurstLoss:       c.SimBurstLoss,
		Delay:           c.SimDelay,
		Jitter:          c.SimJitter,
		RateBytesPerSec: c.SimRateBytesPerSec,
	}
}
