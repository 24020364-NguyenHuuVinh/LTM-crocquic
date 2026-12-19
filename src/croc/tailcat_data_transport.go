package croc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/quictransport"
	"github.com/schollz/croc/v11/src/tailcattransport"
)

// tailcatDataTransport keeps Tailcat construction behind a client-owned seam.
// The public transport spelling remains "derp" for compatibility.
type tailcatDataTransport interface {
	Available() bool
	Listen(context.Context, []byte, tailcattransport.PathEvent) (tailcatDataListener, error)
	Dial(context.Context, string, []byte, tailcattransport.PathEvent) (*tailcatDataBundle, error)
	ValidateOffer(string, []byte) error
}

type tailcatPreparingTransport interface {
	Prepare(context.Context) (any, error)
	ListenPrepared(context.Context, []byte, tailcattransport.PathEvent, any) (tailcatDataListener, error)
}

type productionTailcatDataTransport struct {
	config tailcattransport.Config
}

func defaultTailcatDataTransport() tailcatDataTransport {
	return defaultCompositeDataTransport(Options{})
}

func defaultCompositeDataTransport(ops Options) tailcatDataTransport {
	streams := quictransport.DefaultStreamCount
	if len(ops.RelayPorts) > 1 {
		streams = len(ops.RelayPorts) - 1
	}
	if ops.QUICStreams > 0 {
		streams = ops.QUICStreams
	}
	mode, err := ParseTransportMode(string(ops.Transport))
	if err != nil {
		mode = ops.Transport
	}
	var ticketScope string
	var ticketSecret []byte
	if ops.SharedSecret != "" {
		sc := sha256.Sum256([]byte("croc-quic-scope-v1:" + ops.SharedSecret))
		ticketScope = hex.EncodeToString(sc[:8])
		sk := sha256.Sum256([]byte("croc-quic-ticket-secret-v1:" + ops.SharedSecret))
		ticketSecret = sk[:]
	}
	ticketDir := ops.QUICTicketDir
	if ticketDir == "" {
		if base, cErr := os.UserCacheDir(); cErr == nil && base != "" {
			ticketDir = filepath.Join(base, "croc", "quic-0rtt")
		} else {
			ticketDir = filepath.Join(os.TempDir(), "croc-quic-0rtt")
		}
	}
	handshakeTimeout := ops.QUICHandshakeTimeout
	if handshakeTimeout <= 0 {
		if mode == TransportAutoQUIC {
			handshakeTimeout = 2 * time.Second
		} else if ops.QUICFallback {
			handshakeTimeout = 5 * time.Second
		}
	}
	return compositeDataTransport{
		mode:    mode,
		tailcat: productionTailcatDataTransport{config: tailcatBuildConfig()},
		quicCfg: quictransport.Config{
			StreamCount:        streams,
			HandshakeTimeout:   handshakeTimeout,
			SimLoss:            ops.QUICSimLoss,
			SimBurstLoss:       ops.QUICSimBurstLoss,
			SimDelay:           ops.QUICSimDelay,
			SimJitter:          ops.QUICSimJitter,
			SimRateBytesPerSec: ops.QUICSimRateBps,
			MigrateAfter:       ops.QUICMigrateAfter,
			AutoMigrate:        !ops.QUICDisableAutoMig,
			Allow0RTT:          !ops.QUICDisable0RTT,
			DisableSTUN:        ops.OnlyLocal,
			TicketScope:        ticketScope,
			TicketSecret:       ticketSecret,
			TicketCacheDir:     ticketDir,
		},
	}
}

type quicPreparingDialTransport interface {
	PrepareDialSocket(ctx context.Context) (*quictransport.PreboundSocket, error)
	PrepareDial(ctx context.Context, offer string, sessionKey []byte, events tailcattransport.PathEvent, pre *quictransport.PreboundSocket) (statusMsg string, dialFn func(context.Context) (*tailcatDataBundle, error), cleanup func() error, err error)
}

func (c compositeDataTransport) PrepareDialSocket(ctx context.Context) (*quictransport.PreboundSocket, error) {
	return quictransport.PrepareSocket(ctx, c.quicCfg, false)
}

func (c compositeDataTransport) PrepareDial(ctx context.Context, offer string, sessionKey []byte, events tailcattransport.PathEvent, pre *quictransport.PreboundSocket) (string, func(context.Context) (*tailcatDataBundle, error), func() error, error) {
	prep, err := quictransport.PrepareDialWithSocket(ctx, offer, sessionKey, c.quicCfg, events, pre)
	if err != nil {
		return "", nil, nil, err
	}
	dialFn := func(dialCtx context.Context) (*tailcatDataBundle, error) {
		b, dErr := prep.Dial(dialCtx)
		if dErr != nil {
			return nil, dErr
		}
		return newQUICBundle(b), nil
	}
	return prep.StatusMessage(), dialFn, prep.Close, nil
}

type compositeDataTransport struct {
	mode    TransportMode
	tailcat productionTailcatDataTransport
	quicCfg quictransport.Config
}

func (c compositeDataTransport) isQUICMode() bool {
	return c.mode == TransportQUIC || c.mode == TransportAutoQUIC
}

func (c compositeDataTransport) Available() bool {
	if c.isQUICMode() {
		return true
	}
	return c.tailcat.Available()
}

func (c compositeDataTransport) Prepare(ctx context.Context) (any, error) {
	if c.isQUICMode() {
		return quictransport.PrepareSocket(ctx, c.quicCfg, true)
	}
	return c.tailcat.Prepare(ctx)
}

func (c compositeDataTransport) ListenPrepared(ctx context.Context, sessionKey []byte, events tailcattransport.PathEvent, value any) (tailcatDataListener, error) {
	if c.isQUICMode() {
		pre, _ := value.(*quictransport.PreboundSocket)
		l, err := quictransport.ListenPrepared(ctx, sessionKey, c.quicCfg, events, pre)
		if err != nil {
			return nil, err
		}
		return quicDataListener{Listener: l}, nil
	}
	return c.tailcat.ListenPrepared(ctx, sessionKey, events, value)
}

func (c compositeDataTransport) Listen(ctx context.Context, sessionKey []byte, events tailcattransport.PathEvent) (tailcatDataListener, error) {
	if c.isQUICMode() {
		l, err := quictransport.Listen(ctx, sessionKey, c.quicCfg, events)
		if err != nil {
			return nil, err
		}
		return quicDataListener{Listener: l}, nil
	}
	return c.tailcat.Listen(ctx, sessionKey, events)
}

func (c compositeDataTransport) Dial(ctx context.Context, offer string, sessionKey []byte, events tailcattransport.PathEvent) (*tailcatDataBundle, error) {
	if strings.HasPrefix(offer, quictransport.OfferPrefix) {
		b, err := quictransport.Dial(ctx, offer, sessionKey, c.quicCfg, events)
		if err != nil {
			return nil, err
		}
		return newQUICBundle(b), nil
	}
	return c.tailcat.Dial(ctx, offer, sessionKey, events)
}

func (c compositeDataTransport) ValidateOffer(offer string, sessionKey []byte) error {
	if strings.HasPrefix(offer, quictransport.OfferPrefix) {
		return quictransport.ValidateOffer(offer, sessionKey)
	}
	return c.tailcat.ValidateOffer(offer, sessionKey)
}

func newQUICBundle(bundle *quictransport.Bundle) *tailcatDataBundle {
	if bundle == nil {
		return nil
	}
	return &tailcatDataBundle{
		connections: bundle.Connections(),
		control:     bundle.ControlConn(),
		stats:       bundle.Stats,
		cleanup:     bundle.Close,
	}
}

type quicDataListener struct {
	*quictransport.Listener
}

func (l quicDataListener) Accept(ctx context.Context) (*tailcatDataBundle, error) {
	b, err := l.Listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return newQUICBundle(b), nil
}

func (productionTailcatDataTransport) Available() bool { return tailcattransport.Available() }

func (p productionTailcatDataTransport) Prepare(ctx context.Context) (any, error) {
	return tailcattransport.Prepare(ctx, p.config)
}

func (p productionTailcatDataTransport) ListenPrepared(ctx context.Context, sessionKey []byte, events tailcattransport.PathEvent, value any) (tailcatDataListener, error) {
	prepared, ok := value.(*tailcattransport.Prepared)
	if !ok && value != nil {
		return nil, errors.New("invalid prepared Tailcat result")
	}
	listener, err := tailcattransport.ListenPrepared(ctx, sessionKey, p.config, events, prepared)
	if err != nil {
		return nil, err
	}
	return productionTailcatListener{Listener: listener}, nil
}

func (p productionTailcatDataTransport) Listen(ctx context.Context, sessionKey []byte, events tailcattransport.PathEvent) (tailcatDataListener, error) {
	listener, err := tailcattransport.Listen(ctx, sessionKey, p.config, events)
	if err != nil {
		return nil, err
	}
	return productionTailcatListener{Listener: listener}, nil
}

func (p productionTailcatDataTransport) Dial(ctx context.Context, offer string, sessionKey []byte, events tailcattransport.PathEvent) (*tailcatDataBundle, error) {
	bundle, err := tailcattransport.Dial(ctx, offer, sessionKey, p.config, events)
	if err != nil {
		return nil, err
	}
	return newTailcatBundle(bundle), nil
}

func (productionTailcatDataTransport) ValidateOffer(offer string, sessionKey []byte) error {
	return tailcattransport.ValidateOffer(offer, sessionKey)
}

func (c *Client) dataTransport() tailcatDataTransport {
	if c != nil && c.tailcat.transport != nil {
		return c.tailcat.transport
	}
	return defaultTailcatDataTransport()
}

type tailcatDataBundle struct {
	connections []net.Conn
	control     net.Conn
	stats       func() tailcattransport.BundleStats
	cleanup     func() error
	closeOnce   sync.Once
	closeErr    error
}

func newTailcatBundle(bundle *tailcattransport.Bundle) *tailcatDataBundle {
	if bundle == nil {
		return nil
	}
	return &tailcatDataBundle{
		connections: bundle.Connections(),
		stats:       bundle.Stats,
		cleanup:     bundle.Close,
	}
}

func (b *tailcatDataBundle) addCleanup(cleanup func()) {
	if b == nil || cleanup == nil {
		return
	}
	previous := b.cleanup
	b.cleanup = func() error {
		var err error
		if previous != nil {
			err = previous()
		}
		cleanup()
		return err
	}
}

func (b *tailcatDataBundle) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		stats := tailcattransport.BundleStats{}
		if b.stats != nil {
			stats = b.stats()
		}
		if b.cleanup != nil {
			b.closeErr = b.cleanup()
		}
		log.Debugf("Tailcat transport summary: path=%s streams=%d setup=%s sent=%d received=%d",
			stats.Path, stats.StreamCount, stats.SetupDuration, stats.BytesSent, stats.BytesReceived)
	})
	return b.closeErr
}

type tailcatDataListener interface {
	Offer() string
	Accept(context.Context) (*tailcatDataBundle, error)
	Close() error
}

type productionTailcatListener struct {
	*tailcattransport.Listener
}

func (l productionTailcatListener) Accept(ctx context.Context) (*tailcatDataBundle, error) {
	bundle, err := l.Listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	return newTailcatBundle(bundle), nil
}

func validateTailcatBundle(bundle *tailcatDataBundle) error {
	if bundle == nil || len(bundle.connections) == 0 {
		return errors.New("Tailcat returned an empty connection bundle")
	}
	for _, raw := range bundle.connections {
		if raw == nil {
			return errors.New("Tailcat returned an empty connection")
		}
	}
	return nil
}
