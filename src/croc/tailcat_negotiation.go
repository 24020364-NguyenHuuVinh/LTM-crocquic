package croc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/schollz/croc/v11/src/bundle"
	"github.com/schollz/croc/v11/src/comm"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/message"
	"github.com/schollz/croc/v11/src/quictransport"
	"github.com/schollz/croc/v11/src/redact"
	"github.com/schollz/croc/v11/src/sas"
)

const (
	tailcatFeature                  = "experimental-tailcat-v1"
	tailcatRequiredFeature          = "experimental-tailcat-required-v1"
	quicFeature                     = "experimental-quic-v1"
	quicPreferFeature               = "experimental-quic-prefer-v1"
	tailcatSetupTimeout             = 30 * time.Second
	tailcatStatusReady              = "ready"
	tailcatStatusFallback           = "fallback"
	selectedTransportTailcat        = 1
	autoTailcatThresholdBytes int64 = 128 * 1024 * 1024
	stagedRelayDelay                = 350 * time.Millisecond
	stagedSelectionTimeout          = 8 * time.Second
)

type tailcatClientState struct {
	transport         tailcatDataTransport
	peerCapable       bool
	quicPeerCapable   bool
	quicPeerPreferred bool
	peerRequired      bool
	offerReceived     bool
	transferBytes     atomic.Int64
	autoDecisionOnce  sync.Once
	terminal          atomic.Bool
	bundleMu          sync.Mutex
	bundle            *tailcatDataBundle
	prepareMu         sync.Mutex
	prepareStarted    bool
	prepareReady      chan struct{}
	prepareCancel     context.CancelFunc
	prepared          any
	prepareErr        error
	dialPrepMu        sync.Mutex
	dialPrepStarted   bool
	dialPrepReady     chan struct{}
	dialPrepCancel    context.CancelFunc
	dialPrepared      *quictransport.PreboundSocket
}

type tailcatAttemptState struct {
	setupDone     chan struct{}
	setupOnce     sync.Once
	setupMu       sync.Mutex
	setupContext  context.Context
	setupCancel   context.CancelFunc
	setupDeadline time.Time
	pendingMu     sync.Mutex
	pending       *tailcatDataBundle
	pendingCancel context.CancelFunc
	pendingReady  chan struct{}
	pendingOnce   sync.Once
	pendingClosed bool
	statusOnce    sync.Once
	statusErr     error
}

var errTailcatSetupFinished = errors.New("Tailcat setup finished after transport selection")

func (a *transferAttemptState) beginTailcatSetup(parent context.Context) (context.Context, context.CancelFunc, time.Time) {
	if a == nil {
		ctx, cancel := context.WithCancel(parent)
		return ctx, cancel, time.Now().Add(tailcatSetupTimeout)
	}
	a.tailcat.setupMu.Lock()
	defer a.tailcat.setupMu.Unlock()
	if a.tailcat.setupContext == nil {
		a.tailcat.setupContext, a.tailcat.setupCancel = context.WithCancel(parent)
		a.tailcat.setupDeadline = time.Now().Add(tailcatSetupTimeout)
	}
	return a.tailcat.setupContext, a.tailcat.setupCancel, a.tailcat.setupDeadline
}

func (a *transferAttemptState) setTailcatPending(bundle *tailcatDataBundle, cancel context.CancelFunc) error {
	if a == nil || bundle == nil {
		if bundle != nil {
			_ = bundle.Close()
		}
		if cancel != nil {
			cancel()
		}
		return errors.New("Tailcat returned an empty connection")
	}
	a.tailcat.pendingMu.Lock()
	defer a.tailcat.pendingMu.Unlock()
	if a.tailcat.pendingClosed {
		_ = bundle.Close()
		if cancel != nil {
			cancel()
		}
		return errTailcatSetupFinished
	}
	if a.tailcat.pending != nil {
		_ = bundle.Close()
		if cancel != nil {
			cancel()
		}
		return errors.New("duplicate pending Tailcat connection")
	}
	a.tailcat.pending = bundle
	a.tailcat.pendingCancel = cancel
	ready := a.tailcatPendingReady()
	a.tailcat.pendingOnce.Do(func() { close(ready) })
	return nil
}

func (a *transferAttemptState) tailcatPendingReady() chan struct{} {
	a.tailcat.setupMu.Lock()
	defer a.tailcat.setupMu.Unlock()
	if a.tailcat.pendingReady == nil {
		a.tailcat.pendingReady = make(chan struct{})
	}
	return a.tailcat.pendingReady
}

func (a *transferAttemptState) takeTailcatPending() (*tailcatDataBundle, context.CancelFunc) {
	if a == nil {
		return nil, nil
	}
	a.tailcat.pendingMu.Lock()
	defer a.tailcat.pendingMu.Unlock()
	bundle, cancel := a.tailcat.pending, a.tailcat.pendingCancel
	a.tailcat.pending = nil
	a.tailcat.pendingCancel = nil
	return bundle, cancel
}

func (a *transferAttemptState) closeTailcatPending() {
	if a == nil {
		return
	}
	a.tailcat.pendingMu.Lock()
	bundle, cancel := a.tailcat.pending, a.tailcat.pendingCancel
	a.tailcat.pending = nil
	a.tailcat.pendingCancel = nil
	a.tailcat.pendingClosed = true
	a.tailcat.pendingMu.Unlock()
	if bundle != nil {
		_ = bundle.Close()
	}
	if cancel != nil {
		cancel()
	}
}

func (a *transferAttemptState) sendTailcatStatus(control *comm.Comm, key []byte, status string) error {
	if a == nil || control == nil {
		return errors.New("Tailcat status control connection is unavailable")
	}
	a.tailcat.statusOnce.Do(func() {
		a.tailcat.statusErr = message.Send(control, key, message.Message{
			Type:    message.TypeTailcatStatus,
			Message: status,
		})
	})
	return a.tailcat.statusErr
}

func (a *transferAttemptState) finishTailcatSetup() {
	if a == nil || a.tailcat.setupDone == nil {
		return
	}
	a.tailcat.setupOnce.Do(func() { close(a.tailcat.setupDone) })
}

func (a *transferAttemptState) cancelTailcatSetup() {
	if a == nil {
		return
	}
	a.tailcat.setupMu.Lock()
	cancel := a.tailcat.setupCancel
	a.tailcat.setupMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) isQUICTransport() bool {
	return c.Options.Transport == TransportQUIC || c.Options.Transport == TransportAutoQUIC
}

func (c *Client) quicFallbackEnabled() bool {
	return c.Options.Transport == TransportAutoQUIC || (c.Options.Transport == TransportQUIC && c.Options.QUICFallback)
}

func (c *Client) activateSecureChannel(attempt *transferAttemptState) (err error) {
	log.Debug("PAKE key confirmation succeeded")
	if !c.Options.IsSender {
		c.setReceiveStatus(receiveStatusOpeningTransferChannels)
	}
	localTailcat := c.localTailcatSupported()
	localQUIC := c.localQUICSupported()
	if c.isQUICTransport() {
		if !c.tailcat.quicPeerCapable {
			if c.quicFallbackEnabled() {
				log.Debug("peer does not support QUIC; falling back immediately to croc relay")
				c.cancelTailcatPreparation()
				return c.activateRelayDataChannels(attempt)
			}
			return fmt.Errorf("--transport quic requires a QUIC-capable peer")
		}
		return c.activateTailcatSender(attempt)
	}
	if !c.Options.IsSender && c.peerRequiresTailcat() && !localTailcat && !(localQUIC && c.tailcat.quicPeerCapable) {
		return fmt.Errorf("peer requires Tailcat, but Tailcat is disabled or unavailable locally")
	}
	if c.Options.Transport == TransportDERP && !c.tailcat.peerCapable {
		return fmt.Errorf("--transport derp requires a Tailcat-capable peer")
	}
	if (localTailcat && c.tailcat.peerCapable) || (!c.Options.IsSender && localQUIC && c.tailcat.quicPeerCapable && (c.tailcat.quicPeerPreferred || (c.tailcat.peerCapable && c.tailcat.peerRequired))) {
		if c.Options.IsSender {
			if c.Options.Transport == TransportAuto && c.peerStagedTransport {
				return c.activateStagedTransportSender(attempt)
			}
			return c.activateTailcatSender(attempt)
		}
		c.watchTailcatSelection(attempt)
		return nil
	}
	log.Debug("selected croc relay data transport")
	return c.activateRelayDataChannels(attempt)
}

func (c *Client) localQUICSupported() bool {
	if c.Options.IsSender && (c.Options.Transport == TransportRelay || c.Options.Transport == TransportDERP) {
		return false
	}
	dt := c.dataTransport()
	if dt == nil {
		return false
	}
	if _, ok := dt.(quicPreparingDialTransport); ok {
		return true
	}
	return dt.Available()
}

func (c *Client) pakeFeatures() []string {
	features := []string{sas.Feature, inlinePeerMetadataFeature, progressiveFileHashFeature, chunkedFileInfoFeature, stagedTransportFeature, implicitTailcatReadyFeature, bundle.Feature, bundle.NativeFeature}
	if c.localQUICSupported() {
		features = append(features, quicFeature)
	}
	if c.Options.IsSender && c.isQUICTransport() {
		features = append(features, quicPreferFeature)
		if !c.quicFallbackEnabled() {
			features = append(features, tailcatRequiredFeature)
		}
		return features
	}
	if !c.localTailcatSupported() {
		return features
	}
	features = append(features, tailcatFeature)
	if c.Options.IsSender && c.Options.Transport == TransportDERP {
		features = append(features, tailcatRequiredFeature)
	}
	return features
}

func (c *Client) localTailcatSupported() bool {
	if c.isQUICTransport() {
		return c.dataTransport().Available()
	}
	if c.Options.Transport == TransportRelay || c.Options.OnlyLocal || !c.dataTransport().Available() {
		return false
	}
	if !c.Options.IsSender || c.Options.Transport == TransportDERP {
		return true
	}
	return c.autoTailcatEligible()
}

func (c *Client) tailcatFallbackAllowed() bool {
	if c.Options.IsSender {
		return c.Options.Transport == TransportAuto || c.quicFallbackEnabled()
	}
	return !c.peerRequiresTailcat()
}

func (c *Client) autoTailcatEligible() bool {
	transferBytes := c.tailcat.transferBytes.Load()
	eligible := transferBytes >= autoTailcatThresholdBytes
	c.tailcat.autoDecisionOnce.Do(func() {
		selected := TransportRelay
		if eligible {
			selected = TransportDERP
		}
		log.Debugf(
			"auto transport size decision: bytes=%d threshold=%d selected=%s",
			transferBytes,
			autoTailcatThresholdBytes,
			selected,
		)
	})
	return eligible
}

func totalLogicalTransferSize(files []FileInfo) int64 {
	var total int64
	for _, file := range files {
		if file.Size <= 0 {
			continue
		}
		if file.Size > math.MaxInt64-total {
			return math.MaxInt64
		}
		total += file.Size
	}
	return total
}

func (c *Client) listenTailcatData(ctx context.Context) (tailcatDataListener, error) {
	c.tailcat.prepareMu.Lock()
	ready := c.tailcat.prepareReady
	c.tailcat.prepareMu.Unlock()
	if ready != nil {
		select {
		case <-ready:
			c.tailcat.prepareMu.Lock()
			prepared := c.tailcat.prepared
			prepErr := c.tailcat.prepareErr
			c.tailcat.prepareMu.Unlock()
			if prepErr != nil {
				return nil, prepErr
			}
			if transport, ok := c.dataTransport().(tailcatPreparingTransport); ok {
				return transport.ListenPrepared(ctx, c.Key, c.tailcatPathEvent, prepared)
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return c.dataTransport().Listen(ctx, c.Key, c.tailcatPathEvent)
}

func (c *Client) startTailcatPreparation() {
	dataTransport := c.dataTransport()
	transport, ok := dataTransport.(tailcatPreparingTransport)
	if !ok || !dataTransport.Available() || c.Options.Transport == TransportRelay || (c.Options.OnlyLocal && !c.isQUICTransport()) {
		return
	}
	if c.Options.Transport == TransportAuto && c.tailcat.transferBytes.Load() < autoTailcatThresholdBytes {
		return
	}
	c.tailcat.prepareMu.Lock()
	if c.tailcat.prepareStarted {
		c.tailcat.prepareMu.Unlock()
		return
	}
	c.tailcat.prepareStarted = true
	prepareCtx, prepareCancel := context.WithCancel(c.stop.ctx)
	ready := make(chan struct{})
	c.tailcat.prepareCancel = prepareCancel
	c.tailcat.prepareReady = ready
	c.tailcat.prepareMu.Unlock()

	go func() {
		defer close(ready)
		prepared, prepErr := transport.Prepare(prepareCtx)
		c.tailcat.prepareMu.Lock()
		if prepareCtx.Err() != nil {
			c.tailcat.prepareMu.Unlock()
			if cl, ok := prepared.(io.Closer); ok {
				_ = cl.Close()
			}
			return
		}
		c.tailcat.prepared = prepared
		c.tailcat.prepareErr = prepErr
		c.tailcat.prepareMu.Unlock()
		if prepErr != nil {
			log.Debugf("Tailcat preparation failed: %v", prepErr)
			return
		}
		log.Debug("Tailcat bootstrap region prepared")
	}()
}

func (c *Client) startQUICDialPreparation() {
	if c.Options.IsSender {
		return
	}
	prepTransport, ok := c.dataTransport().(quicPreparingDialTransport)
	if !ok {
		return
	}
	c.tailcat.dialPrepMu.Lock()
	if c.tailcat.dialPrepStarted {
		c.tailcat.dialPrepMu.Unlock()
		return
	}
	c.tailcat.dialPrepStarted = true
	prepCtx, prepCancel := context.WithCancel(c.stop.ctx)
	ready := make(chan struct{})
	c.tailcat.dialPrepCancel = prepCancel
	c.tailcat.dialPrepReady = ready
	c.tailcat.dialPrepMu.Unlock()

	go func() {
		defer close(ready)
		pre, err := prepTransport.PrepareDialSocket(prepCtx)
		if err != nil {
			return
		}
		c.tailcat.dialPrepMu.Lock()
		if prepCtx.Err() != nil {
			c.tailcat.dialPrepMu.Unlock()
			_ = pre.Close()
			return
		}
		c.tailcat.dialPrepared = pre
		c.tailcat.dialPrepMu.Unlock()
	}()
}

func (c *Client) takeQUICDialPrepared(ctx context.Context) *quictransport.PreboundSocket {
	c.tailcat.dialPrepMu.Lock()
	ready := c.tailcat.dialPrepReady
	c.tailcat.dialPrepMu.Unlock()
	if ready == nil {
		return nil
	}
	select {
	case <-ready:
	case <-ctx.Done():
		return nil
	}
	c.tailcat.dialPrepMu.Lock()
	pre := c.tailcat.dialPrepared
	c.tailcat.dialPrepared = nil
	c.tailcat.dialPrepMu.Unlock()
	return pre
}

func (c *Client) cancelTailcatPreparation() {
	c.tailcat.prepareMu.Lock()
	cancel := c.tailcat.prepareCancel
	prepared := c.tailcat.prepared
	c.tailcat.prepared = nil
	c.tailcat.prepareMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cl, ok := prepared.(io.Closer); ok {
		_ = cl.Close()
	}

	c.tailcat.dialPrepMu.Lock()
	dCancel := c.tailcat.dialPrepCancel
	dPre := c.tailcat.dialPrepared
	c.tailcat.dialPrepared = nil
	c.tailcat.dialPrepMu.Unlock()
	if dCancel != nil {
		dCancel()
	}
	if dPre != nil {
		_ = dPre.Close()
	}
}

func (c *Client) resetTailcatPreparation() {
	c.cancelTailcatPreparation()

	c.tailcat.prepareMu.Lock()
	c.tailcat.prepareStarted = false
	c.tailcat.prepareReady = nil
	c.tailcat.prepareCancel = nil
	c.tailcat.prepared = nil
	c.tailcat.prepareErr = nil
	c.tailcat.prepareMu.Unlock()

	c.tailcat.dialPrepMu.Lock()
	c.tailcat.dialPrepStarted = false
	c.tailcat.dialPrepReady = nil
	c.tailcat.dialPrepCancel = nil
	c.tailcat.dialPrepared = nil
	c.tailcat.dialPrepMu.Unlock()
}

func (c *Client) dialTailcatData(ctx context.Context, offer string) (*tailcatDataBundle, error) {
	return c.dataTransport().Dial(ctx, offer, c.Key, c.tailcatPathEvent)
}

func (c *Client) validateTailcatOffer(offer string) error {
	return c.dataTransport().ValidateOffer(offer, c.Key)
}

func (c *Client) peerRequiresTailcat() bool {
	return (c.tailcat.peerCapable || c.tailcat.quicPeerCapable) && c.tailcat.peerRequired
}

func (c *Client) tailcatPathEvent(status string) {
	log.Debugf("Tailcat transport: %s", status)
}

func (c *Client) tailcatError(stage string, err error, tokenValue string) error {
	safeErr := redact.Error(err, tokenValue, c.Options.SharedSecret)
	log.Debugf("Tailcat %s failed: %v", stage, safeErr)
	return fmt.Errorf("%w: %s: %w", ErrDERPConnection, stage, safeErr)
}

func (c *Client) installTailcatBundle(bundle *tailcatDataBundle, cleanup func(), attempt *transferAttemptState) error {
	if err := validateTailcatBundle(bundle); err != nil {
		if bundle != nil {
			_ = bundle.Close()
		}
		if cleanup != nil {
			cleanup()
		}
		return err
	}
	bundle.addCleanup(cleanup)
	c.closeTailcatBundle()
	c.selectedDataTransport.Store(selectedTransportTailcat)
	c.replaceDataConnections(bundle.connections)
	if bundle.control != nil {
		newControl := comm.New(bundle.control)
		oldControl := c.replaceControlConnection(newControl)
		if attempt != nil {
			attempt.setControl(newControl)
		}
		if oldControl != nil {
			bundle.addCleanup(func() {
				oldControl.Close()
			})
		}
		log.Debug("migrated control channel onto QUIC stream (TCP relay socket detached)")
	}
	c.tailcat.bundleMu.Lock()
	c.tailcat.bundle = bundle
	c.tailcat.bundleMu.Unlock()
	c.tailcat.terminal.Store(false)
	attempt.finishTailcatSetup()
	if !c.Options.IsSender {
		for i := range bundle.connections {
			c.startReceiveData(i, c.connection(i+1), attempt)
		}
	}
	return nil
}

func (c *Client) closeTailcatBundle() {
	c.tailcat.bundleMu.Lock()
	bundle := c.tailcat.bundle
	c.tailcat.bundle = nil
	c.tailcat.bundleMu.Unlock()
	if bundle != nil {
		_ = bundle.Close()
	}
}

func (c *Client) activateTailcatSender(attempt *transferAttemptState) error {
	setupCtx, cancel, deadline := attempt.beginTailcatSetup(c.stop.ctx)
	decisionDeadline := deadline.Add(-2 * time.Second)
	if c.quicFallbackEnabled() {
		timeout := c.Options.QUICHandshakeTimeout
		if timeout <= 0 {
			if c.Options.Transport == TransportAutoQUIC {
				timeout = 2 * time.Second
			} else {
				timeout = 5 * time.Second
			}
		}
		if d := time.Now().Add(timeout); d.Before(decisionDeadline) {
			decisionDeadline = d
		}
	}
	listenResult := make(chan tailcatListenResult)
	go func() {
		listener, err := c.listenTailcatData(setupCtx)
		result := tailcatListenResult{listener: listener, err: err}
		select {
		case listenResult <- result:
		case <-setupCtx.Done():
			if listener != nil {
				_ = listener.Close()
			}
		}
	}()

	var listener tailcatDataListener
	timer := time.NewTimer(max(time.Until(decisionDeadline), 0))
	select {
	case result := <-listenResult:
		timer.Stop()
		if result.err != nil {
			cancel()
			return c.selectRelayAfterTailcatFailure("listener setup", result.err, "", attempt)
		}
		if result.listener == nil {
			cancel()
			return c.selectRelayAfterTailcatFailure("listener setup", errors.New("empty listener"), "", attempt)
		}
		listener = result.listener
	case <-timer.C:
		cancel()
		return c.selectRelayAfterTailcatFailure("listener setup", context.DeadlineExceeded, "", attempt)
	case <-c.stop.ctx.Done():
		timer.Stop()
		cancel()
		return c.tailcatError("listener setup", c.stop.ctx.Err(), "")
	}

	tokenValue := listener.Offer()
	if err := c.validateTailcatOffer(tokenValue); err != nil {
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterTailcatFailure("offer creation", err, tokenValue, attempt)
	}
	controlConn := c.connection(0).Connection()
	if err := controlConn.SetWriteDeadline(decisionDeadline); err != nil {
		_ = listener.Close()
		cancel()
		return c.tailcatError("offer exchange", err, tokenValue)
	}
	if err := message.Send(c.connection(0), c.Key, message.Message{
		Type:    message.TypeTailcatOffer,
		Message: tokenValue,
	}); err != nil {
		_ = listener.Close()
		cancel()
		return c.tailcatError("offer exchange", err, tokenValue)
	}
	if err := controlConn.SetWriteDeadline(time.Now().Add(3 * time.Hour)); err != nil {
		_ = listener.Close()
		cancel()
		return c.tailcatError("offer exchange", err, tokenValue)
	}

	acceptResult := make(chan tailcatDialResult)
	go func() {
		bundle, err := listener.Accept(setupCtx)
		result := tailcatDialResult{bundle: bundle, err: err}
		select {
		case acceptResult <- result:
		case <-setupCtx.Done():
			if bundle != nil {
				_ = bundle.Close()
			}
		}
	}()

	status, statusErr := c.receiveTailcatStatus(decisionDeadline)
	if statusErr != nil {
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterTailcatFailure("peer readiness", statusErr, tokenValue, attempt)
	}
	if status == tailcatStatusFallback {
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterTailcatFailure("peer connection", errors.New("peer could not establish Tailcat"), tokenValue, attempt)
	}
	if strings.HasPrefix(status, quictransport.PunchReadyPrefix) {
		if p, ok := listener.(interface{ PunchPeers(string) error }); ok {
			if pErr := p.PunchPeers(status); pErr != nil {
				log.Debugf("QUIC punch token ignored: %v", pErr)
			}
		}
	} else if status != tailcatStatusReady {
		_ = listener.Close()
		cancel()
		return fmt.Errorf("invalid Tailcat status %q", status)
	}

	acceptDeadline := decisionDeadline
	if c.tailcatFallbackAllowed() {
		if sym, ok := listener.(interface {
			SymmetricNAT() bool
			PeerSymmetricNAT() bool
		}); ok && (sym.SymmetricNAT() || sym.PeerSymmetricNAT()) {
			fastDL := time.Now().Add(1500 * time.Millisecond)
			if fastDL.Before(acceptDeadline) {
				log.Debug("QUIC Symmetric NAT detected; tightening fallback deadline to 1.5s for fast relay switch")
				acceptDeadline = fastDL
			}
		}
	}

	timer = time.NewTimer(max(time.Until(acceptDeadline), 0))
	select {
	case result := <-acceptResult:
		timer.Stop()
		if result.err != nil {
			_ = listener.Close()
			cancel()
			return c.selectRelayAfterTailcatFailure("peer connection", result.err, tokenValue, attempt)
		}
		if bundleErr := validateTailcatBundle(result.bundle); bundleErr != nil {
			_ = listener.Close()
			cancel()
			return c.selectRelayAfterTailcatFailure("peer connection", bundleErr, tokenValue, attempt)
		}
		selectedMode := TransportDERP
		if c.isQUICTransport() {
			selectedMode = TransportQUIC
		}
		if err := message.Send(c.connection(0), c.Key, message.Message{
			Type:    message.TypeTransportSelect,
			Message: string(selectedMode),
		}); err != nil {
			_ = result.bundle.Close()
			_ = listener.Close()
			cancel()
			return c.tailcatError("transport selection", err, tokenValue)
		}
		log.Debugf("selected %s data transport", selectedMode)
		cleanup := func() {
			_ = listener.Close()
			cancel()
		}
		if err := c.installTailcatBundle(result.bundle, cleanup, attempt); err != nil {
			return err
		}
		return c.finishDataTransportActivation()
	case <-timer.C:
		_ = listener.Close()
		cancel()
		return c.selectRelayAfterTailcatFailure("peer connection", context.DeadlineExceeded, tokenValue, attempt)
	case <-c.stop.ctx.Done():
		timer.Stop()
		_ = listener.Close()
		cancel()
		return c.tailcatError("peer connection", c.stop.ctx.Err(), tokenValue)
	}
}

func (c *Client) receiveTailcatStatus(deadline time.Time) (string, error) {
	payload, err := c.connection(0).ReceiveWithDeadline(deadline)
	if err != nil {
		return "", err
	}
	status, err := message.Decode(c.Key, payload)
	if err != nil {
		return "", tailcatProtocolError{err: fmt.Errorf("invalid encrypted Tailcat status: %w", err)}
	}
	if status.Type == message.TypeError {
		return "", tailcatProtocolError{err: fmt.Errorf("peer error: %s", status.Message)}
	}
	if status.Type != message.TypeTailcatStatus {
		return "", tailcatProtocolError{err: fmt.Errorf("expected Tailcat status, got %s", status.Type)}
	}
	return status.Message, nil
}

func (c *Client) selectRelayAfterTailcatFailure(stage string, setupErr error, tokenValue string, attempt *transferAttemptState) error {
	tailcatErr := c.tailcatError(stage, setupErr, tokenValue)
	if _, ok := errors.AsType[tailcatProtocolError](setupErr); ok {
		return tailcatErr
	}
	if !c.tailcatFallbackAllowed() {
		return tailcatErr
	}
	log.Debugf("Tailcat setup failed; falling back to croc relay: %v", tailcatErr)
	c.cancelTailcatPreparation()
	attempt.closeTailcatPending()
	attempt.cancelTailcatSetup()
	if err := message.Send(c.connection(0), c.Key, message.Message{
		Type:    message.TypeTransportSelect,
		Message: string(TransportRelay),
	}); err != nil {
		return c.tailcatError("relay fallback selection", err, tokenValue)
	}
	return c.activateRelayDataChannels(attempt)
}

func (c *Client) watchTailcatSelection(attempt *transferAttemptState) {
	if attempt == nil || attempt.tailcat.setupDone == nil {
		return
	}
	_, _, deadline := attempt.beginTailcatSetup(c.stop.ctx)
	go func() {
		fallbackAt := deadline
		if c.tailcatFallbackAllowed() {
			fallbackAt = deadline.Add(-time.Second)
		}
		timer := time.NewTimer(max(time.Until(fallbackAt), 0))
		defer timer.Stop()
		select {
		case <-attempt.tailcat.setupDone:
			return
		case <-timer.C:
			attempt.cancelTailcatSetup()
			if !c.tailcatFallbackAllowed() {
				attempt.report(c.tailcatError("transport selection", context.DeadlineExceeded, ""))
				return
			}
			log.Debug("Tailcat setup deadline approaching; requesting croc relay fallback")
			if err := attempt.sendTailcatStatus(c.connection(0), c.Key, tailcatStatusFallback); err != nil {
				attempt.report(c.tailcatError("relay fallback request", err, ""))
				return
			}
			timer.Reset(max(time.Until(deadline), 0))
			select {
			case <-attempt.tailcat.setupDone:
				return
			case <-timer.C:
				attempt.report(c.tailcatError("transport selection", context.DeadlineExceeded, ""))
			case <-c.stop.ctx.Done():
				return
			}
		case <-c.stop.ctx.Done():
			return
		}
	}()
}

func (c *Client) finishTailcatReceiverDial(bundle *tailcatDataBundle, cancel context.CancelFunc, tokenValue string, attempt *transferAttemptState) error {
	if err := attempt.setTailcatPending(bundle, cancel); err != nil {
		if errors.Is(err, errTailcatSetupFinished) {
			return nil
		}
		return c.tailcatError("peer connection", err, tokenValue)
	}
	if c.peerImplicitTailcatReady && c.peerStagedTransport && !c.peerRequiresTailcat() {
		return nil
	}
	if err := attempt.sendTailcatStatus(c.connection(0), c.Key, tailcatStatusReady); err != nil {
		attempt.closeTailcatPending()
		return c.tailcatError("peer readiness", err, tokenValue)
	}
	return nil
}

func (c *Client) finishTailcatReceiverFailure(setupErr error, tokenValue string, attempt *transferAttemptState) error {
	tailcatErr := c.tailcatError("peer connection", setupErr, tokenValue)
	if !c.tailcatFallbackAllowed() {
		return tailcatErr
	}
	attempt.cancelTailcatSetup()
	log.Debugf("Tailcat setup failed; requesting croc relay fallback: %v", tailcatErr)
	if err := attempt.sendTailcatStatus(c.connection(0), c.Key, tailcatStatusFallback); err != nil {
		return c.tailcatError("relay fallback request", err, tokenValue)
	}
	return nil
}

func (c *Client) processTailcatOffer(m message.Message, attempt *transferAttemptState) (err error) {
	defer func() {
		if err != nil {
			attempt.cancelTailcatSetup()
		}
	}()
	if c.Options.IsSender {
		return errors.New("sender rejected a Tailcat offer from the receiver")
	}
	tokenValue := m.Message
	isQUICOffer := strings.HasPrefix(tokenValue, quictransport.OfferPrefix)
	if !isQUICOffer && (!c.localTailcatSupported() || !c.tailcat.peerCapable) {
		return errors.New("Tailcat offer received without negotiated Tailcat mode")
	}
	if isQUICOffer && !c.tailcat.quicPeerCapable {
		return errors.New("QUIC offer received without negotiated QUIC mode")
	}
	if c.tailcat.offerReceived {
		return errors.New("duplicate Tailcat offer rejected")
	}
	c.tailcat.offerReceived = true
	if err := c.validateTailcatOffer(tokenValue); err != nil {
		return c.tailcatError("offer validation", err, tokenValue)
	}

	setupCtx, cancel, deadline := attempt.beginTailcatSetup(c.stop.ctx)
	dialResult := make(chan tailcatDialResult)
	if isQUICOffer {
		if prepTransport, ok := c.dataTransport().(quicPreparingDialTransport); ok {
			pre := c.takeQUICDialPrepared(setupCtx)
			statusMsg, dialFn, cleanupPrep, prepErr := prepTransport.PrepareDial(setupCtx, tokenValue, c.Key, c.tailcatPathEvent, pre)
			if prepErr != nil {
				cancel()
				return c.finishTailcatReceiverFailure(prepErr, tokenValue, attempt)
			}
			if statusMsg != "" {
				if err := attempt.sendTailcatStatus(c.connection(0), c.Key, statusMsg); err != nil {
					if cleanupPrep != nil {
						_ = cleanupPrep()
					}
					cancel()
					return c.tailcatError("peer readiness", err, tokenValue)
				}
			}
			go func() {
				bundle, err := dialFn(setupCtx)
				result := tailcatDialResult{bundle: bundle, err: err}
				select {
				case dialResult <- result:
				case <-setupCtx.Done():
					if bundle != nil {
						_ = bundle.Close()
					}
				}
			}()
			goto waitDialResult
		}
	}
	go func() {
		bundle, err := c.dialTailcatData(setupCtx, tokenValue)
		result := tailcatDialResult{bundle: bundle, err: err}
		select {
		case dialResult <- result:
		case <-setupCtx.Done():
			if bundle != nil {
				_ = bundle.Close()
			}
		}
	}()
waitDialResult:
	if isQUICOffer || (c.peerImplicitTailcatReady && c.peerStagedTransport && !c.peerRequiresTailcat()) {
		go func() {
			timer := time.NewTimer(time.Until(deadline))
			defer timer.Stop()
			select {
			case result := <-dialResult:
				if result.err != nil {
					if finishErr := c.finishTailcatReceiverFailure(result.err, tokenValue, attempt); finishErr != nil {
						attempt.report(finishErr)
					}
					return
				}
				if finishErr := c.finishTailcatReceiverDial(result.bundle, cancel, tokenValue, attempt); finishErr != nil {
					attempt.report(finishErr)
				}
			case <-timer.C:
				cancel()
				if finishErr := c.finishTailcatReceiverFailure(context.DeadlineExceeded, tokenValue, attempt); finishErr != nil {
					attempt.report(finishErr)
				}
			case <-c.stop.ctx.Done():
				cancel()
			}
		}()
		return nil
	}
	timer := time.NewTimer(time.Until(deadline))
	select {
	case result := <-dialResult:
		timer.Stop()
		if result.err != nil {
			cancel()
			return c.finishTailcatReceiverFailure(result.err, tokenValue, attempt)
		}
		return c.finishTailcatReceiverDial(result.bundle, cancel, tokenValue, attempt)
	case <-timer.C:
		cancel()
		return c.finishTailcatReceiverFailure(context.DeadlineExceeded, tokenValue, attempt)
	case <-c.stop.ctx.Done():
		timer.Stop()
		cancel()
		return c.tailcatError("peer connection", c.stop.ctx.Err(), tokenValue)
	}
}

func (c *Client) processTransportSelect(m message.Message, attempt *transferAttemptState) error {
	if c.Options.IsSender {
		return errors.New("sender rejected a transport selection from the receiver")
	}
	if !c.tailcat.peerCapable && !c.tailcat.quicPeerCapable {
		return errors.New("transport selection received without negotiated Tailcat support")
	}
	if c.transportSelectionReceived {
		return errors.New("duplicate transport selection rejected")
	}
	c.transportSelectionReceived = true

	switch TransportMode(m.Message) {
	case TransportDERP, TransportQUIC:
		bundle, cancel := attempt.takeTailcatPending()
		if bundle == nil && c.peerImplicitTailcatReady {
			select {
			case <-attempt.tailcatPendingReady():
				bundle, cancel = attempt.takeTailcatPending()
			case <-time.After(stagedSelectionTimeout):
				return errors.New("Tailcat selected before receiver connection became ready")
			case <-c.stop.ctx.Done():
				return c.stop.ctx.Err()
			}
		}
		if bundle == nil {
			if cancel != nil {
				cancel()
			}
			return errors.New("Tailcat selected without a ready connection")
		}
		log.Debug("selected Tailcat data transport")
		if err := c.installTailcatBundle(bundle, cancel, attempt); err != nil {
			return err
		}
		return c.finishDataTransportActivation()
	case TransportRelay:
		if !c.tailcatFallbackAllowed() {
			return errors.New("peer selected relay when Tailcat fallback is not allowed")
		}
		log.Debug("selected croc relay data transport after Tailcat fallback")
		if c.peerStagedTransport && c.relayStandbyIsReady() {
			return c.commitStagedRelayReceiver(attempt)
		}
		attempt.closeTailcatPending()
		attempt.cancelTailcatSetup()
		attempt.finishTailcatSetup()
		return c.activateRelayDataChannels(attempt)
	default:
		return fmt.Errorf("invalid transport selection %q", m.Message)
	}
}

func (c *Client) processUnexpectedTailcatStatus(m message.Message) error {
	if !c.Options.IsSender {
		return errors.New("receiver rejected a Tailcat status from the sender")
	}
	if c.selectedDataTransport.Load() == selectedTransportRelay &&
		(m.Message == tailcatStatusReady || m.Message == tailcatStatusFallback) {
		log.Debugf("ignoring late Tailcat status after relay selection: %s", m.Message)
		return nil
	}
	return fmt.Errorf("unexpected Tailcat status %q", m.Message)
}
