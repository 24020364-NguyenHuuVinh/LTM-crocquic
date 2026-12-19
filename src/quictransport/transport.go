package quictransport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
)

const (
	alpnProto               = "croc-quic-v1"
	udpSockBuf              = 8 * 1024 * 1024
	streamMagic             = 0x51 // 'Q' preamble byte per QUIC data stream so peer AcceptStream wakes immediately
	controlStreamMagic      = 0x43 // 'C' preamble byte for dedicated QUIC control stream
	streamHeaderReadTimeout = 5 * time.Second
)

var (
	ErrInvalidOffer    = errors.New("invalid QUIC offer")
	globalSessionCache = tls.NewLRUClientSessionCache(64)
)

type quicOffer struct {
	Version        int      `json:"v"`
	Port           int      `json:"p"`
	Addrs          []string `json:"a"`
	Endpoints      []string `json:"e,omitempty"`
	CertSHA256     string   `json:"c"`
	StreamCount    int      `json:"n"`
	SimLoss        float64  `json:"l,omitempty"`
	SimDelayMs     int64    `json:"d,omitempty"`
	SimJitterMs    int64    `json:"j,omitempty"`
	SimBurstLoss   float64  `json:"bl,omitempty"`
	SimRateBps     int64    `json:"rb,omitempty"`
	MigrateAfterMs int64    `json:"ma,omitempty"`
	No0RTT         bool     `json:"n0,omitempty"`
	SymmetricNAT   bool     `json:"sn,omitempty"`
	MAC            string   `json:"m"`
}

type punchToken struct {
	Endpoints    []string `json:"e"`
	SymmetricNAT bool     `json:"sn,omitempty"`
	MAC          string   `json:"m"`
}

// Listener listens for an incoming QUIC data connection from the croc receiver.
type Listener struct {
	offer            string
	sessionKey       []byte
	cfg              Config
	events           PathEvent
	udpConn          *net.UDPConn
	pktConn          net.PacketConn
	tr               *quic.Transport
	ql               *quic.EarlyListener
	startedAt        time.Time
	punchCtx         context.Context
	punchCancel      context.CancelFunc
	symmetricNAT     bool
	peerSymmetricNAT atomic.Bool
	accepted         atomic.Bool
	closeOnce        sync.Once
	closeErr         error
}

// Bundle holds the multiplexed QUIC streams wrapped as net.Conn instances plus lifecycle & stats.
type Bundle struct {
	connections    []net.Conn
	controlConn    net.Conn        // dedicated QUIC control stream so Wi-Fi switch never kills TCP control
	isServer       bool            // true for Listener (Sender), false for Dialer (Receiver)
	conn           *quic.Conn
	tr             *quic.Transport // primary transport owning b.conn; closed only in Bundle.Close()
	pktConn        net.PacketConn
	activePath     *quic.Path      // current secondary path added via Migrate()
	activeTr       *quic.Transport // transport for activePath
	activePkt      net.PacketConn  // socket wrapper for activePath
	cfg            Config
	extraClosers   []io.Closer
	extraMu        sync.Mutex
	migrateMu      sync.Mutex
	closed         bool
	startedAt      time.Time
	setupDur       time.Duration
	streamCount    int
	events         PathEvent
	pathLabel      string
	localAddr      string
	migrated       atomic.Bool
	migrationCount atomic.Int64
	closeOnce      sync.Once
	closeErr       error
	stopCtx        context.Context
	stopCancel     context.CancelFunc
}

func emitEvent(events PathEvent, msg string) {
	if events != nil && msg != "" {
		events(msg)
	}
}

func defaultQUICConfig(cfg Config) *quic.Config {
	return &quic.Config{
		Allow0RTT:                      cfg.Allow0RTT,
		MaxIncomingStreams:             64,
		MaxIncomingUniStreams:          16,
		InitialStreamReceiveWindow:     16 * 1024 * 1024,
		MaxStreamReceiveWindow:         64 * 1024 * 1024,
		InitialConnectionReceiveWindow: 32 * 1024 * 1024,
		MaxConnectionReceiveWindow:     256 * 1024 * 1024,
		KeepAlivePeriod:                5 * time.Second,
		MaxIdleTimeout:                 30 * time.Second,
	}
}

func setUDPBufferSizes(c *net.UDPConn) {
	if c == nil {
		return
	}
	_ = c.SetReadBuffer(udpSockBuf)
	_ = c.SetWriteBuffer(udpSockBuf)
}

func generateEphemeralCert(ticketSeed []byte) (tls.Certificate, string, [32]byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", [32]byte{}, fmt.Errorf("generate QUIC ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", [32]byte{}, fmt.Errorf("generate QUIC serial: %w", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", [32]byte{}, fmt.Errorf("create QUIC cert: %w", err)
	}
	fp := sha256.Sum256(derBytes)
	ticketKey := sha256.Sum256(append([]byte("croc-quic-0rtt-ticket-v1:"), ticketSeed...))
	cert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}
	return cert, hex.EncodeToString(fp[:]), ticketKey, nil
}

func computeOfferMAC(o quicOffer, sessionKey []byte) string {
	mac := hmac.New(sha256.New, sessionKey)
	payload := fmt.Sprintf("v=%d|p=%d|a=%s|e=%s|c=%s|n=%d|l=%.6f|d=%d|j=%d|bl=%.6f|rb=%d|ma=%d|n0=%t|sn=%t",
		o.Version, o.Port, strings.Join(o.Addrs, ","), strings.Join(o.Endpoints, ","),
		o.CertSHA256, o.StreamCount, o.SimLoss, o.SimDelayMs, o.SimJitterMs,
		o.SimBurstLoss, o.SimRateBps, o.MigrateAfterMs, o.No0RTT, o.SymmetricNAT)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func computePunchMAC(endpoints []string, symmetricNAT bool, sessionKey []byte) string {
	mac := hmac.New(sha256.New, sessionKey)
	payload := fmt.Sprintf("punch:%s|sn=%t", strings.Join(endpoints, ","), symmetricNAT)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

func encodePunchStatus(endpoints []string, symmetricNAT bool, sessionKey []byte) (string, error) {
	pt := punchToken{
		Endpoints:    endpoints,
		SymmetricNAT: symmetricNAT,
		MAC:          computePunchMAC(endpoints, symmetricNAT, sessionKey),
	}
	raw, err := json.Marshal(pt)
	if err != nil {
		return "", err
	}
	return PunchReadyPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodePunchStatus(status string, sessionKey []byte) ([]string, bool, error) {
	if !strings.HasPrefix(status, PunchReadyPrefix) {
		return nil, false, errors.New("not a punch status")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(status, PunchReadyPrefix))
	if err != nil {
		return nil, false, err
	}
	var pt punchToken
	if err := json.Unmarshal(raw, &pt); err != nil {
		return nil, false, err
	}
	exp := computePunchMAC(pt.Endpoints, pt.SymmetricNAT, sessionKey)
	gotB, errG := hex.DecodeString(pt.MAC)
	expB, errE := hex.DecodeString(exp)
	if errG != nil || errE != nil || len(gotB) != len(expB) || subtle.ConstantTimeCompare(gotB, expB) != 1 {
		return nil, false, errors.New("punch status MAC mismatch")
	}
	return pt.Endpoints, pt.SymmetricNAT, nil
}

func encodeOffer(o quicOffer, sessionKey []byte) (string, error) {
	o.MAC = computeOfferMAC(o, sessionKey)
	raw, err := json.Marshal(o)
	if err != nil {
		return "", err
	}
	return OfferPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodeAndVerifyOffer(offer string, sessionKey []byte) (quicOffer, error) {
	if len(sessionKey) == 0 {
		return quicOffer{}, fmt.Errorf("%w: empty session key", ErrInvalidOffer)
	}
	if !strings.HasPrefix(offer, OfferPrefix) {
		return quicOffer{}, fmt.Errorf("%w: missing QUIC prefix", ErrInvalidOffer)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(offer, OfferPrefix))
	if err != nil {
		return quicOffer{}, fmt.Errorf("%w: decode base64: %w", ErrInvalidOffer, err)
	}
	var o quicOffer
	if err := json.Unmarshal(raw, &o); err != nil {
		return quicOffer{}, fmt.Errorf("%w: decode json: %w", ErrInvalidOffer, err)
	}
	if o.Version != 1 || o.Port <= 0 || o.Port > 65535 || len(o.Addrs) == 0 || len(o.CertSHA256) != 64 {
		return quicOffer{}, fmt.Errorf("%w: malformed fields", ErrInvalidOffer)
	}
	if o.StreamCount < MinStreamCount || o.StreamCount > MaxStreamCount {
		return quicOffer{}, fmt.Errorf("%w: invalid stream count %d", ErrInvalidOffer, o.StreamCount)
	}
	expectedMAC := computeOfferMAC(o, sessionKey)
	gotBytes, errGot := hex.DecodeString(o.MAC)
	expBytes, errExp := hex.DecodeString(expectedMAC)
	if errGot != nil || errExp != nil || len(gotBytes) != len(expBytes) || subtle.ConstantTimeCompare(gotBytes, expBytes) != 1 {
		return quicOffer{}, fmt.Errorf("%w: offer MAC verification failed", ErrInvalidOffer)
	}
	return o, nil
}

// ValidateOffer verifies an incoming CROC-QUIC-1 offer against sessionKey.
func ValidateOffer(offer string, sessionKey []byte) error {
	_, err := decodeAndVerifyOffer(offer, sessionKey)
	return err
}

func listenUDPAuto() (*net.UDPConn, bool, error) {
	if c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6unspecified, Port: 0}); err == nil {
		return c, true, nil
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, false, err
	}
	return c, false, nil
}

func isDualStackUDP(c *net.UDPConn) bool {
	if c == nil {
		return false
	}
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	return ok && ua != nil && ua.IP != nil && ua.IP.To4() == nil
}

func preferredOutboundIPv4() net.IP {
	c, err := net.DialTimeout("udp4", "8.8.8.8:80", 100*time.Millisecond)
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		return ua.IP.To4()
	}
	return nil
}

func preferredOutboundIPv6() net.IP {
	c, err := net.DialTimeout("udp6", "[2001:4860:4860::8888]:80", 100*time.Millisecond)
	if err != nil {
		return nil
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua != nil && ua.IP != nil && ua.IP.To4() == nil {
		return ua.IP
	}
	return nil
}

// preferredOutboundForPeer queries the OS routing table for the local IP used to reach remote.
// No packets are transmitted; it returns "" if no route currently exists (e.g. mid-Wi-Fi switch).
func preferredOutboundForPeer(remote net.Addr) string {
	if ua, ok := remote.(*net.UDPAddr); ok && ua != nil && ua.IP != nil {
		network := "udp4"
		if ua.IP.To4() == nil {
			network = "udp6"
		}
		c, err := net.DialTimeout(network, ua.String(), 100*time.Millisecond)
		if err != nil {
			return ""
		}
		defer c.Close()
		if la, ok := c.LocalAddr().(*net.UDPAddr); ok && la != nil && la.IP != nil {
			return la.IP.String()
		}
		return ""
	}
	if ip := preferredOutboundIPv4(); ip != nil {
		return ip.String()
	}
	return ""
}

func isRFC1918(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	return v4[0] == 10 ||
		(v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) ||
		(v4[0] == 192 && v4[1] == 168)
}

func collectCandidateAddrs(dualStack bool) []string {
	var primary, privateLAN, globalV6, other []string
	seen := make(map[string]struct{})
	addTo := func(dst *[]string, ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		} else if !dualStack {
			return
		}
		s := ip.String()
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		*dst = append(*dst, s)
	}

	if pref4 := preferredOutboundIPv4(); pref4 != nil && !pref4.IsLoopback() && !pref4.IsLinkLocalUnicast() {
		addTo(&primary, pref4)
	}
	if dualStack {
		if pref6 := preferredOutboundIPv6(); pref6 != nil && !pref6.IsLoopback() && !pref6.IsLinkLocalUnicast() && pref6.IsGlobalUnicast() {
			addTo(&primary, pref6)
		}
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			addrs, addrErr := iface.Addrs()
			if addrErr != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
					continue
				}
				if ip.To4() != nil {
					if isRFC1918(ip) {
						addTo(&privateLAN, ip)
					} else {
						addTo(&other, ip)
					}
				} else if dualStack && ip.IsGlobalUnicast() {
					if !ip.IsPrivate() {
						addTo(&globalV6, ip)
					} else {
						addTo(&other, ip)
					}
				}
			}
		}
	}

	candidates := make([]string, 0, len(primary)+len(privateLAN)+len(globalV6)+len(other)+2)
	candidates = append(candidates, primary...)
	candidates = append(candidates, privateLAN...)
	candidates = append(candidates, globalV6...)
	candidates = append(candidates, other...)
	// Include loopback so same-host benchmarks and local verification always have a deterministic path.
	addTo(&candidates, net.ParseIP("127.0.0.1"))
	if dualStack {
		addTo(&candidates, net.IPv6loopback)
	}
	return candidates
}

// PreboundSocket holds a pre-bound UDP socket, local/STUN candidate endpoints, and an
// optional pre-generated ephemeral TLS certificate so STUN and ECDSA keygen overlap
// with croc's PAKE handshake instead of blocking afterward.
type PreboundSocket struct {
	mu           sync.Mutex
	udpConn      *net.UDPConn
	port         int
	addrs        []string
	endpoints    []string
	publicAddr   string
	symmetricNAT bool
	hasCert      bool
	cert         tls.Certificate
	certFP       string
	ticketKey    [32]byte
	consumed     bool
}

// Close releases the underlying UDP socket if it was not transferred to a Listener or PreparedDial.
func (p *PreboundSocket) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.consumed || p.udpConn == nil {
		return nil
	}
	p.consumed = true
	conn := p.udpConn
	p.udpConn = nil
	return conn.Close()
}

func (p *PreboundSocket) take() (*net.UDPConn, int, []string, []string, string, bool, bool, tls.Certificate, string, [32]byte) {
	if p == nil {
		return nil, 0, nil, nil, "", false, false, tls.Certificate{}, "", [32]byte{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.consumed || p.udpConn == nil {
		return nil, 0, nil, nil, "", false, false, tls.Certificate{}, "", [32]byte{}
	}
	p.consumed = true
	conn := p.udpConn
	p.udpConn = nil
	return conn, p.port, p.addrs, p.endpoints, p.publicAddr, p.symmetricNAT, p.hasCert, p.cert, p.certFP, p.ticketKey
}

// PrepareSocket pre-binds a dual-stack UDP socket (8 MB buffers), enumerates local candidates,
// optionally queries STUN for a public reflexive endpoint, and (when forListener is true
// and cfg.TicketSecret is set) pre-generates the ephemeral ECDSA P-256 certificate.
func PrepareSocket(ctx context.Context, cfg Config, forListener bool) (*PreboundSocket, error) {
	cfg = cfg.normalized()
	udpConn, dualStack, err := listenUDPAuto()
	if err != nil {
		return nil, fmt.Errorf("prebind UDP for QUIC: %w", err)
	}
	setUDPBufferSizes(udpConn)

	port := 0
	if ua, ok := udpConn.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		port = ua.Port
	}
	addrs := collectCandidateAddrs(dualStack)
	endpoints := make([]string, 0, len(addrs)+1)
	for _, host := range addrs {
		endpoints = append(endpoints, net.JoinHostPort(host, strconv.Itoa(port)))
	}

	pre := &PreboundSocket{
		udpConn:   udpConn,
		port:      port,
		addrs:     addrs,
		endpoints: endpoints,
	}

	// Run ECDSA certificate generation concurrently with STUN discovery when pre-warming a listener.
	var certWg sync.WaitGroup
	if forListener && len(cfg.TicketSecret) > 0 {
		certWg.Add(1)
		go func() {
			defer certWg.Done()
			if cert, fp, tk, cErr := generateEphemeralCert(cfg.TicketSecret); cErr == nil {
				pre.cert = cert
				pre.certFP = fp
				pre.ticketKey = tk
				pre.hasCert = true
			}
		}()
	}

	if !cfg.DisableSTUN && !cfg.simConfig().active() {
		if stunRes, stunErr := DiscoverPublicAddrInfo(ctx, udpConn); stunErr == nil && stunRes.PublicAddr != nil {
			ep := stunRes.PublicAddr.String()
			pre.publicAddr = ep
			pre.symmetricNAT = stunRes.SymmetricNAT
			pre.endpoints = append(pre.endpoints, ep)
		}
	}

	certWg.Wait()
	if ctx.Err() != nil {
		_ = pre.Close()
		return nil, ctx.Err()
	}
	return pre, nil
}

// Listen starts a UDP QUIC listener for the sender and builds a PAKE-authenticated offer.
func Listen(ctx context.Context, sessionKey []byte, cfg Config, events PathEvent) (*Listener, error) {
	return ListenPrepared(ctx, sessionKey, cfg, events, nil)
}

// ListenPrepared starts a UDP QUIC listener reusing a PreboundSocket prepared during PAKE
// (or binds a fresh socket if pre is nil/already consumed).
func ListenPrepared(ctx context.Context, sessionKey []byte, cfg Config, events PathEvent, pre *PreboundSocket) (*Listener, error) {
	if len(sessionKey) == 0 {
		return nil, errors.New("empty session key for QUIC listener")
	}
	cfg = cfg.normalized()
	startedAt := time.Now()

	udpConn, port, addrs, endpoints, pubEP, symNAT, hasCert, cert, certFP, ticketKey := pre.take()
	if udpConn == nil {
		var dualStack bool
		var err error
		udpConn, dualStack, err = listenUDPAuto()
		if err != nil {
			return nil, fmt.Errorf("listen UDP for QUIC: %w", err)
		}
		setUDPBufferSizes(udpConn)

		if udpAddr, ok := udpConn.LocalAddr().(*net.UDPAddr); ok && udpAddr != nil {
			port = udpAddr.Port
		}
		addrs = collectCandidateAddrs(dualStack)
		endpoints = make([]string, 0, len(addrs)+1)
		for _, host := range addrs {
			endpoints = append(endpoints, net.JoinHostPort(host, strconv.Itoa(port)))
		}
		if !cfg.DisableSTUN && !cfg.simConfig().active() {
			if stunRes, stunErr := DiscoverPublicAddrInfo(ctx, udpConn); stunErr == nil && stunRes.PublicAddr != nil {
				pubEP = stunRes.PublicAddr.String()
				symNAT = stunRes.SymmetricNAT
				endpoints = append(endpoints, pubEP)
			}
		}
	}
	if pubEP != "" {
		emitEvent(events, fmt.Sprintf("QUIC STUN discovered sender public endpoint %s (symmetric_nat=%v)", pubEP, symNAT))
	}

	pktConn := WrapPacketConnWithConfig(udpConn, cfg.simConfig())

	if !hasCert {
		ticketSeed := sessionKey
		if len(cfg.TicketSecret) > 0 {
			ticketSeed = cfg.TicketSecret
		}
		var err error
		cert, certFP, ticketKey, err = generateEphemeralCert(ticketSeed)
		if err != nil {
			_ = pktConn.Close()
			return nil, err
		}
	}

	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpnProto},
		MinVersion:   tls.VersionTLS13,
	}
	tlsConf.SetSessionTicketKeys([][32]byte{ticketKey})

	tr := &quic.Transport{Conn: pktConn}
	ql, err := tr.ListenEarly(tlsConf, defaultQUICConfig(cfg))
	if err != nil {
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, fmt.Errorf("start QUIC listener: %w", err)
	}

	offer, err := encodeOffer(quicOffer{
		Version:        1,
		Port:           port,
		Addrs:          addrs,
		Endpoints:      endpoints,
		CertSHA256:     certFP,
		StreamCount:    cfg.StreamCount,
		SimLoss:        cfg.SimLoss,
		SimDelayMs:     cfg.SimDelay.Milliseconds(),
		SimJitterMs:    cfg.SimJitter.Milliseconds(),
		SimBurstLoss:   cfg.SimBurstLoss,
		SimRateBps:     cfg.SimRateBytesPerSec,
		MigrateAfterMs: cfg.MigrateAfter.Milliseconds(),
		No0RTT:         !cfg.Allow0RTT,
		SymmetricNAT:   symNAT,
	}, sessionKey)
	if err != nil {
		_ = ql.Close()
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, fmt.Errorf("encode QUIC offer: %w", err)
	}

	emitEvent(events, fmt.Sprintf("QUIC listener ready on udp/%d (%d endpoints, streams=%d, loss=%.1f%%, delay=%s)",
		port, len(endpoints), cfg.StreamCount, cfg.SimLoss*100, cfg.SimDelay))

	punchCtx, punchCancel := context.WithCancel(context.Background())
	return &Listener{
		offer:        offer,
		sessionKey:   append([]byte(nil), sessionKey...),
		cfg:          cfg,
		events:       events,
		udpConn:      udpConn,
		pktConn:      pktConn,
		tr:           tr,
		ql:           ql,
		startedAt:    startedAt,
		punchCtx:     punchCtx,
		punchCancel:  punchCancel,
		symmetricNAT: symNAT,
	}, nil
}

// Offer returns the authenticated CROC-QUIC-1 offer string.
func (l *Listener) Offer() string {
	return l.offer
}

// SymmetricNAT reports whether sender STUN discovery detected a Symmetric NAT.
func (l *Listener) SymmetricNAT() bool {
	if l == nil {
		return false
	}
	return l.symmetricNAT
}

// PeerSymmetricNAT reports whether the receiver's punch status reported a Symmetric NAT.
func (l *Listener) PeerSymmetricNAT() bool {
	if l == nil {
		return false
	}
	return l.peerSymmetricNAT.Load()
}

// PunchPeers verifies receiver's punch status token and fires asynchronous UDP hole-punch
// bursts from the listener's bound UDP socket to open NAT mappings toward the receiver.
func (l *Listener) PunchPeers(status string) error {
	if l == nil || l.udpConn == nil {
		return nil
	}
	endpoints, peerSym, err := decodePunchStatus(status, l.sessionKey)
	if err != nil {
		return err
	}
	if peerSym {
		l.peerSymmetricNAT.Store(true)
		emitEvent(l.events, "QUIC receiver reported Symmetric NAT")
	}
	dualStack := isDualStackUDP(l.udpConn)
	var targets []*net.UDPAddr
	for _, ep := range endpoints {
		if a, rErr := net.ResolveUDPAddr("udp", ep); rErr == nil {
			if !dualStack && a.IP != nil && a.IP.To4() == nil {
				continue
			}
			targets = append(targets, a)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	emitEvent(l.events, fmt.Sprintf("QUIC hole punching toward %d receiver endpoints", len(targets)))
	probe := []byte{0x00, 'C', 'R', 'O', 'C'}
	go func() {
		for round := range 4 {
			if round > 0 {
				t := time.NewTimer(35 * time.Millisecond)
				select {
				case <-l.punchCtx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			if l.punchCtx.Err() != nil {
				return
			}
			for _, dst := range targets {
				if l.punchCtx.Err() != nil {
					return
				}
				_, _ = l.udpConn.WriteToUDP(probe, dst)
			}
		}
	}()
	return nil
}

// Accept waits for the receiver's winning QUIC connection and accepts all multiplexed data streams.
// Incoming dial-race connections are handled concurrently so a half-open loser can never block the winner.
func (l *Listener) Accept(ctx context.Context) (*Bundle, error) {
	acceptCtx, cancelAccept := context.WithCancel(ctx)
	defer cancelAccept()

	type acceptedBundle struct {
		conn        *quic.Conn
		conns       []net.Conn
		controlConn net.Conn
	}
	winCh := make(chan acceptedBundle, 1)
	errCh := make(chan error, 1)

	go func() {
		for {
			conn, err := l.ql.Accept(acceptCtx)
			if err != nil {
				select {
				case errCh <- fmt.Errorf("accept QUIC connection: %w", err):
				default:
				}
				return
			}
			go func(c *quic.Conn) {
				st := c.ConnectionState()
				emitEvent(l.events, fmt.Sprintf("QUIC peer connected from %s (0-RTT=%v, GSO=%v)", c.RemoteAddr(), st.Used0RTT, st.GSO))

				conns, controlConn, sErr := l.acceptStreams(acceptCtx, c)
				if sErr != nil {
					_ = c.CloseWithError(1, "accept stream failed")
					return
				}
				select {
				case winCh <- acceptedBundle{conn: c, conns: conns, controlConn: controlConn}:
				default:
					if controlConn != nil {
						_ = controlConn.Close()
					}
					for _, sc := range conns {
						_ = sc.Close()
					}
					_ = c.CloseWithError(0, "duplicate connection")
				}
			}(conn)
		}
	}()

	select {
	case win := <-winCh:
		cancelAccept()
		if l.punchCancel != nil {
			l.punchCancel()
		}
		b := &Bundle{
			connections: win.conns,
			controlConn: win.controlConn,
			isServer:    true,
			conn:        win.conn,
			tr:          l.tr,
			pktConn:     l.pktConn,
			cfg:         l.cfg,
			startedAt:   l.startedAt,
			setupDur:    time.Since(l.startedAt),
			streamCount: l.cfg.StreamCount,
			events:      l.events,
			pathLabel:   "direct",
			localAddr:   win.conn.LocalAddr().String(),
		}
		l.accepted.Store(true)
		emitEvent(l.events, fmt.Sprintf("QUIC streams ready (%d data + 1 control) in %s", l.cfg.StreamCount, b.setupDur.Round(time.Millisecond)))
		return b, nil
	case err := <-errCh:
		if l.punchCancel != nil {
			l.punchCancel()
		}
		return nil, err
	case <-ctx.Done():
		if l.punchCancel != nil {
			l.punchCancel()
		}
		return nil, fmt.Errorf("accept QUIC connection: %w", ctx.Err())
	}
}

func (l *Listener) acceptStreams(ctx context.Context, conn *quic.Conn) ([]net.Conn, net.Conn, error) {
	conns := make([]net.Conn, l.cfg.StreamCount)
	var controlConn net.Conn
	closePartial := func() {
		if controlConn != nil {
			_ = controlConn.Close()
		}
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}
	assigned := 0
	for assigned < l.cfg.StreamCount || controlConn == nil {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			closePartial()
			return nil, nil, fmt.Errorf("accept QUIC stream: %w", err)
		}
		readDeadline := time.Now().Add(streamHeaderReadTimeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(readDeadline) {
			readDeadline = dl
		}
		_ = s.SetReadDeadline(readDeadline)
		stopCancel := context.AfterFunc(ctx, func() {
			_ = s.SetReadDeadline(time.Now())
			s.CancelRead(0)
		})
		hdr := make([]byte, 2)
		_, err = io.ReadFull(s, hdr)
		stopCancel()
		_ = s.SetReadDeadline(time.Time{})
		if err != nil {
			_ = s.Close()
			closePartial()
			return nil, nil, fmt.Errorf("read QUIC stream header: %w", err)
		}
		if hdr[0] == controlStreamMagic && hdr[1] == 0 {
			if controlConn != nil {
				_ = s.Close()
				closePartial()
				return nil, nil, fmt.Errorf("duplicate QUIC control stream")
			}
			controlConn = wrapStreamConn(s, conn)
			continue
		}
		if hdr[0] != streamMagic || int(hdr[1]) >= l.cfg.StreamCount || conns[hdr[1]] != nil {
			_ = s.Close()
			closePartial()
			return nil, nil, fmt.Errorf("invalid QUIC stream header (%x,%d)", hdr[0], hdr[1])
		}
		conns[hdr[1]] = wrapStreamConn(s, conn)
		assigned++
	}
	return conns, controlConn, nil
}

// Close closes the QUIC listener, and also closes the underlying UDP transport if no bundle was accepted.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		if l.punchCancel != nil {
			l.punchCancel()
		}
		if l.ql != nil {
			l.closeErr = l.ql.Close()
		}
		if !l.accepted.Load() {
			if l.tr != nil {
				_ = l.tr.Close()
			}
			if l.pktConn != nil {
				_ = l.pktConn.Close()
			}
		}
	})
	return l.closeErr
}

// PreparedDial holds a pre-bound receiver UDP socket (with optional STUN public endpoint)
// so croc can share receiver endpoints with the sender for simultaneous UDP hole punching
// before starting DialEarly on that same socket.
type PreparedDial struct {
	offer      quicOffer
	sessionKey []byte
	cfg        Config
	events     PathEvent
	udpConn    *net.UDPConn
	statusMsg  string
	startedAt  time.Time
}

// StatusMessage returns the authenticated TypeTailcatStatus string carrying receiver endpoints.
func (p *PreparedDial) StatusMessage() string {
	return p.statusMsg
}

// Close releases the pre-bound socket if Dial is not invoked.
func (p *PreparedDial) Close() error {
	if p != nil && p.udpConn != nil {
		return p.udpConn.Close()
	}
	return nil
}

// PrepareDial validates offer, binds the receiver UDP socket, optionally runs STUN discovery,
// and prepares the authenticated punch status message before dialing.
func PrepareDial(ctx context.Context, offer string, sessionKey []byte, cfg Config, events PathEvent) (*PreparedDial, error) {
	return PrepareDialWithSocket(ctx, offer, sessionKey, cfg, events, nil)
}

// PrepareDialWithSocket validates offer and prepares the punch status message, reusing a
// PreboundSocket prepared during PAKE when available (avoiding sequential STUN wait).
func PrepareDialWithSocket(ctx context.Context, offer string, sessionKey []byte, cfg Config, events PathEvent, pre *PreboundSocket) (*PreparedDial, error) {
	o, err := decodeAndVerifyOffer(offer, sessionKey)
	if err != nil {
		return nil, err
	}
	cfg = cfg.normalized()
	if cfg.SimLoss == 0 && o.SimLoss > 0 {
		cfg.SimLoss = o.SimLoss
	}
	if cfg.SimDelay == 0 && o.SimDelayMs > 0 {
		cfg.SimDelay = time.Duration(o.SimDelayMs) * time.Millisecond
	}
	if cfg.SimJitter == 0 && o.SimJitterMs > 0 {
		cfg.SimJitter = time.Duration(o.SimJitterMs) * time.Millisecond
	}
	if cfg.SimBurstLoss == 0 && o.SimBurstLoss > 0 {
		cfg.SimBurstLoss = o.SimBurstLoss
	}
	if cfg.SimRateBytesPerSec == 0 && o.SimRateBps > 0 {
		cfg.SimRateBytesPerSec = o.SimRateBps
	}
	if cfg.MigrateAfter == 0 && o.MigrateAfterMs > 0 {
		cfg.MigrateAfter = time.Duration(o.MigrateAfterMs) * time.Millisecond
	}
	if o.No0RTT {
		cfg.Allow0RTT = false
	}

	udpConn, _, _, eps, pubEP, symNAT, _, _, _, _ := pre.take()
	if udpConn == nil {
		var dualStack bool
		udpConn, dualStack, err = listenUDPAuto()
		if err != nil {
			return nil, fmt.Errorf("open client UDP socket: %w", err)
		}
		setUDPBufferSizes(udpConn)

		localPort := 0
		if ua, ok := udpConn.LocalAddr().(*net.UDPAddr); ok && ua != nil {
			localPort = ua.Port
		}
		localHosts := collectCandidateAddrs(dualStack)
		eps = make([]string, 0, len(localHosts)+1)
		for _, h := range localHosts {
			eps = append(eps, net.JoinHostPort(h, strconv.Itoa(localPort)))
		}
		if !cfg.DisableSTUN && !cfg.simConfig().active() {
			if stunRes, stunErr := DiscoverPublicAddrInfo(ctx, udpConn); stunErr == nil && stunRes.PublicAddr != nil {
				pubEP = stunRes.PublicAddr.String()
				symNAT = stunRes.SymmetricNAT
				eps = append(eps, pubEP)
			}
		}
	}
	if pubEP != "" {
		emitEvent(events, fmt.Sprintf("QUIC STUN discovered receiver public endpoint %s (symmetric_nat=%v)", pubEP, symNAT))
	}
	statusMsg, err := encodePunchStatus(eps, symNAT, sessionKey)
	if err != nil {
		statusMsg = "ready"
	}

	return &PreparedDial{
		offer:      o,
		sessionKey: append([]byte(nil), sessionKey...),
		cfg:        cfg,
		events:     events,
		udpConn:    udpConn,
		statusMsg:  statusMsg,
		startedAt:  time.Now(),
	}, nil
}

// Dial connects to the sender's QUIC endpoint using the verified offer and opens StreamCount ordered streams.
func Dial(ctx context.Context, offer string, sessionKey []byte, cfg Config, events PathEvent) (*Bundle, error) {
	prep, err := PrepareDial(ctx, offer, sessionKey, cfg, events)
	if err != nil {
		return nil, err
	}
	return prep.Dial(ctx)
}

// Dial executes the QUIC handshake and stream setup using the PreparedDial's pre-bound UDP socket.
func (p *PreparedDial) Dial(ctx context.Context) (*Bundle, error) {
	o := p.offer
	cfg := p.cfg
	events := p.events
	udpConn := p.udpConn
	p.udpConn = nil
	streamCount := o.StreamCount
	startedAt := p.startedAt

	dualStack := isDualStackUDP(udpConn)
	pktConn := WrapPacketConnWithConfig(udpConn, cfg.simConfig())
	tr := &quic.Transport{Conn: pktConn}

	expectedFP, _ := hex.DecodeString(o.CertSHA256)
	serverName := "croc-" + o.CertSHA256[:16]
	if cfg.TicketScope != "" {
		serverName = "croc-" + cfg.TicketScope
	}
	var sessionCache tls.ClientSessionCache
	if cfg.Allow0RTT {
		sessionCache = globalSessionCache
		if cfg.TicketCacheDir != "" && len(cfg.TicketSecret) > 0 {
			sessionCache = newPersistentSessionCache(cfg.TicketCacheDir, cfg.TicketSecret)
		}
	}
	tlsConf := &tls.Config{
		InsecureSkipVerify: true, // Verified explicitly via PAKE-authenticated cert SHA-256 pinning or TicketSecret PSK below.
		ServerName:         serverName,
		NextProtos:         []string{alpnProto},
		MinVersion:         tls.VersionTLS13,
		ClientSessionCache: sessionCache,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cfg.Allow0RTT && cs.DidResume {
				return nil
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("missing QUIC peer certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], expectedFP) != 1 {
				return errors.New("QUIC peer certificate fingerprint mismatch")
			}
			return nil
		},
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer dialCancel()

	targets := o.Endpoints
	if len(targets) == 0 {
		targets = make([]string, 0, len(o.Addrs))
		for _, host := range o.Addrs {
			targets = append(targets, net.JoinHostPort(host, strconv.Itoa(o.Port)))
		}
	}

	type dialAttempt struct {
		conn *quic.Conn
		addr string
		err  error
	}
	results := make(chan dialAttempt, len(targets))
	for i, target := range targets {
		go func(idx int, t string) {
			if idx > 0 {
				delay := time.NewTimer(time.Duration(idx) * 15 * time.Millisecond)
				select {
				case <-dialCtx.Done():
					delay.Stop()
					results <- dialAttempt{addr: t, err: dialCtx.Err()}
					return
				case <-delay.C:
				}
			}
			rAddr, rErr := net.ResolveUDPAddr("udp", t)
			if rErr != nil {
				results <- dialAttempt{addr: t, err: rErr}
				return
			}
			if !dualStack && rAddr.IP != nil && rAddr.IP.To4() == nil {
				results <- dialAttempt{addr: t, err: errors.New("IPv6 candidate skipped on IPv4-only socket")}
				return
			}
			var c *quic.Conn
			var dErr error
			if cfg.Allow0RTT {
				c, dErr = tr.DialEarly(dialCtx, rAddr, tlsConf, defaultQUICConfig(cfg))
			} else {
				c, dErr = tr.Dial(dialCtx, rAddr, tlsConf, defaultQUICConfig(cfg))
			}
			results <- dialAttempt{conn: c, addr: t, err: dErr}
		}(i, target)
	}

	var conn *quic.Conn
	var winnerAddr string
	var lastErr error
	received := 0
	for received < len(targets) {
		res := <-results
		received++
		if res.err == nil && res.conn != nil {
			conn = res.conn
			winnerAddr = res.addr
			dialCancel()
			// Drain and close any remaining concurrent attempts asynchronously so the winner proceeds immediately.
			remaining := len(targets) - received
			if remaining > 0 {
				go func(rem int) {
					for range rem {
						r := <-results
						if r.conn != nil {
							_ = r.conn.CloseWithError(0, "lost dial race")
						}
					}
				}(remaining)
			}
			break
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	if conn == nil {
		_ = tr.Close()
		_ = pktConn.Close()
		if lastErr == nil {
			lastErr = errors.New("all QUIC candidate addresses failed")
		}
		return nil, fmt.Errorf("dial QUIC endpoint: %w", lastErr)
	}

	st := conn.ConnectionState()
	emitEvent(events, fmt.Sprintf("QUIC dialed %s (local=%s, 0-RTT=%v, GSO=%v)", winnerAddr, conn.LocalAddr(), st.Used0RTT, st.GSO))

	streamCtx, streamCancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer streamCancel()

	ctrlStream, ctrlErr := conn.OpenStreamSync(streamCtx)
	if ctrlErr != nil {
		_ = conn.CloseWithError(1, "open control stream failed")
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, fmt.Errorf("open QUIC control stream: %w", ctrlErr)
	}
	if _, wErr := ctrlStream.Write([]byte{controlStreamMagic, 0}); wErr != nil {
		_ = ctrlStream.Close()
		_ = conn.CloseWithError(1, "write control stream header failed")
		_ = tr.Close()
		_ = pktConn.Close()
		return nil, fmt.Errorf("write QUIC control stream header: %w", wErr)
	}
	controlConn := wrapStreamConn(ctrlStream, conn)

	conns := make([]net.Conn, streamCount)
	for i := range streamCount {
		s, sErr := conn.OpenStreamSync(streamCtx)
		if sErr != nil {
			_ = controlConn.Close()
			for j := range i {
				_ = conns[j].Close()
			}
			_ = conn.CloseWithError(1, "open stream failed")
			_ = tr.Close()
			_ = pktConn.Close()
			return nil, fmt.Errorf("open QUIC stream %d: %w", i, sErr)
		}
		if _, wErr := s.Write([]byte{streamMagic, byte(i)}); wErr != nil {
			_ = s.Close()
			_ = controlConn.Close()
			for j := range i {
				_ = conns[j].Close()
			}
			_ = conn.CloseWithError(1, "write stream header failed")
			_ = tr.Close()
			_ = pktConn.Close()
			return nil, fmt.Errorf("write QUIC stream %d header: %w", i, wErr)
		}
		conns[i] = wrapStreamConn(s, conn)
	}

	var stopCtx context.Context
	var stopCancel context.CancelFunc
	stopCtx, stopCancel = context.WithCancel(context.Background())

	b := &Bundle{
		connections: conns,
		controlConn: controlConn,
		conn:        conn,
		tr:          tr,
		pktConn:     pktConn,
		cfg:         cfg,
		startedAt:   startedAt,
		setupDur:    time.Since(startedAt),
		streamCount: streamCount,
		events:      events,
		pathLabel:   "direct",
		localAddr:   conn.LocalAddr().String(),
		stopCtx:     stopCtx,
		stopCancel:  stopCancel,
	}
	emitEvent(events, fmt.Sprintf("QUIC streams opened (%d data + 1 control) in %s", streamCount, b.setupDur.Round(time.Millisecond)))

	if cfg.MigrateAfter > 0 {
		go func() {
			t := time.NewTimer(cfg.MigrateAfter)
			defer t.Stop()
			select {
			case <-stopCtx.Done():
				return
			case <-t.C:
				_ = b.Migrate(stopCtx)
			}
		}()
	}

	if cfg.AutoMigrate {
		go b.pathMonitorLoop(stopCtx)
	}

	return b, nil
}

func (b *Bundle) pathMonitorLoop(ctx context.Context) {
	probeFn := b.cfg.AutoMigrateProbeFn
	if probeFn == nil {
		var remoteAddr net.Addr
		if b.conn != nil {
			remoteAddr = b.conn.RemoteAddr()
		}
		probeFn = func() string {
			return preferredOutboundForPeer(remoteAddr)
		}
	}
	interval := b.cfg.AutoMigrateInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	lastIP := probeFn()
	needMigrate := false
	linkDownLogged := false
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			curIP := probeFn()
			if curIP == "" {
				if lastIP != "" && !linkDownLogged {
					emitEvent(b.events, fmt.Sprintf("QUIC network route lost (was %s); waiting for interface recovery to migrate", lastIP))
					linkDownLogged = true
				}
				if lastIP != "" {
					needMigrate = true
				}
				continue
			}
			linkDownLogged = false
			if lastIP == "" {
				lastIP = curIP
				if !needMigrate {
					continue
				}
			} else if curIP != lastIP {
				prevIP := lastIP
				lastIP = curIP
				needMigrate = true
				emitEvent(b.events, fmt.Sprintf("QUIC network interface change detected (%s -> %s); triggering Hot Connection Migration", prevIP, curIP))
			}
			if needMigrate {
				if err := b.migrateWithProbeTimeout(ctx, 2*time.Second); err != nil {
					emitEvent(b.events, fmt.Sprintf("QUIC auto-migration attempt failed (will retry when link recovers): %v", err))
				} else {
					needMigrate = false
				}
			}
		}
	}
}

// MigrationCount returns the number of successful zero-teardown path migrations completed on this bundle.
func (b *Bundle) MigrationCount() int64 {
	if b == nil {
		return 0
	}
	return b.migrationCount.Load()
}

// Migrate performs zero-teardown QUIC Connection Migration by binding a fresh local UDP socket
// and calling quic.Conn.AddPath -> Probe -> Switch on the active connection.
func (b *Bundle) Migrate(ctx context.Context) error {
	return b.migrateWithProbeTimeout(ctx, 5*time.Second)
}

func (b *Bundle) migrateWithProbeTimeout(ctx context.Context, probeTimeout time.Duration) error {
	if b == nil || b.conn == nil {
		return errors.New("no active QUIC connection to migrate")
	}
	if probeTimeout <= 0 {
		probeTimeout = 5 * time.Second
	}
	b.migrateMu.Lock()
	defer b.migrateMu.Unlock()

	b.extraMu.Lock()
	if b.closed {
		b.extraMu.Unlock()
		return net.ErrClosed
	}
	oldAddr := b.localAddr
	if oldAddr == "" {
		oldAddr = b.conn.LocalAddr().String()
	}
	b.extraMu.Unlock()

	newUDP, _, err := listenUDPAuto()
	if err != nil {
		return fmt.Errorf("open migration UDP socket: %w", err)
	}
	setUDPBufferSizes(newUDP)
	newPkt := WrapPacketConnWithConfig(newUDP, b.cfg.simConfig())
	newTr := &quic.Transport{Conn: newPkt}

	path, err := b.conn.AddPath(newTr)
	if err != nil {
		_ = newTr.Close()
		_ = newPkt.Close()
		return fmt.Errorf("QUIC AddPath: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := path.Probe(probeCtx); err != nil {
		_ = path.Close()
		_ = newTr.Close()
		_ = newPkt.Close()
		return fmt.Errorf("QUIC path Probe: %w", err)
	}
	if err := path.Switch(); err != nil {
		_ = path.Close()
		_ = newTr.Close()
		_ = newPkt.Close()
		return fmt.Errorf("QUIC path Switch: %w", err)
	}

	newAddr := newUDP.LocalAddr().String()
	var retired []io.Closer
	b.extraMu.Lock()
	if b.closed {
		b.extraMu.Unlock()
		_ = path.Close()
		_ = newTr.Close()
		_ = newPkt.Close()
		return net.ErrClosed
	}
	// Never retire b.tr/b.pktConn (the primary transport owns b.conn in quic-go).
	// Only retire a previous secondary path/transport added by an earlier Migrate() call.
	if b.activePath != nil {
		retired = append(retired, b.activePath)
	}
	if b.activeTr != nil {
		retired = append(retired, b.activeTr)
	}
	if b.activePkt != nil {
		retired = append(retired, b.activePkt)
	}
	b.activePath = path
	b.activeTr = newTr
	b.activePkt = newPkt
	b.localAddr = newAddr
	b.extraClosers = append(b.extraClosers, retired...)
	stopCtx := b.stopCtx
	b.extraMu.Unlock()

	// Retire previous path/transport after a short drain window so repeated migrations
	// do not leak sockets while still letting in-flight ACKs finish cleanly.
	if len(retired) > 0 && stopCtx != nil {
		go func(closers []io.Closer) {
			t := time.NewTimer(2 * time.Second)
			defer t.Stop()
			select {
			case <-stopCtx.Done():
				return
			case <-t.C:
			}
			b.extraMu.Lock()
			if b.closed {
				b.extraMu.Unlock()
				return
			}
			remSet := make(map[io.Closer]struct{}, len(closers))
			for _, cl := range closers {
				remSet[cl] = struct{}{}
			}
			kept := b.extraClosers[:0]
			for _, cl := range b.extraClosers {
				if _, ok := remSet[cl]; !ok {
					kept = append(kept, cl)
				}
			}
			b.extraClosers = kept
			b.extraMu.Unlock()
			for _, cl := range closers {
				if cl != nil {
					_ = cl.Close()
				}
			}
		}(retired)
	}

	b.migrated.Store(true)
	count := b.migrationCount.Add(1)
	emitEvent(b.events, fmt.Sprintf("QUIC Connection Migration succeeded without teardown (#%d): %s -> %s", count, oldAddr, newAddr))
	return nil
}

// ToTailcatBundle exposes the QUIC streams and stats in tailcattransport's BundleStats shape.
func (b *Bundle) Connections() []net.Conn {
	if b == nil {
		return nil
	}
	return b.connections
}

// ControlConn returns the dedicated QUIC control stream carried inside this bundle.
func (b *Bundle) ControlConn() net.Conn {
	if b == nil {
		return nil
	}
	return b.controlConn
}

// Stats returns connection statistics mapped to tailcattransport.BundleStats and emits QUIC telemetry.
func (b *Bundle) Stats() BundleStats {
	if b == nil {
		return BundleStats{}
	}
	stats := BundleStats{
		Path:          b.pathLabel,
		StreamCount:   b.streamCount,
		SetupDuration: b.setupDur,
	}
	if b.conn != nil {
		cs := b.conn.ConnectionStats()
		st := b.conn.ConnectionState()
		stats.BytesSent = int64(cs.BytesSent)
		stats.BytesReceived = int64(cs.BytesReceived)
		emitEvent(b.events, fmt.Sprintf(
			"QUIC stats: rtt_smooth=%s rtt_min=%s cwnd=%d pkts_sent=%d pkts_lost=%d bytes_sent=%d bytes_recv=%d 0rtt=%v migrated=%v migrations=%d",
			cs.SmoothedRTT.Round(time.Microsecond),
			cs.MinRTT.Round(time.Microsecond),
			cs.CongestionWindow,
			cs.PacketsSent,
			cs.PacketsLost,
			cs.BytesSent,
			cs.BytesReceived,
			st.Used0RTT,
			b.migrated.Load(),
			b.migrationCount.Load(),
		))
	}
	return stats
}

// Close tears down all streams, the QUIC connection, and the underlying UDP transport.
func (b *Bundle) Close() error {
	if b == nil {
		return nil
	}
	b.closeOnce.Do(func() {
		if b.stopCancel != nil {
			b.stopCancel()
		}
		if b.controlConn != nil {
			_ = b.controlConn.Close()
		}
		for _, c := range b.connections {
			if c != nil {
				_ = c.Close()
			}
		}
		// Allow final control messages (e.g. TypeFinished) to flush and retransmit under
		// WAN delay/loss before sending QUIC CONNECTION_CLOSE, which drops unacked frames.
		if b.conn != nil && b.controlConn != nil && b.conn.Context().Err() == nil {
			rtt := b.conn.ConnectionStats().SmoothedRTT
			var drain time.Duration
			if b.isServer {
				drain = min(max(10*rtt, 500*time.Millisecond), 3*time.Second)
			} else {
				drain = min(max(2*rtt, 50*time.Millisecond), 250*time.Millisecond)
			}
			t := time.NewTimer(drain)
			select {
			case <-b.conn.Context().Done():
			case <-t.C:
			}
			t.Stop()
		}
		if b.conn != nil {
			b.closeErr = b.conn.CloseWithError(0, "transfer complete")
		}
		b.extraMu.Lock()
		b.closed = true
		activePath := b.activePath
		activeTr := b.activeTr
		activePkt := b.activePkt
		tr := b.tr
		pktConn := b.pktConn
		extras := b.extraClosers
		b.activePath = nil
		b.activeTr = nil
		b.activePkt = nil
		b.tr = nil
		b.pktConn = nil
		b.extraClosers = nil
		b.extraMu.Unlock()

		if activePath != nil {
			_ = activePath.Close()
		}
		if activeTr != nil {
			_ = activeTr.Close()
		}
		if activePkt != nil {
			_ = activePkt.Close()
		}
		if tr != nil {
			_ = tr.Close()
		}
		if pktConn != nil {
			_ = pktConn.Close()
		}
		for _, cl := range extras {
			if cl != nil {
				_ = cl.Close()
			}
		}
	})
	return b.closeErr
}
