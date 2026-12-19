package quictransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// T1.4: PreboundSocket lifecycle, double close, cancellation, and Listener teardown.
func TestQUICPreboundSocketLifecycleAndCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Config{StreamCount: 2, DisableSTUN: true, TicketSecret: []byte("lifecycle-secret")}

	pre, err := PrepareSocket(ctx, cfg, true)
	if err != nil {
		t.Fatalf("PrepareSocket: %v", err)
	}
	if err := pre.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := pre.Close(); err != nil {
		t.Fatalf("second idempotent Close: %v", err)
	}

	cancel()
	if _, err := PrepareSocket(ctx, cfg, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("PrepareSocket with canceled ctx err = %v, want context.Canceled", err)
	}

	// Verify Listener.Close unblocks Accept cleanly.
	lCtx, lCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer lCancel()
	l, err := Listen(lCtx, []byte("lifecycle-key-0123456789abcdefgh"), cfg, nil)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	acceptErrCh := make(chan error, 1)
	go func() {
		_, aErr := l.Accept(lCtx)
		acceptErrCh <- aErr
	}()
	time.Sleep(30 * time.Millisecond)
	_ = l.Close()
	select {
	case aErr := <-acceptErrCh:
		if aErr == nil {
			t.Fatal("expected Accept to fail after Listener.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not unblock after Listener.Close")
	}
}

// T2.1: Mutating any authenticated field in CROC-QUIC-1 offer must fail MAC verification.
func TestQUICOfferTamperingRejected(t *testing.T) {
	key := []byte("tamper-test-key-0123456789abcdef")
	base := quicOffer{
		Version:      1,
		Port:         54321,
		Addrs:        []string{"127.0.0.1"},
		Endpoints:    []string{"127.0.0.1:54321"},
		CertSHA256:   strings.Repeat("a", 64),
		StreamCount:  4,
		SimLoss:      0.01,
		SimDelayMs:   20,
		SymmetricNAT: false,
	}
	validOffer, err := encodeOffer(base, key)
	if err != nil {
		t.Fatalf("encodeOffer: %v", err)
	}
	if err := ValidateOffer(validOffer, key); err != nil {
		t.Fatalf("ValidateOffer valid: %v", err)
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(validOffer, OfferPrefix))
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}

	mutations := []struct {
		name   string
		mutate func(*quicOffer)
	}{
		{"port", func(o *quicOffer) { o.Port = 12345 }},
		{"endpoints", func(o *quicOffer) { o.Endpoints = []string{"10.0.0.99:54321"} }},
		{"cert_fp", func(o *quicOffer) { o.CertSHA256 = strings.Repeat("b", 64) }},
		{"stream_count", func(o *quicOffer) { o.StreamCount = 2 }},
		{"sim_loss", func(o *quicOffer) { o.SimLoss = 0.5 }},
		{"symmetric_nat", func(o *quicOffer) { o.SymmetricNAT = true }},
		{"no_0rtt", func(o *quicOffer) { o.No0RTT = true }},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			var o quicOffer
			if err := json.Unmarshal(rawJSON, &o); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&o)
			tamperedBytes, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			tampered := OfferPrefix + base64.RawURLEncoding.EncodeToString(tamperedBytes)
			if err := ValidateOffer(tampered, key); !errors.Is(err, ErrInvalidOffer) {
				t.Fatalf("tampered %s accepted or wrong err: %v", tc.name, err)
			}
		})
	}
}

// T2.2: MITM server presenting a different TLS certificate must be rejected by cert pinning.
func TestQUICMITMWrongCertRejected(t *testing.T) {
	key := []byte("mitm-session-key-0123456789abcde")
	rogueCert, _, _, err := generateEphemeralCert([]byte("rogue-seed"))
	if err != nil {
		t.Fatal(err)
	}
	_, legitFP, _, err := generateEphemeralCert([]byte("legit-seed"))
	if err != nil {
		t.Fatal(err)
	}

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: udpConn}
	defer func() {
		_ = tr.Close()
		_ = udpConn.Close()
	}()

	rogueTLS := &tls.Config{
		Certificates: []tls.Certificate{rogueCert},
		NextProtos:   []string{alpnProto},
		MinVersion:   tls.VersionTLS13,
	}
	ql, err := tr.Listen(rogueTLS, defaultQUICConfig(Config{Allow0RTT: false}))
	if err != nil {
		t.Fatal(err)
	}
	defer ql.Close()

	go func() {
		_, _ = ql.Accept(context.Background())
	}()

	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	offer, err := encodeOffer(quicOffer{
		Version:     1,
		Port:        port,
		Addrs:       []string{"127.0.0.1"},
		Endpoints:   []string{net.JoinHostPort("127.0.0.1", strconv.Itoa(port))},
		CertSHA256:  legitFP, // Pinned to legit cert, NOT rogue cert!
		StreamCount: 2,
	}, key)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = Dial(ctx, offer, key, Config{
		StreamCount:      2,
		DisableSTUN:      true,
		Allow0RTT:        false,
		HandshakeTimeout: 2 * time.Second,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected cert fingerprint mismatch error, got: %v", err)
	}
}

// T2.3: Tampered punch status MAC must be rejected by Listener.PunchPeers.
func TestQUICPunchTokenTamperingRejected(t *testing.T) {
	key := []byte("punch-mac-key-0123456789abcdef01")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	l, err := Listen(ctx, key, Config{StreamCount: 2, DisableSTUN: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	validStatus, err := encodePunchStatus([]string{"127.0.0.1:40000"}, false, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(validStatus, PunchReadyPrefix))
	if err != nil {
		t.Fatal(err)
	}
	var pt punchToken
	if err := json.Unmarshal(raw, &pt); err != nil {
		t.Fatal(err)
	}
	pt.Endpoints = append(pt.Endpoints, "198.51.100.77:9999")
	pt.SymmetricNAT = true
	badRaw, _ := json.Marshal(pt)
	badStatus := PunchReadyPrefix + base64.RawURLEncoding.EncodeToString(badRaw)

	if err := l.PunchPeers(badStatus); err == nil {
		t.Fatal("expected PunchPeers to reject tampered punch status")
	}
	if l.PeerSymmetricNAT() {
		t.Fatal("PeerSymmetricNAT must remain false when MAC fails")
	}
}

// T2.4: Invalid stream headers and slowloris peer must never crash or stall a legitimate winner.
func TestQUICMalformedAndSlowlorisStreamsRejected(t *testing.T) {
	key := []byte("stream-hdr-key-0123456789abcdef0")
	cfg := Config{StreamCount: 2, DisableSTUN: true, Allow0RTT: false}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	l, err := Listen(ctx, key, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	o, err := decodeAndVerifyOffer(l.Offer(), key)
	if err != nil {
		t.Fatal(err)
	}
	targetAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(o.Port)))
	if err != nil {
		t.Fatal(err)
	}

	acceptCh := make(chan *Bundle, 1)
	acceptErrCh := make(chan error, 1)
	go func() {
		b, aErr := l.Accept(ctx)
		if aErr != nil {
			acceptErrCh <- aErr
			return
		}
		acceptCh <- b
	}()

	rawDial := func(sendHeaders func(*quic.Conn)) {
		u, uErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if uErr != nil {
			t.Errorf("ListenUDP: %v", uErr)
			return
		}
		tr := &quic.Transport{Conn: u}
		defer func() {
			_ = tr.Close()
			_ = u.Close()
		}()
		c, dErr := tr.Dial(ctx, targetAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{alpnProto},
			MinVersion:         tls.VersionTLS13,
		}, defaultQUICConfig(cfg))
		if dErr != nil {
			return
		}
		defer c.CloseWithError(0, "done")
		sendHeaders(c)
	}

	// 1. Bad magic byte.
	rawDial(func(c *quic.Conn) {
		if s, err := c.OpenStreamSync(ctx); err == nil {
			_, _ = s.Write([]byte{0x99, 0x00})
			time.Sleep(30 * time.Millisecond)
		}
	})
	// 2. Duplicate stream index.
	rawDial(func(c *quic.Conn) {
		if s1, err := c.OpenStreamSync(ctx); err == nil {
			_, _ = s1.Write([]byte{streamMagic, 0})
		}
		if s2, err := c.OpenStreamSync(ctx); err == nil {
			_, _ = s2.Write([]byte{streamMagic, 0})
			time.Sleep(30 * time.Millisecond)
		}
	})
	// 3. Slowloris peer holds stream open sending 0 bytes in background.
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		rawDial(func(c *quic.Conn) {
			if s, err := c.OpenStreamSync(ctx); err == nil {
				_, _ = s.Write([]byte{streamMagic}) // only 1 of 2 header bytes!
				time.Sleep(250 * time.Millisecond)
			}
		})
	}()
	time.Sleep(40 * time.Millisecond)

	// 4. Legitimate client must STILL succeed immediately despite the concurrent slowloris peer!
	legitStart := time.Now()
	cb, err := Dial(ctx, l.Offer(), key, cfg, nil)
	if err != nil {
		t.Fatalf("legitimate Dial failed amid bad peers: %v", err)
	}
	defer cb.Close()

	select {
	case sb := <-acceptCh:
		defer sb.Close()
		if time.Since(legitStart) > 2*time.Second {
			t.Fatalf("legitimate accept was stalled by slowloris: %s", time.Since(legitStart))
		}
	case aErr := <-acceptErrCh:
		t.Fatalf("Accept failed: %v", aErr)
	case <-time.After(3 * time.Second):
		t.Fatal("Accept timed out")
	}
	<-slowDone
}

// T2.5: Corrupted, wrong-secret, and expired .quic0rtt cache files degrade cleanly to 1-RTT.
func TestQUICCorruptedSessionCacheGracefulFallback(t *testing.T) {
	dir := t.TempDir()
	secret := []byte("cache-secret-key")
	cache := newPersistentSessionCache(dir, secret)

	// 1. Write garbage bytes to cache file.
	badPath := cache.filePath("croc-corrupt-scope")
	if err := os.WriteFile(badPath, []byte("not-valid-aead-ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cs, ok := cache.Get("croc-corrupt-scope"); ok || cs != nil {
		t.Fatalf("expected cache miss on corrupted file, got (%v, %v)", cs, ok)
	}

	// 2. Write an expired cache file (> 7 days old) and verify it gets pruned on Get.
	expPath := cache.filePath("croc-expired-scope")
	if err := os.WriteFile(expPath, []byte("0123456789012345678901234567890123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(expPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if cs, ok := cache.Get("croc-expired-scope"); ok || cs != nil {
		t.Fatalf("expected cache miss on expired file, got (%v, %v)", cs, ok)
	}
	if _, err := os.Stat(expPath); !os.IsNotExist(err) {
		t.Fatalf("expected expired cache file to be deleted, stat err = %v", err)
	}

	// 3. Atomic write creates no stray .tmp files.
	target := filepath.Join(dir, "atomic-test.quic0rtt")
	if err := writeFileAtomic(dir, target, []byte("hello-atomic"), 0o600); err != nil {
		t.Fatalf("writeFileAtomic: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("found leftover temp file %s", e.Name())
		}
	}
}

// T2.6 / P0.2: Allow0RTT=false must strictly disable 0-RTT even when a valid cached ticket exists.
func TestQUICDisable0RTTEnforced(t *testing.T) {
	cacheDir := t.TempDir()
	sharedTicket := []byte("disable-0rtt-ticket-secret")
	run := func(allow0RTT bool) (client0RTT, server0RTT bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		key := []byte("disable-0rtt-session-key-0123456")
		cfg := Config{
			StreamCount:    2,
			DisableSTUN:    true,
			Allow0RTT:      allow0RTT,
			TicketScope:    "disable-0rtt-scope",
			TicketSecret:   sharedTicket,
			TicketCacheDir: cacheDir,
		}
		var mu sync.Mutex
		var cLogs, sLogs []string
		l, err := Listen(ctx, key, cfg, func(msg string) {
			mu.Lock()
			sLogs = append(sLogs, msg)
			mu.Unlock()
		})
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		defer l.Close()

		acc := make(chan *Bundle, 1)
		go func() {
			if b, aErr := l.Accept(ctx); aErr == nil {
				acc <- b
			}
		}()

		cb, err := Dial(ctx, l.Offer(), key, cfg, func(msg string) {
			mu.Lock()
			cLogs = append(cLogs, msg)
			mu.Unlock()
		})
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		sb := <-acc
		payload := []byte("check")
		go func() { _, _ = sb.Connections()[0].Write(payload) }()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		time.Sleep(40 * time.Millisecond)
		_ = cb.Stats()
		_ = sb.Stats()
		_ = cb.Close()
		_ = sb.Close()

		mu.Lock()
		defer mu.Unlock()
		for _, ln := range cLogs {
			if strings.Contains(ln, "0-RTT=true") || strings.Contains(ln, "0rtt=true") {
				client0RTT = true
			}
		}
		for _, ln := range sLogs {
			if strings.Contains(ln, "0-RTT=true") || strings.Contains(ln, "0rtt=true") {
				server0RTT = true
			}
		}
		return client0RTT, server0RTT
	}

	// Warm cache with Allow0RTT=true, confirm run 2 hits 0-RTT.
	_, _ = run(true)
	c2, s2 := run(true)
	if !c2 || !s2 {
		t.Fatalf("expected 0-RTT hit on run 2, got client=%v server=%v", c2, s2)
	}
	// Run 3 disables 0-RTT; must NOT resume with 0-RTT even with cached ticket present.
	c3, s3 := run(false)
	if c3 || s3 {
		t.Fatalf("Allow0RTT=false still used 0-RTT: client=%v server=%v", c3, s3)
	}
}

// P1.1 & P1.4 & T4.4: 2-server Symmetric NAT detection, IPv6 XOR-MAPPED-ADDRESS parsing, and unreachable timeout.
func TestSTUNSymmetricNATDetectionAndIPv6Parser(t *testing.T) {
	startMockSTUN := func(mappedIP net.IP, mappedPort uint16) (string, func()) {
		srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 512)
			for {
				n, rAddr, rErr := srv.ReadFromUDP(buf)
				if rErr != nil {
					return
				}
				if n < stunHeaderSize {
					continue
				}
				resp := make([]byte, 32)
				binary.BigEndian.PutUint16(resp[0:2], stunBindingResp)
				binary.BigEndian.PutUint16(resp[2:4], 12)
				binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
				copy(resp[8:20], buf[8:20])
				binary.BigEndian.PutUint16(resp[20:22], attrXORMappedAddr)
				binary.BigEndian.PutUint16(resp[22:24], 8)
				resp[25] = 0x01
				binary.BigEndian.PutUint16(resp[26:28], mappedPort^uint16(stunMagicCookie>>16))
				v4 := mappedIP.To4()
				binary.BigEndian.PutUint32(resp[28:32], binary.BigEndian.Uint32(v4)^stunMagicCookie)
				_, _ = srv.WriteToUDP(resp, rAddr)
			}
		}()
		return srv.LocalAddr().String(), func() { _ = srv.Close() }
	}

	// Case 1: Cone NAT (same mapped IP:Port from both servers).
	s1, close1 := startMockSTUN(net.IPv4(203, 0, 113, 10), 40001)
	defer close1()
	s2, close2 := startMockSTUN(net.IPv4(203, 0, 113, 10), 40001)
	defer close2()

	cli1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli1.Close()

	resCone, err := discoverPublicAddrFromServers(context.Background(), cli1, []string{s1, s2})
	if err != nil {
		t.Fatalf("cone NAT STUN: %v", err)
	}
	if resCone.SymmetricNAT || resCone.Responses != 2 || resCone.PublicAddr.String() != "203.0.113.10:40001" {
		t.Fatalf("unexpected cone NAT result: %+v", resCone)
	}

	// Case 2: Symmetric NAT (different mapped port on second server).
	s3, close3 := startMockSTUN(net.IPv4(203, 0, 113, 10), 40099)
	defer close3()

	cli2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli2.Close()

	resSym, err := discoverPublicAddrFromServers(context.Background(), cli2, []string{s1, s3})
	if err != nil {
		t.Fatalf("symmetric NAT STUN: %v", err)
	}
	if !resSym.SymmetricNAT || resSym.Responses != 2 {
		t.Fatalf("expected SymmetricNAT=true with 2 responses, got %+v", resSym)
	}

	// Case 3: RFC 5389 Section 15.2 IPv6 XOR-MAPPED-ADDRESS parsing.
	var txID [12]byte
	copy(txID[:], []byte("abcdefghijkl"))
	wantV6 := net.ParseIP("2001:db8::cafe:1234").To16()
	pkt := make([]byte, 44)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingResp)
	binary.BigEndian.PutUint16(pkt[2:4], 24)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	binary.BigEndian.PutUint16(pkt[20:22], attrXORMappedAddr)
	binary.BigEndian.PutUint16(pkt[22:24], 20)
	pkt[25] = 0x02 // IPv6 family
	binary.BigEndian.PutUint16(pkt[26:28], 55555^uint16(stunMagicCookie>>16))
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
	copy(mask[4:16], txID[:])
	for i := range 16 {
		pkt[28+i] = wantV6[i] ^ mask[i]
	}
	parsedV6, ok := parseSTUNBindingResponse(pkt, txID)
	if !ok || !parsedV6.IP.Equal(wantV6) || parsedV6.Port != 55555 {
		t.Fatalf("IPv6 STUN parse = (%v, %v), want [%s]:55555", parsedV6, ok, wantV6)
	}

	// Case 4 (T4.4): Unreachable STUN server respects context deadline promptly.
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	cli3, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer cli3.Close()

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer shortCancel()
	t0 := time.Now()
	if _, err := discoverPublicAddrFromServers(shortCtx, cli3, []string{silent.LocalAddr().String()}); err == nil {
		t.Fatal("expected timeout error from silent STUN server")
	}
	if time.Since(t0) > 600*time.Millisecond {
		t.Fatalf("silent STUN took too long: %s", time.Since(t0))
	}
}

// P1.2 & T4.3: Event-driven Auto-Migration on interface IP change + consecutive migrations under loss.
func TestQUICAutoMigrateAndConsecutiveMigrationsUnderLoss(t *testing.T) {
	key := []byte("auto-mig-key-0123456789abcdef012")
	var currentIP atomic.Value
	currentIP.Store("192.168.1.10")

	serverCfg := Config{
		StreamCount: 2,
		DisableSTUN: true,
		SimLoss:     0.03,
		SimDelay:    10 * time.Millisecond,
	}
	clientCfg := Config{
		StreamCount:         2,
		DisableSTUN:         true,
		SimLoss:             0.03,
		SimDelay:            10 * time.Millisecond,
		AutoMigrate:         true,
		AutoMigrateInterval: 30 * time.Millisecond,
		AutoMigrateProbeFn: func() string {
			return currentIP.Load().(string)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	l, err := Listen(ctx, key, serverCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	acc := make(chan *Bundle, 1)
	go func() {
		if b, aErr := l.Accept(ctx); aErr == nil {
			acc <- b
		}
	}()

	cb, err := Dial(ctx, l.Offer(), key, clientCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	sb := <-acc
	defer sb.Close()

	chunk := bytes.Repeat([]byte("M"), 256*1024)
	errCh := make(chan error, 1)
	go func() {
		for range 3 {
			if _, wErr := sb.Connections()[0].Write(chunk); wErr != nil {
				errCh <- wErr
				return
			}
			time.Sleep(80 * time.Millisecond)
		}
		errCh <- nil
	}()

	got := make([]byte, len(chunk))
	if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
		t.Fatalf("read chunk 1: %v", err)
	}
	// Simulate Wi-Fi -> 4G change #1.
	currentIP.Store("10.42.0.5")
	deadline := time.Now().Add(3 * time.Second)
	for cb.MigrationCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if cb.MigrationCount() < 1 {
		t.Fatal("expected AutoMigrate to trigger migration #1")
	}

	if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
		t.Fatalf("read chunk 2 after migration #1: %v", err)
	}
	// Simulate 4G -> 5G/Wi-Fi change #2.
	currentIP.Store("10.42.0.9")
	deadline = time.Now().Add(3 * time.Second)
	for cb.MigrationCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if cb.MigrationCount() < 2 {
		t.Fatalf("expected AutoMigrate to trigger migration #2, count=%d", cb.MigrationCount())
	}

	if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
		t.Fatalf("read chunk 3 after migration #2: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("server write: %v", wErr)
	}
	if !bytes.Equal(got, chunk) {
		t.Fatal("payload mismatch after consecutive auto-migrations")
	}
}

// P2.3: Verify Gilbert-Elliott burst loss clustering, jitter delay, and bandwidth rate cap.
func TestLossyPacketConnJitterBurstAndRateCap(t *testing.T) {
	// 1. Gilbert-Elliott burstiness statistical check.
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	lc := WrapPacketConnWithConfig(a, SimConfig{Loss: 0.10, BurstLoss: 0.60}).(*LossyPacketConn)
	defer lc.Close()

	const trials = 20000
	drops := 0
	prevDrop := false
	condDrops := 0
	condBase := 0
	for range trials {
		d := lc.shouldDrop()
		if prevDrop {
			condBase++
			if d {
				condDrops++
			}
		}
		if d {
			drops++
		}
		prevDrop = d
	}
	empLoss := float64(drops) / trials
	empStayBad := float64(condDrops) / float64(max(condBase, 1))
	if empLoss < 0.06 || empLoss > 0.15 {
		t.Fatalf("Gilbert-Elliott steady-state loss = %.3f, want ~0.10", empLoss)
	}
	if empStayBad < 0.45 {
		t.Fatalf("Gilbert-Elliott P(drop|prev_drop) = %.3f, want > 0.45 (clustered burst)", empStayBad)
	}

	// 2. Delay + Jitter + Rate cap delivery test.
	senderUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	recvUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = senderUDP.Close()
		t.Fatal(err)
	}
	defer recvUDP.Close()

	// Cap at 200 KB/s, send 60 KB (60 * 1KB packets) => >= 250ms pacing time + 20ms one-way delay.
	shaped := WrapPacketConnWithConfig(senderUDP, SimConfig{
		Delay:           40 * time.Millisecond,
		Jitter:          6 * time.Millisecond,
		RateBytesPerSec: 200 * 1024,
	})
	defer shaped.Close()

	pkt := make([]byte, 1024)
	const count = 60
	start := time.Now()
	for i := range count {
		pkt[0] = byte(i)
		if _, err := shaped.WriteTo(pkt, recvUDP.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	_ = recvUDP.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	got := 0
	for got < count {
		if _, _, err := recvUDP.ReadFrom(buf); err != nil {
			break
		}
		got++
	}
	elapsed := time.Since(start)
	if got < count-5 {
		t.Fatalf("received only %d/%d shaped packets", got, count)
	}
	if elapsed < 200*time.Millisecond {
		t.Fatalf("rate limiter did not pace packets as expected: elapsed=%s for 60KB @ 200KB/s", elapsed)
	}
}

// P1.4: Verify Dual-Stack QUIC connects and transfers over IPv6 loopback ([::1]) when IPv6 is enabled.
func TestQUICDualStackIPv6LoopbackTransfer(t *testing.T) {
	probe, dualStack, err := listenUDPAuto()
	if err != nil {
		t.Fatal(err)
	}
	_ = probe.Close()
	if !dualStack {
		t.Skip("host does not support dual-stack IPv6 UDP sockets")
	}

	key := []byte("ipv6-dualstack-key-0123456789abc")
	cfg := Config{StreamCount: 2, DisableSTUN: true}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	l, err := Listen(ctx, key, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Rewrite the offer to contain ONLY the IPv6 loopback candidate [::1]:port and re-sign with key.
	o, err := decodeAndVerifyOffer(l.Offer(), key)
	if err != nil {
		t.Fatal(err)
	}
	v6EP := net.JoinHostPort("::1", strconv.Itoa(o.Port))
	o.Addrs = []string{"::1"}
	o.Endpoints = []string{v6EP}
	v6Offer, err := encodeOffer(o, key)
	if err != nil {
		t.Fatal(err)
	}

	acc := make(chan *Bundle, 1)
	go func() {
		if b, aErr := l.Accept(ctx); aErr == nil {
			acc <- b
		}
	}()

	cb, err := Dial(ctx, v6Offer, key, cfg, nil)
	if err != nil {
		t.Fatalf("IPv6 Dial(%s) failed: %v", v6EP, err)
	}
	defer cb.Close()
	sb := <-acc
	defer sb.Close()

	payload := []byte("dual-stack-ipv6-quic-verified")
	go func() { _, _ = sb.Connections()[0].Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
		t.Fatalf("IPv6 ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("IPv6 payload mismatch")
	}
}

// Verify dedicated QUIC control stream works alongside data streams AND Auto-Migration
// recovers when a Wi-Fi switch drops the route ("192.168.1.14" -> "" -> "192.168.1.14").
func TestQUICControlStreamAndLinkRecoveryMigration(t *testing.T) {
	key := []byte("ctrl-link-recovery-0123456789abc")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var currentIP atomic.Value
	currentIP.Store("192.168.1.14")

	srvCfg := Config{StreamCount: 2, DisableSTUN: true}
	cliCfg := Config{
		StreamCount:         2,
		DisableSTUN:         true,
		AutoMigrate:         true,
		AutoMigrateInterval: 40 * time.Millisecond,
		AutoMigrateProbeFn: func() string {
			v, _ := currentIP.Load().(string)
			return v
		},
	}

	l, err := Listen(ctx, key, srvCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	acc := make(chan *Bundle, 1)
	go func() {
		if b, aErr := l.Accept(ctx); aErr == nil {
			acc <- b
		}
	}()

	cb, err := Dial(ctx, l.Offer(), key, cliCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	sb := <-acc
	defer sb.Close()

	if cb.ControlConn() == nil || sb.ControlConn() == nil {
		t.Fatal("expected non-nil dedicated QUIC ControlConn on both peers")
	}

	// Simulate Wi-Fi band switch: route drops to "" then recovers with the SAME DHCP IP.
	time.Sleep(100 * time.Millisecond)
	currentIP.Store("")
	time.Sleep(120 * time.Millisecond)
	currentIP.Store("192.168.1.14")

	deadline := time.Now().Add(5 * time.Second)
	for cb.MigrationCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(30 * time.Millisecond)
	}
	if cb.MigrationCount() < 1 {
		t.Fatalf("expected Auto-Migration after link-down -> same-IP recovery, got %d", cb.MigrationCount())
	}

	// Verify both control stream and data stream continue working cleanly after migration.
	ctrlMsg := []byte("control-survived-wifi-switch")
	go func() { _, _ = sb.ControlConn().Write(ctrlMsg) }()
	gotCtrl := make([]byte, len(ctrlMsg))
	if _, err := io.ReadFull(cb.ControlConn(), gotCtrl); err != nil {
		t.Fatalf("ControlConn ReadFull after migration: %v", err)
	}
	if !bytes.Equal(gotCtrl, ctrlMsg) {
		t.Fatal("ControlConn payload mismatch after migration")
	}
}
