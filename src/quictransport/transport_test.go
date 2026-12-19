package quictransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestQUICMultiStreamAndOfferValidation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	cfg := Config{StreamCount: 4}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	listener, err := Listen(ctx, key, cfg, func(msg string) { t.Log("[L]", msg) })
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	offer := listener.Offer()
	if err := ValidateOffer(offer, key); err != nil {
		t.Fatalf("ValidateOffer valid key: %v", err)
	}
	if err := ValidateOffer(offer, []byte("wrong-key-1234567890123456789012")); !errors.Is(err, ErrInvalidOffer) {
		t.Fatalf("ValidateOffer wrong key err = %v, want ErrInvalidOffer", err)
	}

	type acceptRes struct {
		bundle *Bundle
		err    error
	}
	acceptCh := make(chan acceptRes, 1)
	go func() {
		b, aErr := listener.Accept(ctx)
		acceptCh <- acceptRes{bundle: b, err: aErr}
	}()

	clientBundle, err := Dial(ctx, offer, key, cfg, func(msg string) { t.Log("[D]", msg) })
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer clientBundle.Close()

	aRes := <-acceptCh
	if aRes.err != nil {
		t.Fatalf("Accept: %v", aRes.err)
	}
	serverBundle := aRes.bundle
	defer serverBundle.Close()

	if len(clientBundle.Connections()) != 4 || len(serverBundle.Connections()) != 4 {
		t.Fatalf("stream counts = (%d,%d), want (4,4)", len(clientBundle.Connections()), len(serverBundle.Connections()))
	}

	var wg sync.WaitGroup
	for i := range 4 {
		payload := make([]byte, 256*1024)
		_, _ = rand.Read(payload)
		wg.Add(1)
		go func(idx int, data []byte) {
			defer wg.Done()
			if _, wErr := serverBundle.Connections()[idx].Write(data); wErr != nil {
				t.Errorf("server write stream %d: %v", idx, wErr)
				return
			}
		}(i, payload)

		got := make([]byte, len(payload))
		if _, rErr := io.ReadFull(clientBundle.Connections()[i], got); rErr != nil {
			t.Fatalf("client read stream %d: %v", i, rErr)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("stream %d payload mismatch", i)
		}
	}
	wg.Wait()
}

func TestQUICHotConnectionMigration(t *testing.T) {
	key := []byte("abcdef0123456789abcdef0123456789")
	cfg := Config{StreamCount: 2}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	listener, err := Listen(ctx, key, cfg, nil)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	acceptCh := make(chan *Bundle, 1)
	go func() {
		b, aErr := listener.Accept(ctx)
		if aErr == nil {
			acceptCh <- b
		}
	}()

	var events []string
	var mu sync.Mutex
	clientBundle, err := Dial(ctx, listener.Offer(), key, cfg, func(msg string) {
		mu.Lock()
		events = append(events, msg)
		mu.Unlock()
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer clientBundle.Close()
	serverBundle := <-acceptCh
	defer serverBundle.Close()

	part1 := bytes.Repeat([]byte("A"), 512*1024)
	part2 := bytes.Repeat([]byte("B"), 512*1024)
	errCh := make(chan error, 1)
	go func() {
		if _, err := serverBundle.Connections()[0].Write(part1); err != nil {
			errCh <- err
			return
		}
		time.Sleep(50 * time.Millisecond)
		if _, err := serverBundle.Connections()[0].Write(part2); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	got1 := make([]byte, len(part1))
	if _, err := io.ReadFull(clientBundle.Connections()[0], got1); err != nil {
		t.Fatalf("read part1: %v", err)
	}
	if err := clientBundle.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	got2 := make([]byte, len(part2))
	if _, err := io.ReadFull(clientBundle.Connections()[0], got2); err != nil {
		t.Fatalf("read part2 after migration: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("server write: %v", wErr)
	}
	if !bytes.Equal(got1, part1) || !bytes.Equal(got2, part2) {
		t.Fatal("data corruption across live migration")
	}
	if !clientBundle.migrated.Load() {
		t.Fatal("expected migrated=true")
	}
}

func TestQUIC0RTTPersistentResumption(t *testing.T) {
	cacheDir := t.TempDir()
	key1 := []byte("session-key-1-0123456789abcdefgh")
	key2 := []byte("session-key-2-hgfedcba9876543210")
	sharedTicket := []byte("shared-code-secret-for-0rtt")
	cfg := Config{
		StreamCount:    2,
		Allow0RTT:      true,
		TicketScope:    "resume-room-001",
		TicketSecret:   sharedTicket,
		TicketCacheDir: cacheDir,
	}

	runOnce := func(key []byte) (client0RTT, server0RTT bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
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
			b, aErr := l.Accept(ctx)
			if aErr == nil {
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

		payload := []byte("0-RTT early stream payload check")
		go func() {
			_, _ = sb.Connections()[0].Write(payload)
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatal("0-RTT payload mismatch")
		}
		// Give NewSessionTicket a brief moment to arrive and flush into TicketCacheDir before closing.
		time.Sleep(50 * time.Millisecond)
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

	c1, s1 := runOnce(key1)
	if c1 || s1 {
		t.Fatalf("expected first connection not to use 0-RTT, got client=%v server=%v", c1, s1)
	}
	c2, s2 := runOnce(key2)
	if !c2 || !s2 {
		t.Fatalf("expected resumed connection across fresh listener & fresh key to use 0-RTT=true, got client=%v server=%v", c2, s2)
	}
}

func TestSTUNParserAndBidirectionalHolePunch(t *testing.T) {
	// Verify deterministic RFC 5389 XOR-MAPPED-ADDRESS parsing.
	var txID [12]byte
	copy(txID[:], []byte("123456789012"))
	pkt := make([]byte, 32)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingResp)
	binary.BigEndian.PutUint16(pkt[2:4], 12)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	binary.BigEndian.PutUint16(pkt[20:22], attrXORMappedAddr)
	binary.BigEndian.PutUint16(pkt[22:24], 8)
	pkt[25] = 0x01
	binary.BigEndian.PutUint16(pkt[26:28], 54321^uint16(stunMagicCookie>>16))
	wantIP := net.IPv4(203, 0, 113, 42).To4()
	binary.BigEndian.PutUint32(pkt[28:32], binary.BigEndian.Uint32(wantIP)^stunMagicCookie)

	parsed, ok := parseSTUNBindingResponse(pkt, txID)
	if !ok || parsed.IP.String() != "203.0.113.42" || parsed.Port != 54321 {
		t.Fatalf("parseSTUNBindingResponse = (%v, %v), want 203.0.113.42:54321", parsed, ok)
	}

	// Verify live STUN (best effort) and PrepareDial + PunchPeers handshake.
	key := []byte("punch-session-key-0123456789abcd")
	cfg := Config{StreamCount: 2, DisableSTUN: false}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	listener, err := Listen(ctx, key, cfg, func(msg string) { t.Log("[L]", msg) })
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	acc := make(chan *Bundle, 1)
	go func() {
		b, aErr := listener.Accept(ctx)
		if aErr == nil {
			acc <- b
		}
	}()

	prep, err := PrepareDial(ctx, listener.Offer(), key, cfg, func(msg string) { t.Log("[D]", msg) })
	if err != nil {
		t.Fatalf("PrepareDial: %v", err)
	}
	if !strings.HasPrefix(prep.StatusMessage(), PunchReadyPrefix) {
		t.Fatalf("StatusMessage = %q, want prefix %q", prep.StatusMessage(), PunchReadyPrefix)
	}
	if err := listener.PunchPeers(prep.StatusMessage()); err != nil {
		t.Fatalf("PunchPeers: %v", err)
	}

	cb, err := prep.Dial(ctx)
	if err != nil {
		t.Fatalf("prep.Dial: %v", err)
	}
	defer cb.Close()
	sb := <-acc
	defer sb.Close()

	msg := []byte("punched-through")
	go func() { _, _ = sb.Connections()[0].Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(cb.Connections()[0], got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("hole-punch payload mismatch")
	}
}

func TestQUICPreparedSocketOverlappedSetup(t *testing.T) {
	key := []byte("prebound-key-0123456789abcdef012")
	cfg := Config{
		StreamCount:  4,
		DisableSTUN:  true,
		TicketSecret: []byte("prebound-ticket-secret"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Pre-warm both sides concurrently (simulating overlap with PAKE).
	preListen, err := PrepareSocket(ctx, cfg, true)
	if err != nil {
		t.Fatalf("PrepareSocket(listener): %v", err)
	}
	defer preListen.Close()

	preDial, err := PrepareSocket(ctx, cfg, false)
	if err != nil {
		t.Fatalf("PrepareSocket(dialer): %v", err)
	}
	defer preDial.Close()

	t0 := time.Now()
	listener, err := ListenPrepared(ctx, key, cfg, nil, preListen)
	if err != nil {
		t.Fatalf("ListenPrepared: %v", err)
	}
	defer listener.Close()

	acc := make(chan *Bundle, 1)
	go func() {
		b, aErr := listener.Accept(ctx)
		if aErr == nil {
			acc <- b
		}
	}()

	prep, err := PrepareDialWithSocket(ctx, listener.Offer(), key, cfg, nil, preDial)
	if err != nil {
		t.Fatalf("PrepareDialWithSocket: %v", err)
	}
	cb, err := prep.Dial(ctx)
	if err != nil {
		t.Fatalf("prep.Dial: %v", err)
	}
	defer cb.Close()
	sb := <-acc
	defer sb.Close()

	elapsed := time.Since(t0)
	t.Logf("Overlapped prebound QUIC setup completed in %s", elapsed.Round(time.Millisecond))
	if elapsed > 2*time.Second {
		t.Fatalf("prebound QUIC setup unexpectedly slow: %s", elapsed)
	}

	// Verify Close on already-consumed PreboundSocket is a safe no-op.
	if err := preListen.Close(); err != nil {
		t.Fatalf("consumed preListen.Close: %v", err)
	}
}

func TestLossyPacketConnNoDoubleDrop(t *testing.T) {
	a, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	// Wrap receiver with 50% loss; sender is clean. ReadFrom must NOT drop any packet!
	lossyRecv := WrapPacketConn(b, 0.5, 0)
	defer lossyRecv.Close()

	const n = 20
	for i := range n {
		if _, err := a.WriteToUDP([]byte{byte(i)}, b.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	_ = lossyRecv.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 16)
	got := 0
	for got < n {
		if _, _, err := lossyRecv.ReadFrom(buf); err != nil {
			break
		}
		got++
	}
	if got != n {
		t.Fatalf("ReadFrom received %d/%d packets; LossyPacketConn must not drop on ReadFrom", got, n)
	}
}
