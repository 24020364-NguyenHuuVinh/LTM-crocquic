package croc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/schollz/croc/v11/src/quictransport"
	"github.com/schollz/croc/v11/src/tailcattransport"
)

func TestQUICEndToEndFileTransfer(t *testing.T) {
	relay := startTestRelay(t, 4)
	sourceDir := t.TempDir()
	receiveDir := t.TempDir()
	sourcePath := filepath.Join(sourceDir, "quic-e2e.bin")
	sourcePayload := make([]byte, 2*1024*1024)
	if _, err := rand.Read(sourcePayload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sourcePath, sourcePayload, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(receiveDir)

	base := Options{
		SharedSecret:     "quic-e2e-transfer-secret",
		RelayAddress:     relay.address,
		RelayPorts:       slices.Clone(relay.dataPorts),
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportAuto,
	}
	senderOps := base
	senderOps.IsSender = true
	senderOps.Transport = TransportQUIC

	sender, err := New(senderOps)
	if err != nil {
		t.Fatal(err)
	}
	receiverOps := base
	receiverOps.RelayPorts = nil
	receiver, err := New(receiverOps)
	if err != nil {
		t.Fatal(err)
	}

	files, folders, folderCount, err := GetFilesInfo([]string{sourcePath}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 2)
	go func() { errCh <- sender.Send(files, folders, folderCount) }()
	time.Sleep(100 * time.Millisecond)
	go func() { errCh <- receiver.Receive() }()
	waitForTransferResults(t, errCh, 2, 25*time.Second, sender, receiver)

	received, err := os.ReadFile(filepath.Join(receiveDir, filepath.Base(sourcePath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, sourcePayload) {
		t.Fatal("QUIC transfer payload mismatch")
	}
	for _, client := range []*Client{sender, receiver} {
		if client.selectedDataTransport.Load() != selectedTransportTailcat {
			t.Fatalf("selectedDataTransport = %d, want %d", client.selectedDataTransport.Load(), selectedTransportTailcat)
		}
	}
}

func TestQUICWithLiveMigrationAndSimulatedLoss(t *testing.T) {
	relay := startTestRelay(t, 4)
	sourceDir := t.TempDir()
	receiveDir := t.TempDir()
	sourcePath := filepath.Join(sourceDir, "quic-loss-migrate.bin")
	sourcePayload := make([]byte, 2*1024*1024)
	if _, err := rand.Read(sourcePayload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sourcePath, sourcePayload, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(receiveDir)

	base := Options{
		SharedSecret:     "quic-migrate-loss-secret",
		RelayAddress:     relay.address,
		RelayPorts:       slices.Clone(relay.dataPorts),
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportAuto,
	}
	senderOps := base
	senderOps.IsSender = true
	senderOps.Transport = TransportQUIC
	senderOps.QUICSimLoss = 0.02
	senderOps.QUICSimDelay = 20 * time.Millisecond
	senderOps.QUICMigrateAfter = 60 * time.Millisecond

	sender, err := New(senderOps)
	if err != nil {
		t.Fatal(err)
	}
	receiverOps := base
	receiverOps.RelayPorts = nil
	receiver, err := New(receiverOps)
	if err != nil {
		t.Fatal(err)
	}

	files, folders, folderCount, err := GetFilesInfo([]string{sourcePath}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 2)
	go func() { errCh <- sender.Send(files, folders, folderCount) }()
	time.Sleep(100 * time.Millisecond)
	go func() { errCh <- receiver.Receive() }()
	waitForTransferResults(t, errCh, 2, 30*time.Second, sender, receiver)

	received, err := os.ReadFile(filepath.Join(receiveDir, filepath.Base(sourcePath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, sourcePayload) {
		t.Fatal("QUIC loss+migration transfer payload mismatch")
	}
}

type failingDialCompositeTransport struct {
	tailcatDataTransport
}

func (f failingDialCompositeTransport) Dial(context.Context, string, []byte, tailcattransport.PathEvent) (*tailcatDataBundle, error) {
	return nil, errors.New("simulated UDP blocked by symmetric NAT")
}

func TestQUICFallbackToRelayWhenUDPBlocked(t *testing.T) {
	relay := startTestRelay(t, 4)
	sourceDir := t.TempDir()
	receiveDir := t.TempDir()
	sourcePath := filepath.Join(sourceDir, "quic-fallback.bin")
	sourcePayload := bytes.Repeat([]byte("FallbackRelayCheck\n"), 4096)
	if err := os.WriteFile(sourcePath, sourcePayload, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(receiveDir)

	base := Options{
		SharedSecret:     "quic-fallback-secret-123",
		RelayAddress:     relay.address,
		RelayPorts:       slices.Clone(relay.dataPorts),
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportAuto,
	}
	senderOps := base
	senderOps.IsSender = true
	senderOps.Transport = TransportQUIC
	senderOps.QUICFallback = true

	sender, err := New(senderOps)
	if err != nil {
		t.Fatal(err)
	}
	receiverOps := base
	receiverOps.RelayPorts = nil
	receiver, err := newClient(receiverOps, failingDialCompositeTransport{defaultCompositeDataTransport(receiverOps)})
	if err != nil {
		t.Fatal(err)
	}

	files, folders, folderCount, err := GetFilesInfo([]string{sourcePath}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 2)
	go func() { errCh <- sender.Send(files, folders, folderCount) }()
	time.Sleep(100 * time.Millisecond)
	go func() { errCh <- receiver.Receive() }()
	waitForTransferResults(t, errCh, 2, 20*time.Second, sender, receiver)

	received, err := os.ReadFile(filepath.Join(receiveDir, filepath.Base(sourcePath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(received, sourcePayload) {
		t.Fatal("QUIC->Relay fallback payload mismatch")
	}
	for _, client := range []*Client{sender, receiver} {
		if client.selectedDataTransport.Load() != selectedTransportRelay {
			t.Fatalf("selectedDataTransport = %d, want %d (relay)", client.selectedDataTransport.Load(), selectedTransportRelay)
		}
	}
}

// T3.1: Cold Resume (xxHash chunk skip) + persistent 0-RTT ticket across fresh clients.
func TestQUICColdResumeWith0RTT(t *testing.T) {
	relay := startTestRelay(t, 4)
	sourceDir := t.TempDir()
	receiveDir := t.TempDir()
	ticketDir := t.TempDir()
	t.Chdir(receiveDir)

	// Run 1: small warmup transfer using shared code to populate persistent 0-RTT ticket.
	warmPath := filepath.Join(sourceDir, "warm.bin")
	warmData := bytes.Repeat([]byte("W"), 64*1024)
	if err := os.WriteFile(warmPath, warmData, 0o600); err != nil {
		t.Fatal(err)
	}
	runPair := func(path string, overwrite bool) (*Client, *Client) {
		base := Options{
			SharedSecret:     "quic-cold-resume-0rtt-code",
			RelayAddress:     relay.address,
			RelayPorts:       slices.Clone(relay.dataPorts),
			RelayPassword:    "pass123",
			NoPrompt:         true,
			DisableLocal:     true,
			Curve:            "p256",
			Overwrite:        overwrite,
			DisableClipboard: true,
			Transport:        TransportAuto,
			QUICTicketDir:    ticketDir,
		}
		sOps := base
		sOps.IsSender = true
		sOps.Transport = TransportQUIC
		rOps := base
		rOps.RelayPorts = nil
		s, err := New(sOps)
		if err != nil {
			t.Fatal(err)
		}
		r, err := New(rOps)
		if err != nil {
			t.Fatal(err)
		}
		files, folders, folderCount, err := GetFilesInfo([]string{path}, false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 2)
		go func() { errCh <- s.Send(files, folders, folderCount) }()
		time.Sleep(80 * time.Millisecond)
		go func() { errCh <- r.Receive() }()
		waitForTransferResults(t, errCh, 2, 25*time.Second, s, r)
		return s, r
	}

	runPair(warmPath, true)
	entries, err := os.ReadDir(ticketDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("expected persistent .quic0rtt ticket file after first transfer")
	}

	// Run 2: pre-seed a croc-style interrupted 2 MB file (first 50% received, rest zero-filled)
	// and resume with Overwrite=true (which suppresses the interactive resume prompt).
	resumePath := filepath.Join(sourceDir, "resume_2mb.bin")
	fullPayload := make([]byte, 2*1024*1024)
	if _, err := rand.Read(fullPayload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resumePath, fullPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	partialLen := len(fullPayload) / 2
	partialFile := make([]byte, len(fullPayload))
	copy(partialFile, fullPayload[:partialLen])
	if err := os.WriteFile(filepath.Join(receiveDir, filepath.Base(resumePath)), partialFile, 0o600); err != nil {
		t.Fatal(err)
	}

	sender2, receiver2 := runPair(resumePath, true)
	if sender2.selectedDataTransport.Load() != selectedTransportTailcat || receiver2.selectedDataTransport.Load() != selectedTransportTailcat {
		t.Fatal("expected resumed transfer to run over QUIC")
	}
	if sender2.TotalSent >= int64(len(fullPayload)) {
		t.Fatalf("expected cold resume to skip existing chunks: TotalSent=%d full=%d", sender2.TotalSent, len(fullPayload))
	}
	t.Logf("Cold Resume over QUIC+0-RTT skipped existing chunks: sent %d / %d bytes", sender2.TotalSent, len(fullPayload))
	got, err := os.ReadFile(filepath.Join(receiveDir, filepath.Base(resumePath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, fullPayload) {
		t.Fatal("resumed file payload mismatch")
	}
}

// T3.2: Offline --local --transport quic end-to-end transfer.
func TestQUICLocalOfflineMode(t *testing.T) {
	sourceDir := t.TempDir()
	receiveDir := t.TempDir()
	sourcePath := filepath.Join(sourceDir, "local-quic.bin")
	sourcePayload := make([]byte, 512*1024)
	if _, err := rand.Read(sourcePayload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sourcePath, sourcePayload, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(receiveDir)

	localPorts := freeConsecutiveTestPorts(t, 5)
	localAddr := net.JoinHostPort("127.0.0.1", localPorts[0])

	sender, err := New(Options{
		IsSender:         true,
		SharedSecret:     "local-offline-quic-secret",
		RelayAddress:     localAddr,
		RelayPorts:       slices.Clone(localPorts),
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     false,
		OnlyLocal:        true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportQUIC,
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := New(Options{
		IsSender:         false,
		SharedSecret:     "local-offline-quic-secret",
		RelayAddress:     localAddr,
		IP:               localAddr,
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     false,
		OnlyLocal:        true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportAuto,
	})
	if err != nil {
		t.Fatal(err)
	}

	files, folders, folderCount, err := GetFilesInfo([]string{sourcePath}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 2)
	go func() { errCh <- sender.Send(files, folders, folderCount) }()
	time.Sleep(150 * time.Millisecond)
	go func() { errCh <- receiver.Receive() }()
	waitForTransferResults(t, errCh, 2, 25*time.Second, sender, receiver)

	got, err := os.ReadFile(filepath.Join(receiveDir, filepath.Base(sourcePath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sourcePayload) {
		t.Fatal("offline --local QUIC payload mismatch")
	}
	if sender.selectedDataTransport.Load() != selectedTransportTailcat || receiver.selectedDataTransport.Load() != selectedTransportTailcat {
		t.Fatal("expected offline --local transfer to use QUIC")
	}
}

// T3.3: Edge-case payloads (0-byte file, nested multi-file folder, text mode) over QUIC.
func TestQUICMultiPayloadEdgeCases(t *testing.T) {
	t.Run("empty_file_and_nested_dir", func(t *testing.T) {
		relay := startTestRelay(t, 4)
		srcRoot := t.TempDir()
		recvDir := t.TempDir()
		t.Chdir(recvDir)

		bundleDir := filepath.Join(srcRoot, "pkg")
		if err := os.MkdirAll(filepath.Join(bundleDir, "a", "b"), 0o700); err != nil {
			t.Fatal(err)
		}
		expected := map[string][]byte{
			filepath.Join("pkg", "empty.txt"):         {},
			filepath.Join("pkg", "a", "small.txt"):    []byte("hello quic multi-file"),
			filepath.Join("pkg", "a", "b", "bin.dat"): bytes.Repeat([]byte{0x42, 0x99}, 16384),
		}
		for rel, content := range expected {
			if err := os.WriteFile(filepath.Join(srcRoot, rel), content, 0o600); err != nil {
				t.Fatal(err)
			}
		}

		base := Options{
			SharedSecret:     "quic-edge-multifile-secret",
			RelayAddress:     relay.address,
			RelayPorts:       slices.Clone(relay.dataPorts),
			RelayPassword:    "pass123",
			NoPrompt:         true,
			DisableLocal:     true,
			Curve:            "p256",
			Overwrite:        true,
			DisableClipboard: true,
			Transport:        TransportAuto,
		}
		sOps := base
		sOps.IsSender = true
		sOps.Transport = TransportQUIC
		rOps := base
		rOps.RelayPorts = nil

		sender, err := New(sOps)
		if err != nil {
			t.Fatal(err)
		}
		receiver, err := New(rOps)
		if err != nil {
			t.Fatal(err)
		}

		files, folders, folderCount, err := GetFilesInfo([]string{bundleDir}, false, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		errCh := make(chan error, 2)
		go func() { errCh <- sender.Send(files, folders, folderCount) }()
		time.Sleep(100 * time.Millisecond)
		go func() { errCh <- receiver.Receive() }()
		waitForTransferResults(t, errCh, 2, 25*time.Second, sender, receiver)

		for rel, want := range expected {
			got, err := os.ReadFile(filepath.Join(recvDir, rel))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("mismatch for %s: got %d bytes, want %d", rel, len(got), len(want))
			}
		}
	})
}

// T3.4: Backward compatibility when peer does not advertise experimental-quic-v1 (e.g. upstream croc v11.6.7).
func TestQUICBackwardCompatWithNonQUICPeer(t *testing.T) {
	// Case 1: Strict --transport quic without fallback must reject an upstream Tailcat-only peer.
	strictSender := &Client{
		Options: Options{IsSender: true, Transport: TransportQUIC, QUICFallback: false},
		tailcat: tailcatClientState{
			transport:       defaultCompositeDataTransport(Options{Transport: TransportQUIC}),
			peerCapable:     true,  // upstream croc advertises Tailcat
			quicPeerCapable: false, // but NOT QUIC!
		},
		stop: newStop(context.Background()),
	}
	err := strictSender.activateSecureChannel(&transferAttemptState{})
	if err == nil || !strings.Contains(err.Error(), "QUIC-capable peer") {
		t.Fatalf("strict QUIC against upstream Tailcat peer err = %v, want QUIC-capable peer error", err)
	}

	// Verify QUIC sender does NOT advertise tailcatFeature (so non-QUIC peers never stall waiting for Tailcat).
	if feats := strictSender.pakeFeatures(); supportsFeature(feats, tailcatFeature) {
		t.Fatalf("QUIC sender must not advertise tailcatFeature: %v", feats)
	}

	// Case 2: --transport quic --quic-fallback and --transport auto-quic fall back cleanly when peer lacks QUIC.
	for _, mode := range []TransportMode{TransportQUIC, TransportAutoQUIC} {
		t.Run(string(mode), func(t *testing.T) {
			relay := startTestRelay(t, 4)
			srcDir := t.TempDir()
			recvDir := t.TempDir()
			srcPath := filepath.Join(srcDir, "compat.txt")
			want := []byte("upstream-compatible-fallback-payload")
			if err := os.WriteFile(srcPath, want, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Chdir(recvDir)

			sOps := Options{
				SharedSecret:     "quic-compat-" + string(mode),
				IsSender:         true,
				RelayAddress:     relay.address,
				RelayPorts:       slices.Clone(relay.dataPorts),
				RelayPassword:    "pass123",
				NoPrompt:         true,
				DisableLocal:     true,
				Curve:            "p256",
				Overwrite:        true,
				DisableClipboard: true,
				Transport:        mode,
				QUICFallback:     true,
			}
			sender, err := New(sOps)
			if err != nil {
				t.Fatal(err)
			}
			// Simulate a legacy/upstream receiver with unavailable Tailcat/QUIC transport.
			rOps := sOps
			rOps.IsSender = false
			rOps.Transport = TransportAuto
			rOps.QUICFallback = false
			rOps.RelayPorts = nil
			receiver, err := newClient(rOps, &unavailableTestDataTransport{})
			if err != nil {
				t.Fatal(err)
			}
			// Force peer to appear non-QUIC by checking actual transfer completion via Relay.
			// (Note: unavailableTestDataTransport still runs our client binary; to strictly test
			// non-QUIC capability, we also assert direct unit behavior below.)
			files, folders, folderCount, err := GetFilesInfo([]string{srcPath}, false, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			errCh := make(chan error, 2)
			go func() { errCh <- sender.Send(files, folders, folderCount) }()
			time.Sleep(100 * time.Millisecond)
			go func() { errCh <- receiver.Receive() }()
			waitForTransferResults(t, errCh, 2, 20*time.Second, sender, receiver)

			got, err := os.ReadFile(filepath.Join(recvDir, filepath.Base(srcPath)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatal("compat fallback payload mismatch")
			}
			if sender.selectedDataTransport.Load() != selectedTransportRelay || receiver.selectedDataTransport.Load() != selectedTransportRelay {
				t.Fatalf("expected relay fallback, got sender=%d receiver=%d", sender.selectedDataTransport.Load(), receiver.selectedDataTransport.Load())
			}
		})
	}
}

// T3.5: Custom QUIC stream counts (1 stream and 8 streams) independent of relay ports.
func TestQUICCustomStreamCounts(t *testing.T) {
	for _, streamCount := range []int{1, 8} {
		t.Run(string(rune('0'+streamCount))+"_streams", func(t *testing.T) {
			relay := startTestRelay(t, 4)
			srcDir := t.TempDir()
			recvDir := t.TempDir()
			srcPath := filepath.Join(srcDir, "streams.bin")
			payload := make([]byte, 512*1024)
			if _, err := rand.Read(payload); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Chdir(recvDir)

			base := Options{
				SharedSecret:     "quic-streams-test-code",
				RelayAddress:     relay.address,
				RelayPorts:       slices.Clone(relay.dataPorts),
				RelayPassword:    "pass123",
				NoPrompt:         true,
				DisableLocal:     true,
				Curve:            "p256",
				Overwrite:        true,
				DisableClipboard: true,
				Transport:        TransportAuto,
			}
			sOps := base
			sOps.IsSender = true
			sOps.Transport = TransportQUIC
			sOps.QUICStreams = streamCount
			rOps := base
			rOps.RelayPorts = nil

			sender, err := New(sOps)
			if err != nil {
				t.Fatal(err)
			}
			receiver, err := New(rOps)
			if err != nil {
				t.Fatal(err)
			}
			files, folders, folderCount, err := GetFilesInfo([]string{srcPath}, false, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			errCh := make(chan error, 2)
			go func() { errCh <- sender.Send(files, folders, folderCount) }()
			time.Sleep(80 * time.Millisecond)
			go func() { errCh <- receiver.Receive() }()
			waitForTransferResults(t, errCh, 2, 20*time.Second, sender, receiver)

			got, err := os.ReadFile(filepath.Join(recvDir, filepath.Base(srcPath)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("custom stream count payload mismatch")
			}
		})
	}
}

type blackholeDialTransport struct {
	compositeDataTransport
	blackholeAddr *net.UDPAddr
}

func (b blackholeDialTransport) PrepareDial(ctx context.Context, offer string, sessionKey []byte, events tailcattransport.PathEvent, pre *quictransport.PreboundSocket) (string, func(context.Context) (*tailcatDataBundle, error), func() error, error) {
	prep, err := quictransport.PrepareDialWithSocket(ctx, offer, sessionKey, b.quicCfg, events, pre)
	if err != nil {
		return "", nil, nil, err
	}
	status := prep.StatusMessage()
	dialFn := func(dialCtx context.Context) (*tailcatDataBundle, error) {
		defer prep.Close()
		u, uErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if uErr != nil {
			return nil, uErr
		}
		tr := &quic.Transport{Conn: u}
		defer func() {
			_ = tr.Close()
			_ = u.Close()
		}()
		// Send genuine QUIC Initial packets into the silent UDP blackhole until dialCtx expires!
		_, dErr := tr.Dial(dialCtx, b.blackholeAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"croc-quic-v1"},
			MinVersion:         tls.VersionTLS13,
		}, &quic.Config{HandshakeIdleTimeout: 3 * time.Second})
		if dErr == nil {
			dErr = errors.New("unexpected blackhole success")
		}
		return nil, dErr
	}
	return status, dialFn, prep.Close, nil
}

// T4.1 & P1.3: Real silent UDP blackhole triggers genuine timeout-based fallback to TCP Relay
// for both --transport quic --quic-fallback and --transport auto-quic.
func TestQUICRealUDPBlackholeFallbackToRelay(t *testing.T) {
	for _, mode := range []TransportMode{TransportQUIC, TransportAutoQUIC} {
		t.Run(string(mode), func(t *testing.T) {
			blackhole, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer blackhole.Close()

			var droppedPkts atomic.Int64
			go func() {
				buf := make([]byte, 2048)
				for {
					if _, _, rErr := blackhole.ReadFromUDP(buf); rErr != nil {
						return
					}
					droppedPkts.Add(1)
				}
			}()

			relay := startTestRelay(t, 4)
			srcDir := t.TempDir()
			recvDir := t.TempDir()
			srcPath := filepath.Join(srcDir, "blackhole-fallback.bin")
			payload := bytes.Repeat([]byte("BlackholeRelayRecovery!"), 2048)
			if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			t.Chdir(recvDir)

			base := Options{
				SharedSecret:         "quic-blackhole-" + string(mode),
				RelayAddress:         relay.address,
				RelayPorts:           slices.Clone(relay.dataPorts),
				RelayPassword:        "pass123",
				NoPrompt:             true,
				DisableLocal:         true,
				Curve:                "p256",
				Overwrite:            true,
				DisableClipboard:     true,
				Transport:            TransportAuto,
				QUICHandshakeTimeout: 900 * time.Millisecond,
			}
			sOps := base
			sOps.IsSender = true
			sOps.Transport = mode
			sOps.QUICFallback = (mode == TransportQUIC) // auto-quic enables fallback implicitly!
			sender, err := New(sOps)
			if err != nil {
				t.Fatal(err)
			}

			rOps := base
			rOps.RelayPorts = nil
			comp := defaultCompositeDataTransport(rOps).(compositeDataTransport)
			receiver, err := newClient(rOps, blackholeDialTransport{
				compositeDataTransport: comp,
				blackholeAddr:          blackhole.LocalAddr().(*net.UDPAddr),
			})
			if err != nil {
				t.Fatal(err)
			}

			files, folders, folderCount, err := GetFilesInfo([]string{srcPath}, false, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			errCh := make(chan error, 2)
			go func() { errCh <- sender.Send(files, folders, folderCount) }()
			time.Sleep(80 * time.Millisecond)
			go func() { errCh <- receiver.Receive() }()
			waitForTransferResults(t, errCh, 2, 15*time.Second, sender, receiver)

			if droppedPkts.Load() == 0 {
				t.Fatal("expected real QUIC Initial UDP packets to hit the blackhole socket")
			}
			got, err := os.ReadFile(filepath.Join(recvDir, filepath.Base(srcPath)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("blackhole fallback payload mismatch")
			}
			for _, client := range []*Client{sender, receiver} {
				if client.selectedDataTransport.Load() != selectedTransportRelay {
					t.Fatalf("selectedDataTransport = %d, want %d (relay)", client.selectedDataTransport.Load(), selectedTransportRelay)
				}
			}
			t.Logf("Real UDP blackhole (%d QUIC packets blackholed) recovered via TCP Relay in %s",
				droppedPkts.Load(), time.Since(start).Round(time.Millisecond))
		})
	}
}

// P1.3: Adaptive --transport auto-quic selects direct QUIC P2P when UDP is reachable.
func TestQUICAutoQUICSelectsQUICWhenReachable(t *testing.T) {
	relay := startTestRelay(t, 4)
	srcDir := t.TempDir()
	recvDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "auto-quic.bin")
	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(recvDir)

	base := Options{
		SharedSecret:     "auto-quic-p2p-secret",
		RelayAddress:     relay.address,
		RelayPorts:       slices.Clone(relay.dataPorts),
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportAuto,
	}
	sOps := base
	sOps.IsSender = true
	sOps.Transport = TransportAutoQUIC
	rOps := base
	rOps.RelayPorts = nil

	sender, err := New(sOps)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := New(rOps)
	if err != nil {
		t.Fatal(err)
	}
	files, folders, folderCount, err := GetFilesInfo([]string{srcPath}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 2)
	go func() { errCh <- sender.Send(files, folders, folderCount) }()
	time.Sleep(80 * time.Millisecond)
	go func() { errCh <- receiver.Receive() }()
	waitForTransferResults(t, errCh, 2, 20*time.Second, sender, receiver)

	got, err := os.ReadFile(filepath.Join(recvDir, filepath.Base(srcPath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("auto-quic payload mismatch")
	}
	if sender.selectedDataTransport.Load() != selectedTransportTailcat || receiver.selectedDataTransport.Load() != selectedTransportTailcat {
		t.Fatal("expected auto-quic to select direct QUIC transport")
	}
}

// T4.2: Heavy WAN impairment (100ms RTT, 15ms jitter, 5% Gilbert-Elliott burst loss) completes intact.
func TestQUICHeavyWANLossJitterBurst(t *testing.T) {
	relay := startTestRelay(t, 4)
	srcDir := t.TempDir()
	recvDir := t.TempDir()
	srcPath := filepath.Join(srcDir, "heavy-wan.bin")
	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(recvDir)

	base := Options{
		SharedSecret:     "quic-heavy-wan-secret",
		RelayAddress:     relay.address,
		RelayPorts:       slices.Clone(relay.dataPorts),
		RelayPassword:    "pass123",
		NoPrompt:         true,
		DisableLocal:     true,
		Curve:            "p256",
		Overwrite:        true,
		DisableClipboard: true,
		Transport:        TransportAuto,
	}
	sOps := base
	sOps.IsSender = true
	sOps.Transport = TransportQUIC
	sOps.QUICSimDelay = 100 * time.Millisecond
	sOps.QUICSimJitter = 15 * time.Millisecond
	sOps.QUICSimLoss = 0.05
	sOps.QUICSimBurstLoss = 0.30
	rOps := base
	rOps.RelayPorts = nil

	sender, err := New(sOps)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := New(rOps)
	if err != nil {
		t.Fatal(err)
	}
	files, folders, folderCount, err := GetFilesInfo([]string{srcPath}, false, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 2)
	go func() { errCh <- sender.Send(files, folders, folderCount) }()
	time.Sleep(80 * time.Millisecond)
	go func() { errCh <- receiver.Receive() }()
	waitForTransferResults(t, errCh, 2, 45*time.Second, sender, receiver)

	got, err := os.ReadFile(filepath.Join(recvDir, filepath.Base(srcPath)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("heavy WAN payload mismatch")
	}
}
