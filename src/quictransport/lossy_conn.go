package quictransport

import (
	"container/heap"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// SimConfig parameterizes realistic WAN impairment injection on a net.PacketConn.
type SimConfig struct {
	Loss            float64       // Steady-state packet loss ratio [0.0, 0.9]
	BurstLoss       float64       // Gilbert-Elliott conditional probability of staying in burst loss [0.0, 0.95]
	Delay           time.Duration // Total RTT delay (applied as Delay/2 one-way per direction)
	Jitter          time.Duration // Uniform random jitter (+/- Jitter/2 per direction)
	RateBytesPerSec int64         // Optional link bandwidth cap in bytes/sec (0 = unlimited)
}

func (s SimConfig) active() bool {
	return s.Loss > 0 || s.Delay > 0 || s.Jitter > 0 || s.RateBytesPerSec > 0
}

func (s SimConfig) needsScheduler() bool {
	return s.Delay > 0 || s.Jitter > 0 || s.RateBytesPerSec > 0
}

type delayedPacket struct {
	payload   []byte
	addr      net.Addr
	deliverAt time.Time
	seq       uint64
}

type packetHeap []delayedPacket

func (h packetHeap) Len() int { return len(h) }
func (h packetHeap) Less(i, j int) bool {
	if h[i].deliverAt.Equal(h[j].deliverAt) {
		return h[i].seq < h[j].seq
	}
	return h[i].deliverAt.Before(h[j].deliverAt)
}
func (h packetHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *packetHeap) Push(x any)   { *h = append(*h, x.(delayedPacket)) }
func (h *packetHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = delayedPacket{}
	*h = old[:n-1]
	return item
}

const (
	maxSimQueuePackets = 16384
	maxRateBacklog     = 500 * time.Millisecond
)

// LossyPacketConn wraps a net.PacketConn with optional packet loss (Bernoulli or
// Gilbert-Elliott burst model), BDP-preserving RTT delay + jitter, and link bandwidth shaping
// using a zero-spin min-heap timer scheduler.
type LossyPacketConn struct {
	net.PacketConn
	sim     SimConfig
	dropped atomic.Int64
	delayed atomic.Int64

	rngMu   sync.Mutex
	rng     *rand.Rand
	inBurst bool

	queueMu    sync.Mutex
	queue      packetHeap
	seq        uint64
	nextSendAt time.Time
	wakeCh     chan struct{}
	done       chan struct{}
	closed     bool
	once       sync.Once
}

// WrapPacketConn returns raw directly if no simulation parameters are active,
// otherwise wraps it in a LossyPacketConn.
func WrapPacketConn(raw net.PacketConn, loss float64, delay time.Duration) net.PacketConn {
	return WrapPacketConnWithConfig(raw, SimConfig{Loss: loss, Delay: delay})
}

// WrapPacketConnWithConfig returns raw directly if sim has no active impairments,
// otherwise wraps it in a LossyPacketConn configured with sim.
func WrapPacketConnWithConfig(raw net.PacketConn, sim SimConfig) net.PacketConn {
	if raw == nil || !sim.active() {
		return raw
	}
	if sim.Loss < 0 {
		sim.Loss = 0
	}
	if sim.Loss > 0.9 {
		sim.Loss = 0.9
	}
	if sim.BurstLoss < 0 {
		sim.BurstLoss = 0
	}
	if sim.BurstLoss > 0.95 {
		sim.BurstLoss = 0.95
	}
	if sim.Delay < 0 {
		sim.Delay = 0
	}
	if sim.Jitter < 0 {
		sim.Jitter = 0
	}
	if sim.RateBytesPerSec < 0 {
		sim.RateBytesPerSec = 0
	}

	lc := &LossyPacketConn{
		PacketConn: raw,
		sim:        sim,
		rng:        rand.New(rand.NewPCG(uint64(time.Now().UnixNano()), 0x9e3779b97f4a7c15)),
	}
	if sim.needsScheduler() {
		lc.wakeCh = make(chan struct{}, 1)
		lc.done = make(chan struct{})
		heap.Init(&lc.queue)
		go lc.dispatchLoop()
	}
	return lc
}

func (c *LossyPacketConn) shouldDrop() bool {
	if c.sim.Loss <= 0 {
		return false
	}
	c.rngMu.Lock()
	defer c.rngMu.Unlock()
	v := c.rng.Float64()
	if c.sim.BurstLoss <= 0 {
		return v < c.sim.Loss
	}
	// 2-state Gilbert-Elliott Markov chain with stationary drop probability == sim.Loss:
	// P(BAD->BAD) = BurstLoss, P(BAD->GOOD) = 1 - BurstLoss,
	// P(GOOD->BAD) = Loss * (1 - BurstLoss) / (1 - Loss).
	stayBad := c.sim.BurstLoss
	leaveBad := 1.0 - stayBad
	denom := 1.0 - c.sim.Loss
	if denom < 1e-6 {
		denom = 1e-6
	}
	enterBad := c.sim.Loss * leaveBad / denom
	if enterBad > 1.0 {
		enterBad = 1.0
	}
	if c.inBurst {
		if v >= stayBad {
			c.inBurst = false
		}
	} else {
		if v < enterBad {
			c.inBurst = true
		}
	}
	return c.inBurst
}

func (c *LossyPacketConn) computeOneWayDelay() time.Duration {
	oneWay := c.sim.Delay / 2
	if c.sim.Jitter > 0 {
		c.rngMu.Lock()
		u := c.rng.Float64() // [0, 1)
		c.rngMu.Unlock()
		offset := time.Duration((u - 0.5) * float64(c.sim.Jitter))
		oneWay += offset
		if oneWay < 0 {
			oneWay = 0
		}
	}
	return oneWay
}

func (c *LossyPacketConn) dispatchLoop() {
	acquireHighResTimer()
	defer releaseHighResTimer()

	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for {
		var due []delayedPacket
		var nextWait time.Duration
		hasNext := false

		now := time.Now()
		c.queueMu.Lock()
		for len(c.queue) > 0 && !c.queue[0].deliverAt.After(now) {
			due = append(due, heap.Pop(&c.queue).(delayedPacket))
		}
		if len(c.queue) > 0 {
			nextWait = time.Until(c.queue[0].deliverAt)
			if nextWait < 0 {
				nextWait = 0
			}
			hasNext = true
		}
		c.queueMu.Unlock()

		for _, pkt := range due {
			_, _ = c.PacketConn.WriteTo(pkt.payload, pkt.addr)
		}

		if hasNext {
			timer.Reset(nextWait)
			select {
			case <-c.done:
				return
			case <-c.wakeCh:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
			}
		} else {
			select {
			case <-c.done:
				return
			case <-c.wakeCh:
			}
		}
	}
}

func (c *LossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.shouldDrop() {
		c.dropped.Add(1)
		return len(p), nil
	}
	if !c.sim.needsScheduler() {
		return c.PacketConn.WriteTo(p, addr)
	}

	now := time.Now()
	oneWay := c.computeOneWayDelay()

	c.queueMu.Lock()
	if c.closed {
		c.queueMu.Unlock()
		return 0, net.ErrClosed
	}

	sendBase := now
	if c.sim.RateBytesPerSec > 0 {
		if c.nextSendAt.After(now) {
			if c.nextSendAt.Sub(now) > maxRateBacklog {
				c.queueMu.Unlock()
				c.dropped.Add(1)
				return len(p), nil
			}
			sendBase = c.nextSendAt
		}
		serNs := (int64(len(p)) * int64(time.Second)) / c.sim.RateBytesPerSec
		if serNs < 1 {
			serNs = 1
		}
		c.nextSendAt = sendBase.Add(time.Duration(serNs))
	}

	if len(c.queue) >= maxSimQueuePackets {
		c.queueMu.Unlock()
		c.dropped.Add(1)
		return len(p), nil
	}

	deliverAt := sendBase.Add(oneWay)
	cp := make([]byte, len(p))
	copy(cp, p)
	c.seq++
	earliestChanged := len(c.queue) == 0 || deliverAt.Before(c.queue[0].deliverAt)
	heap.Push(&c.queue, delayedPacket{
		payload:   cp,
		addr:      addr,
		deliverAt: deliverAt,
		seq:       c.seq,
	})
	c.queueMu.Unlock()

	c.delayed.Add(1)
	if earliestChanged {
		select {
		case c.wakeCh <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

// ReadFrom forwards incoming packets directly without dropping a second time.
// Both peers wrap their sockets in LossyPacketConn, so applying loss solely on
// WriteTo produces an exact one-way loss rate per direction (avoiding double-drop).
func (c *LossyPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.PacketConn.ReadFrom(p)
}

// Close shuts down the dispatch loop and closes the underlying PacketConn.
func (c *LossyPacketConn) Close() error {
	c.once.Do(func() {
		c.queueMu.Lock()
		c.closed = true
		c.queue = nil
		c.queueMu.Unlock()
		if c.done != nil {
			close(c.done)
		}
	})
	return c.PacketConn.Close()
}

// SetReadBuffer forwards UDP buffer sizing through the wrapper so quic-go enables large buffers.
func (c *LossyPacketConn) SetReadBuffer(bytes int) error {
	if u, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return u.SetReadBuffer(bytes)
	}
	return nil
}

// SetWriteBuffer forwards UDP buffer sizing through the wrapper.
func (c *LossyPacketConn) SetWriteBuffer(bytes int) error {
	if u, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return u.SetWriteBuffer(bytes)
	}
	return nil
}

// SyscallConn forwards raw socket access if supported by the underlying PacketConn.
func (c *LossyPacketConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := c.PacketConn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, syscall.EINVAL
}

// DroppedPackets returns the number of simulated dropped packets.
func (c *LossyPacketConn) DroppedPackets() int64 {
	return c.dropped.Load()
}
