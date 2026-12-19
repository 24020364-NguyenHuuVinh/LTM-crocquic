package quictransport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const sessionCacheMaxAge = 7 * 24 * time.Hour

// persistentSessionCache wraps an LRU ClientSessionCache with optional encrypted
// on-disk persistence (AES-256-GCM keyed by TicketSecret) so QUIC 0-RTT works
// both in-process and across Cold Resume restarts using the same shared code.
type persistentSessionCache struct {
	mem       tls.ClientSessionCache
	dir       string
	secret    []byte
	mu        sync.Mutex
	pruneOnce sync.Once
}

func newPersistentSessionCache(dir string, secret []byte) *persistentSessionCache {
	return &persistentSessionCache{
		mem:    tls.NewLRUClientSessionCache(32),
		dir:    dir,
		secret: append([]byte(nil), secret...),
	}
}

func (c *persistentSessionCache) filePath(sessionKey string) string {
	sum := sha256.Sum256([]byte(sessionKey))
	return filepath.Join(c.dir, string([]byte(hexEncode(sum[:12])))+".quic0rtt")
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}

func (c *persistentSessionCache) aead() (cipher.AEAD, error) {
	key := sha256.Sum256(append([]byte("croc-quic-cache-aead-v1:"), c.secret...))
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func (c *persistentSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	if cs, ok := c.mem.Get(sessionKey); ok && cs != nil {
		return cs, true
	}
	if c.dir == "" || len(c.secret) == 0 {
		return nil, false
	}
	c.mu.Lock()
	path := c.filePath(sessionKey)
	if info, statErr := os.Stat(path); statErr == nil && time.Since(info.ModTime()) > sessionCacheMaxAge {
		_ = os.Remove(path)
		c.mu.Unlock()
		return nil, false
	}
	enc, err := os.ReadFile(path)
	c.mu.Unlock()
	if err != nil {
		return nil, false
	}
	aead, err := c.aead()
	if err != nil || len(enc) < aead.NonceSize()+4 {
		return nil, false
	}
	nonce, ct := enc[:aead.NonceSize()], enc[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ct, []byte(sessionKey))
	if err != nil || len(plain) < 4 {
		return nil, false
	}
	tLen := int(binary.BigEndian.Uint32(plain[:4]))
	if tLen <= 0 || 4+tLen > len(plain) {
		return nil, false
	}
	ticket := plain[4 : 4+tLen]
	stateBytes := plain[4+tLen:]
	state, err := tls.ParseSessionState(stateBytes)
	if err != nil {
		return nil, false
	}
	cs, err := tls.NewResumptionState(ticket, state)
	if err != nil {
		return nil, false
	}
	c.mem.Put(sessionKey, cs)
	return cs, true
}

func (c *persistentSessionCache) pruneExpiredLocked() {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-sessionCacheMaxAge)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".quic0rtt") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(c.dir, entry.Name()))
		}
	}
}

func writeFileAtomic(dir, targetPath string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".quic0rtt-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, perm)
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (c *persistentSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.mem.Put(sessionKey, cs)
	if cs == nil || c.dir == "" || len(c.secret) == 0 {
		return
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil || len(ticket) == 0 {
		return
	}
	stateBytes, err := state.Bytes()
	if err != nil {
		return
	}
	aead, err := c.aead()
	if err != nil {
		return
	}
	plain := make([]byte, 4+len(ticket)+len(stateBytes))
	binary.BigEndian.PutUint32(plain[:4], uint32(len(ticket)))
	copy(plain[4:], ticket)
	copy(plain[4+len(ticket):], stateBytes)

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return
	}
	ct := aead.Seal(nonce, nonce, plain, []byte(sessionKey))

	c.mu.Lock()
	defer c.mu.Unlock()
	_ = writeFileAtomic(c.dir, c.filePath(sessionKey), ct, 0o600)
	c.pruneOnce.Do(func() {
		c.pruneExpiredLocked()
	})
}
