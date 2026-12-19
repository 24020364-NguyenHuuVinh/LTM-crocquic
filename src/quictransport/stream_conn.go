package quictransport

import (
	"net"
	"strings"
	"sync"

	"github.com/quic-go/quic-go"
)

// streamConn adapts a *quic.Stream and its parent *quic.Conn into a standard net.Conn
// so croc's comm.Comm and chunk workers can drive QUIC streams identically to TCP sockets.
type streamConn struct {
	*quic.Stream
	conn      *quic.Conn
	closeOnce sync.Once
	closeErr  error
}

func wrapStreamConn(stream *quic.Stream, conn *quic.Conn) net.Conn {
	return &streamConn{
		Stream: stream,
		conn:   conn,
	}
}

func (s *streamConn) LocalAddr() net.Addr {
	if s.conn == nil {
		return &net.UDPAddr{}
	}
	return s.conn.LocalAddr()
}

func (s *streamConn) RemoteAddr() net.Addr {
	if s.conn == nil {
		return &net.UDPAddr{}
	}
	return s.conn.RemoteAddr()
}

func (s *streamConn) Close() error {
	s.closeOnce.Do(func() {
		if s.Stream != nil {
			s.Stream.CancelRead(0)
			err := s.Stream.Close()
			if err != nil && strings.Contains(err.Error(), "close called for canceled stream") {
				err = nil
			}
			s.closeErr = err
		}
	})
	return s.closeErr
}
