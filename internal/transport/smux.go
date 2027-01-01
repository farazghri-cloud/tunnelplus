package transport

import (
	"context"
	"net"
	"time"

	"github.com/xtaci/smux"
)

func defaultSmuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveDisabled = false
	cfg.KeepAliveInterval = 15 * time.Second
	cfg.KeepAliveTimeout = 45 * time.Second
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 2 * 1024 * 1024
	return cfg
}

// smuxSession wraps *smux.Session to satisfy MuxSession.
type smuxSession struct {
	sess     *smux.Session
	fastOpen bool
}

func (s *smuxSession) SupportsFastOpen() bool { return s.fastOpen }

func (s *smuxSession) OpenStream(_ context.Context) (net.Conn, error) {
	return s.sess.OpenStream()
}

func (s *smuxSession) AcceptStream(ctx context.Context) (net.Conn, error) {
	type res struct {
		conn net.Conn
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		st, err := s.sess.AcceptStream()
		ch <- res{conn: st, err: err}
	}()
	select {
	case <-ctx.Done():
		_ = s.sess.Close()
		return nil, ctx.Err()
	case r := <-ch:
		return r.conn, r.err
	}
}

func (s *smuxSession) Done() <-chan struct{} { return s.sess.CloseChan() }
func (s *smuxSession) IsClosed() bool        { return s.sess.IsClosed() }
func (s *smuxSession) Close() error          { return s.sess.Close() }
func (s *smuxSession) RemoteAddr() net.Addr  { return s.sess.RemoteAddr() }
