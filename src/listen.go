package main

import (
	"errors"
	"net"
	"sync"
	"time"
)

// switchListener 支持在运行期间切换监听方式：飞牛模式下默认只监听 IPv4（tcp4 0.0.0.0），
// 不监听任何 IPv6；用户在设置中显式开启「允许公网 IPv6 访问」后再切换为双栈监听（IPv4 + IPv6），
// 关闭时切回纯 IPv4，无需重启应用。
type switchListener struct {
	mu      sync.Mutex
	ln      net.Listener
	network string
	addr    string
	closed  bool
}

func newSwitchListener(network, addr string) (*switchListener, error) {
	ln, err := net.Listen(network, addr)
	if err != nil {
		return nil, err
	}
	return &switchListener{ln: ln, network: network, addr: addr}, nil
}

func (s *switchListener) Accept() (net.Conn, error) {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, net.ErrClosed
		}
		ln := s.ln
		s.mu.Unlock()
		if ln == nil {
			// 正在切换监听方式，短暂等待新 listener 就绪
			time.Sleep(20 * time.Millisecond)
			continue
		}
		c, err := ln.Accept()
		if err == nil {
			return c, nil
		}
		if errors.Is(err, net.ErrClosed) {
			// 旧 listener 被 Swap 关闭：重新读取当前 listener，不向 http.Server 返回错误
			continue
		}
		return nil, err
	}
}

// Swap 关闭当前 listener 并按新的网络/地址监听；失败时尽量恢复原监听，避免服务不可用。
func (s *switchListener) Swap(network, addr string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.ln != nil && s.network == network && s.addr == addr {
		s.mu.Unlock()
		return nil
	}
	old := s.ln
	oldNetwork, oldAddr := s.network, s.addr
	s.ln = nil
	s.network = ""
	s.addr = ""
	s.mu.Unlock()

	if old != nil {
		_ = old.Close()
	}
	ln, err := net.Listen(network, addr)
	if err != nil {
		if oldAddr != "" {
			if rl, rerr := net.Listen(oldNetwork, oldAddr); rerr == nil {
				s.mu.Lock()
				s.ln = rl
				s.network = oldNetwork
				s.addr = oldAddr
				s.mu.Unlock()
			}
		}
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	s.ln = ln
	s.network = network
	s.addr = addr
	s.mu.Unlock()
	return nil
}

func (s *switchListener) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	s.ln = nil
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *switchListener) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return s.ln.Addr()
	}
	return &net.TCPAddr{}
}
