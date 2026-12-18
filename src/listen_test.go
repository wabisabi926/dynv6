package main

import (
	"net"
	"strconv"
	"testing"
	"time"
)

// 飞牛模式默认只监听 IPv4 通配（tcp4 0.0.0.0），不监听 IPv6；
// 只有显式开启 expose_ipv6 才切换为双栈监听（IPv4 + IPv6）。
func TestListenSpecDefaultIPv4OnlyAndExposeIPv6(t *testing.T) {
	t.Setenv("DYNV6_LISTEN", "")
	t.Setenv("DYNV6_DEV_PORT", "")
	t.Setenv("DYNV6_DOCKER", "")
	t.Setenv("DYNV6_PORT", "")
	t.Setenv("TRIM_APPDEST", t.TempDir())
	p := detectPaths()
	a := &App{paths: p}
	network, addr := a.listenSpec()
	if network != "tcp4" || addr != "0.0.0.0:8092" {
		t.Fatalf("飞牛默认应只监听 IPv4，得到 %s %q", network, addr)
	}
	a.cfg.ExposeIPv6 = true
	network, addr = a.listenSpec()
	if network != "tcp" || addr != ":8092" {
		t.Fatalf("开启公网 IPv6 后应双栈监听，得到 %s %q", network, addr)
	}
}

// 飞牛默认实际绑定必须是 IPv4 通配，不能是 IPv6 双栈 socket。
func TestFnosListenBindsIPv4Only(t *testing.T) {
	t.Setenv("DYNV6_LISTEN", "")
	t.Setenv("DYNV6_DEV_PORT", "")
	t.Setenv("DYNV6_DOCKER", "")
	t.Setenv("DYNV6_PORT", "0")
	t.Setenv("TRIM_APPDEST", t.TempDir())
	p := detectPaths()
	a := &App{paths: p}
	ln, err := a.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP.To4() == nil || !tcpAddr.IP.Equal(net.IPv4(0, 0, 0, 0)) {
		t.Fatalf("飞牛默认应绑定 IPv4 通配 0.0.0.0，实际 %v", ln.Addr())
	}
	a.listenMu.Lock()
	sl := a.switchLn
	a.listenMu.Unlock()
	if sl == nil {
		t.Fatal("未记录 switchListener")
	}
	sl.mu.Lock()
	network := sl.network
	sl.mu.Unlock()
	if network != "tcp4" {
		t.Fatalf("默认监听网络应为 tcp4（不监听 IPv6），实际 %q", network)
	}
}

// 非飞牛环境（DYNV6_LISTEN 显式指定）不受 expose_ipv6 影响。
func TestListenSpecExplicitEnvUnaffected(t *testing.T) {
	t.Setenv("DYNV6_LISTEN", "0.0.0.0:8092")
	t.Setenv("DYNV6_DEV_PORT", "")
	t.Setenv("DYNV6_DOCKER", "")
	t.Setenv("TRIM_APPDEST", "")
	p := detectPaths()
	a := &App{paths: p}
	if network, addr := a.listenSpec(); network != "tcp" || addr != "0.0.0.0:8092" {
		t.Fatalf("显式 DYNV6_LISTEN 不应被改写，得到 %s %q", network, addr)
	}
	a.cfg.ExposeIPv6 = true
	if network, addr := a.listenSpec(); network != "tcp" || addr != "0.0.0.0:8092" {
		t.Fatalf("显式 DYNV6_LISTEN 不应被 expose_ipv6 改写，得到 %s %q", network, addr)
	}
}

// 运行期在纯 IPv4 与双栈监听之间切换，切换后仍可正常接受连接。
func TestSwitchListenerSwap(t *testing.T) {
	sl, err := newSwitchListener("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sl.Close()
	port := sl.Addr().(*net.TCPAddr).Port
	portStr := strconv.Itoa(port)

	if err := sl.Swap("tcp", ":"+portStr); err != nil {
		t.Fatalf("切换到双栈监听失败: %v", err)
	}
	if got := sl.Addr().(*net.TCPAddr).Port; got != port {
		t.Fatalf("切换后端口变化：%d != %d", got, port)
	}

	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := sl.Accept()
		accepted <- c
	}()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+portStr, 2*time.Second)
	if err != nil {
		t.Fatalf("切换后无法连接: %v", err)
	}
	_ = c.Close()
	select {
	case ac := <-accepted:
		if ac != nil {
			_ = ac.Close()
		}
	case <-time.After(2 * time.Second):
		t.Fatal("切换后 Accept 超时")
	}

	if err := sl.Swap("tcp4", "0.0.0.0:"+portStr); err != nil {
		t.Fatalf("切回纯 IPv4 监听失败: %v", err)
	}
	// 重复设置同一网络与地址应为空操作
	if err := sl.Swap("tcp4", "0.0.0.0:"+portStr); err != nil {
		t.Fatalf("重复切换同一地址失败: %v", err)
	}
	if err := sl.Close(); err != nil {
		t.Fatalf("关闭失败: %v", err)
	}
	if _, err := sl.Accept(); err == nil {
		t.Fatal("关闭后 Accept 应返回错误")
	}
}
