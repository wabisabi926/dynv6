package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func clearGatewayEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"DYNV6_LISTEN", "DYNV6_DEV_PORT", "DYNV6_DOCKER", "DYNV6_PORT", "DYNV6_DATA_DIR",
		"DYNV6_GATEWAY", "DYNV6_GATEWAY_SOCKET", "DYNV6_GATEWAY_PREFIX", "DYNV6_SOCKET",
		"FNNAS_GATEWAY_SOCKET", "FNNAS_GATEWAY_PREFIX", "TRIM_GATEWAY_SOCKET", "TRIM_GATEWAY_PREFIX",
	} {
		t.Setenv(k, "")
	}
}

// 飞牛统一网关模式：只监听 Unix Socket，不监听任何 TCP 端口。
func TestDetectPathsGatewayMode(t *testing.T) {
	clearGatewayEnv(t)
	dir := t.TempDir()
	t.Setenv("TRIM_APPDEST", dir)
	t.Setenv("DYNV6_GATEWAY", "1")
	p := detectPaths()
	if !p.Gateway || p.Listen != "" || p.DevPort != "" || p.FnOSPort != "" {
		t.Fatalf("统一网关模式不应监听 TCP：Gateway=%v Listen=%q DevPort=%q FnOSPort=%q", p.Gateway, p.Listen, p.DevPort, p.FnOSPort)
	}
	if p.GatewayPrefix != "/app/dynv6" {
		t.Fatalf("默认网关前缀应为 /app/dynv6，得到 %q", p.GatewayPrefix)
	}
	if p.Socket != filepath.Join(dir, "dynv6.sock") {
		t.Fatalf("默认 Socket 应在应用目录下，得到 %q", p.Socket)
	}
	if p.FnOS != true {
		t.Fatal("TRIM_APPDEST 非空应识别为飞牛环境")
	}
}

// 兼容飞牛/脚本注入的 FNNAS_GATEWAY_SOCKET / FNNAS_GATEWAY_PREFIX，并规范化前缀。
func TestDetectPathsGatewayEnvAliases(t *testing.T) {
	clearGatewayEnv(t)
	dir := t.TempDir()
	sock := filepath.Join(dir, "custom.sock")
	t.Setenv("TRIM_APPDEST", dir)
	t.Setenv("FNNAS_GATEWAY_SOCKET", sock)
	t.Setenv("FNNAS_GATEWAY_PREFIX", "/app/dynv6/")
	p := detectPaths()
	if !p.Gateway || p.Socket != sock || p.GatewayPrefix != "/app/dynv6" || p.Listen != "" || p.DevPort != "" {
		t.Fatalf("网关环境变量解析不正确: %+v", p)
	}
}

// 未注入网关变量时保留飞牛 IPv4 端口兜底模式。
func TestDetectPathsFnosFallbackPortMode(t *testing.T) {
	clearGatewayEnv(t)
	t.Setenv("TRIM_APPDEST", t.TempDir())
	p := detectPaths()
	if p.Gateway || p.Listen != "0.0.0.0:8092" || p.FnOSPort != "8092" {
		t.Fatalf("无网关变量时应回退 IPv4 端口模式: Gateway=%v Listen=%q FnOSPort=%q", p.Gateway, p.Listen, p.FnOSPort)
	}
}

// 网关模式只监听 Unix Socket，不产生任何 TCP 监听。
func TestGatewayListenUnixSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "dynv6.sock")
	a := &App{paths: Paths{Gateway: true, GatewayPrefix: "/app/dynv6", Socket: sock, Var: dir}}
	ln, err := a.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, ok := ln.Addr().(*net.UnixAddr); !ok {
		t.Fatalf("网关模式应监听 Unix Socket，实际 %T %v", ln.Addr(), ln.Addr())
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("无法连接 Unix Socket: %v", err)
	}
	_ = conn.Close()
}

// 网关模式必须走本地管理员会话：不能因连接来自 Unix Socket 就被当成管理员（H-01 回归）。
func TestGatewayModeRequiresAdminSession(t *testing.T) {
	dir := t.TempDir()
	p := Paths{
		Gateway:       true,
		GatewayPrefix: "/app/dynv6",
		Socket:        filepath.Join(dir, "dynv6.sock"),
		AuthFile:      filepath.Join(dir, "admin.json"),
		Dest:          dir,
		Etc:           dir,
		// Var 留空避免测试打开日志文件占用临时目录（Windows 清理会失败）
	}
	a := newApp(p, false)
	h := a.handler()

	// 未登录访问受保护 API：401
	req := httptest.NewRequest(http.MethodGet, "http://nas.local/app/dynv6/api/config", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("网关模式未登录应 401，得到 %d: %s", rec.Code, rec.Body.String())
	}

	// 伪造 X-Trim-* 头也不能变成管理员
	req = httptest.NewRequest(http.MethodGet, "http://nas.local/app/dynv6/api/config", nil)
	req.Header.Set("X-Trim-Username", "admin")
	req.Header.Set("X-Trim-Isadmin", "true")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("伪造网关头不应通过鉴权，得到 %d", rec.Code)
	}

	// 鉴权状态不能被当成已登录
	req = httptest.NewRequest(http.MethodGet, "http://nas.local/app/dynv6/api/auth/status", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("auth status = %d", rec.Code)
	}
	var st map[string]any
	decodeJSON(t, rec, &st)
	if st["authenticated"] != false || st["setupRequired"] != true {
		t.Fatalf("网关模式未初始化应提示 setup，且不能自动登录: %+v", st)
	}

	// 网关改写 Host、Origin 保留原始域名且不透传 Sec-Fetch-Site 时，带自定义头的 fetch 应放行
	gw := &App{paths: Paths{Gateway: true, GatewayPrefix: "/app/dynv6"}}
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/app/dynv6/api/auth/login", nil)
	req.Header.Set("Origin", "https://nas.example.com")
	req.Header.Set("X-Requested-With", "dynv6")
	if !gw.checkCSRF(req) {
		t.Fatal("统一网关改写 Host 后带自定义头的同源请求应通过 CSRF 校验")
	}
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18080/app/dynv6/api/auth/login", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("X-Requested-With", "dynv6")
	if gw.checkCSRF(req) {
		t.Fatal("明确跨站请求应被 CSRF 拒绝")
	}

	// 经网关首次初始化：免令牌，成功并设置前缀作用域 Cookie
	req = httptest.NewRequest(http.MethodPost, "http://nas.local/app/dynv6/api/setup/admin", strings.NewReader(`{"username":"admin","password":"secret123"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "dynv6")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("网关模式初始化应免令牌成功，得到 %d: %s", rec.Code, rec.Body.String())
	}
	var session *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == adminCookieName {
			session = c
		}
	}
	if session == nil {
		t.Fatal("初始化后应设置管理员会话 Cookie")
	}
	if session.Path != "/app/dynv6" {
		t.Fatalf("网关模式 Cookie Path 应收敛到 /app/dynv6，得到 %q", session.Path)
	}

	// 带会话访问受保护 API 与带前缀的静态页面
	req = httptest.NewRequest(http.MethodGet, "http://nas.local/app/dynv6/api/config", nil)
	req.AddCookie(session)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("带会话访问配置应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "http://nas.local/app/dynv6/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Dynv6") {
		t.Fatalf("带前缀首页应正常返回，得到 %d", rec.Code)
	}
	// 前缀边界：/app/dynv6evil 不应被当成 /app/dynv6 剥离
	req = httptest.NewRequest(http.MethodGet, "http://nas.local/app/dynv6evil/api/health", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("非网关前缀边界路径应 404，得到 %d", rec.Code)
	}
}
