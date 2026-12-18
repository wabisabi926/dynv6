package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newLocalTestApp() *App {
	return &App{
		paths:      Paths{DevPort: "8092"},
		localAuth:  true,
		localToken: "test-token-0123456789abcdef",
		laneBusy:   map[string]bool{},
		lastNotify: map[string]time.Time{},
	}
}

// 服务模式（Docker / 反向代理）没有本地令牌，除登录相关接口外必须要求管理员会话。
// /api/status 允许匿名访问，但只能拿到降级信息，不能含路径/任务/状态。
func TestServerModeRequiresLogin(t *testing.T) {
	a := &App{
		paths:      Paths{Listen: "0.0.0.0:8092", Var: t.TempDir()},
		laneBusy:   map[string]bool{},
		lastNotify: map[string]time.Time{},
	}
	h := a.handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("未登录访问 /api/status 应返回降级 200，得到 %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["admin"] != false {
		t.Fatalf("降级响应 admin 应为 false: %v", body["admin"])
	}
	for _, k := range []string{"paths", "state", "tasks", "authorized_paths"} {
		if _, leaked := body[k]; leaked {
			t.Fatalf("降级响应不应包含 %s", k)
		}
	}

	for _, path := range []string{"/api/health", "/api/auth/status"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 应允许匿名访问，得到 %d", path, rec.Code)
		}
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("首页应允许匿名访问以便登录，得到 %d", rec.Code)
	}
}

// H-01 回归：伪造 X-Trim-* 网关头绝不能获得管理员权限。
func TestForgedGatewayHeadersRejected(t *testing.T) {
	a := &App{
		paths:      Paths{Listen: "0.0.0.0:8092", Var: t.TempDir()},
		laneBusy:   map[string]bool{},
		lastNotify: map[string]time.Time{},
	}
	h := a.handler()
	forged := func(req *http.Request) {
		req.Header.Set("X-Trim-Username", "attacker")
		req.Header.Set("X-Trim-Isadmin", "true")
		req.Header.Set("X-Requested-With", "dynv6")
	}

	for _, path := range []string{"/api/config", "/api/files", "/api/files/get?name=x.key", "/api/tasks", "/api/logs", "/api/dirs", "/api/probe", "/api/actions/ddns"} {
		req := httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil)
		forged(req)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("伪造头访问 %s 应 401，得到 %d", path, rec.Code)
		}
	}

	// 写配置同样必须被拦在鉴权层
	req := httptest.NewRequest(http.MethodPost, "http://example.com/api/config", nil)
	forged(req)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("伪造头写配置应 401，得到 %d", rec.Code)
	}

	// status 即使带伪造头也只能拿降级信息
	req = httptest.NewRequest(http.MethodGet, "http://example.com/api/status", nil)
	forged(req)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("带伪造头的 status 应 200，得到 %d", rec.Code)
	}
	var statusBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &statusBody); err != nil {
		t.Fatal(err)
	}
	if statusBody["admin"] != false {
		t.Fatalf("伪造头不应让 status 变成管理员视图: %v", statusBody["admin"])
	}
}

// 鉴权关闭开关已移除：即使设置 DYNV6_AUTH_DISABLED，服务模式仍要求登录。
func TestAuthDisabledEnvIgnored(t *testing.T) {
	t.Setenv("DYNV6_AUTH_DISABLED", "1")
	a := &App{
		paths:      Paths{Listen: "0.0.0.0:8092", Var: t.TempDir()},
		laneBusy:   map[string]bool{},
		lastNotify: map[string]time.Time{},
	}
	h := a.handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/api/config", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("DYNV6_AUTH_DISABLED 不应关闭鉴权，得到 %d", rec.Code)
	}
}

// 同时设置 DYNV6_LISTEN 与 DYNV6_DEV_PORT 时，服务模式优先，不能误启用本地令牌。
func TestListenTakesPrecedenceOverDevPort(t *testing.T) {
	t.Setenv("DYNV6_LISTEN", "0.0.0.0:8092")
	t.Setenv("DYNV6_DEV_PORT", "6011")
	t.Setenv("TRIM_APPDEST", "")
	p := detectPaths()
	if p.Listen != "0.0.0.0:8092" || p.DevPort != "" {
		t.Fatalf("服务模式应优先，得到 Listen=%q DevPort=%q", p.Listen, p.DevPort)
	}
}

// 飞牛环境使用官方 service_port 端口模式：默认只监听 IPv4 通配 0.0.0.0:8092，
// 不监听 IPv6（含公网 IPv6），由飞牛桌面 / 网关通过局域网 IPv4 访问。
func TestFnosUsesServicePort(t *testing.T) {
	t.Setenv("DYNV6_LISTEN", "")
	t.Setenv("DYNV6_DEV_PORT", "")
	t.Setenv("DYNV6_DOCKER", "")
	t.Setenv("DYNV6_PORT", "")
	t.Setenv("TRIM_APPDEST", t.TempDir())
	p := detectPaths()
	if p.Listen != "0.0.0.0:8092" || p.DevPort != "" {
		t.Fatalf("飞牛应默认监听 0.0.0.0:8092（IPv4），得到 Listen=%q DevPort=%q", p.Listen, p.DevPort)
	}
	if !p.FnOS || p.FnOSPort != "8092" {
		t.Fatalf("飞牛端口信息不正确：FnOS=%v FnOSPort=%q", p.FnOS, p.FnOSPort)
	}
	t.Setenv("DYNV6_PORT", "18092")
	p = detectPaths()
	if p.Listen != "0.0.0.0:18092" || p.FnOSPort != "18092" {
		t.Fatalf("DYNV6_PORT 应覆盖飞牛端口，得到 Listen=%q FnOSPort=%q", p.Listen, p.FnOSPort)
	}
}

func TestLocalAuthGate(t *testing.T) {
	a := newLocalTestApp()
	h := a.handler()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8092/api/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无令牌应 403，得到 %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8092/api/status", nil)
	req.AddCookie(&http.Cookie{Name: localTokenCookie, Value: a.localToken})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("带令牌应 200，得到 %d: %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "http://evil.example/api/status", nil)
	req.AddCookie(&http.Cookie{Name: localTokenCookie, Value: a.localToken})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非本机 Host 应 403，得到 %d", rec.Code)
	}
}

func TestLocalTokenRedirect(t *testing.T) {
	a := newLocalTestApp()
	h := a.handler()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8092/?token="+a.localToken, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("有效令牌应 303，得到 %d", rec.Code)
	}
	if len(rec.Result().Cookies()) == 0 {
		t.Fatal("应设置本地令牌 Cookie")
	}
}

func TestCSRFGate(t *testing.T) {
	a := newLocalTestApp()
	h := a.handler()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8092/api/config", nil)
	req.AddCookie(&http.Cookie{Name: localTokenCookie, Value: a.localToken})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("缺少 X-Requested-With 应 403，得到 %d", rec.Code)
	}
}

// 飞牛 App 内置 WebView 会发送 Origin: null 或省略 Origin，不能因此拦截正常操作。
func TestCheckCSRFAllowsWebViewOrigin(t *testing.T) {
	a := newLocalTestApp()
	cases := []struct {
		name   string
		origin string
		site   string
		with   string
		want   bool
	}{
		{"WebView Origin null", "null", "cross-site", "dynv6", true},
		{"省略 Origin", "", "", "dynv6", true},
		{"同源页面", "http://127.0.0.1:8092", "same-origin", "dynv6", true},
		{"网关改写 Host", "https://fnos.example.com", "same-origin", "dynv6", true},
		{"网关改写 Host 且无 Sec-Fetch-Site（非网关模式）", "https://fnos.example.com", "", "dynv6", false},
		{"跨站请求", "https://evil.example.com", "cross-site", "dynv6", false},
		{"缺少自定义头", "null", "", "", false},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8092/api/config", nil)
		if c.origin != "" {
			req.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			req.Header.Set("Sec-Fetch-Site", c.site)
		}
		if c.with != "" {
			req.Header.Set("X-Requested-With", c.with)
		}
		if got := a.checkCSRF(req); got != c.want {
			t.Errorf("%s: checkCSRF=%v，期望 %v", c.name, got, c.want)
		}
	}
}
