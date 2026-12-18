package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var Version = "1.1.0"

func detectPaths() Paths {
	cwd, _ := os.Getwd()
	dest := envOr("DYNV6_DATA_DIR", os.Getenv("TRIM_APPDEST"))
	if dest == "" {
		if runtime.GOOS == "windows" {
			if la := os.Getenv("LOCALAPPDATA"); la != "" {
				dest = filepath.Join(la, "dynv6")
			}
		}
		if dest == "" {
			dest = filepath.Join(cwd, ".dev")
		}
	}
	etc := envOr("TRIM_PKGETC", filepath.Join(dest, "etc"))
	varDir := envOr("TRIM_PKGVAR", filepath.Join(dest, "var"))
	var shares []string
	for _, s := range filepath.SplitList(os.Getenv("TRIM_DATA_SHARE_PATHS")) {
		if s = strings.TrimSpace(s); s != "" {
			shares = append(shares, s)
		}
	}
	var accessible []string
	for _, s := range filepath.SplitList(os.Getenv("TRIM_DATA_ACCESSIBLE_PATHS")) {
		if s = strings.TrimSpace(s); s != "" {
			accessible = append(accessible, s)
		}
	}
	share := filepath.Join(varDir, "certs")
	if len(shares) > 0 {
		share = shares[0]
	}
	// 飞牛统一网关（默认）：启动脚本注入 DYNV6_GATEWAY=1 / DYNV6_SOCKET / DYNV6_GATEWAY_PREFIX，
	// 应用只监听 Unix Socket（${TRIM_APPDEST}/dynv6.sock），不监听任何 TCP 端口；
	// 飞牛网关校验 NAS 登录后把 /app/dynv6/* 请求转发进来。
	// 兜底：未注入网关变量但 TRIM_APPDEST 非空时，沿用 IPv4 端口模式（只监听 IPv4，见 listenSpec）。
	// Windows/Linux 独立运行默认 8092，由一次性本地令牌保护。
	// Docker / 反向代理部署用 DYNV6_LISTEN（如 0.0.0.0:8092）或 DYNV6_DOCKER=1 开启服务模式，
	// 此时不启用本地令牌，必须使用管理员账号登录。
	fnos := os.Getenv("TRIM_APPDEST") != ""
	gatewaySocket := firstNonEmptyEnv("DYNV6_GATEWAY_SOCKET", "FNNAS_GATEWAY_SOCKET", "TRIM_GATEWAY_SOCKET")
	gatewayPrefix := firstNonEmptyEnv("DYNV6_GATEWAY_PREFIX", "FNNAS_GATEWAY_PREFIX", "TRIM_GATEWAY_PREFIX")
	gateway := gatewaySocket != "" || strings.TrimSpace(os.Getenv("DYNV6_GATEWAY")) == "1"
	fnosPort := ""
	listen := ""
	devPort := ""
	if gateway {
		if gatewaySocket == "" {
			gatewaySocket = filepath.Join(dest, "dynv6.sock")
		}
		gatewayPrefix = normalizeGatewayPrefix(gatewayPrefix)
		if gatewayPrefix == "" {
			gatewayPrefix = "/app/dynv6"
		}
	} else {
		listen = strings.TrimSpace(os.Getenv("DYNV6_LISTEN"))
		if listen == "" && strings.EqualFold(strings.TrimSpace(os.Getenv("DYNV6_DOCKER")), "1") {
			listen = "0.0.0.0:8092"
		}
		if listen == "" && fnos {
			fnosPort = strings.TrimSpace(os.Getenv("DYNV6_PORT"))
			if fnosPort == "" {
				fnosPort = "8092"
			}
			listen = "0.0.0.0:" + fnosPort
		}
		devPort = strings.TrimSpace(os.Getenv("DYNV6_DEV_PORT"))
		if devPort == "" && listen == "" {
			devPort = "8092"
		}
		if listen != "" {
			// 服务模式优先：避免同时设置 DYNV6_DEV_PORT 时误启用本地令牌
			devPort = ""
		}
	}
	socket := envOr("DYNV6_SOCKET", filepath.Join(dest, "dynv6.sock"))
	if gateway {
		socket = gatewaySocket
	}
	return Paths{
		Dest:          dest,
		Etc:           etc,
		Var:           varDir,
		Share:         share,
		Shares:        shares,
		Accessible:    accessible,
		Config:        filepath.Join(etc, "config.json"),
		State:         filepath.Join(varDir, "state.json"),
		AuthFile:      filepath.Join(varDir, "admin.json"),
		Socket:        socket,
		TokenFile:     filepath.Join(varDir, "local-token"),
		DevPort:       devPort,
		Listen:        listen,
		FnOS:          fnos,
		FnOSPort:      fnosPort,
		Gateway:       gateway,
		GatewayPrefix: gatewayPrefix,
	}
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// normalizeGatewayPrefix 规范网关前缀：以 / 开头、去掉末尾 /；空值或 "/" 返回空串。
func normalizeGatewayPrefix(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return ""
	}
	return p
}

func socketMode() os.FileMode {
	raw := strings.TrimSpace(os.Getenv("DYNV6_SOCKET_MODE"))
	if raw == "" {
		return 0600
	}
	v, err := strconv.ParseUint(raw, 8, 32)
	if err != nil {
		return 0600
	}
	return os.FileMode(v)
}

// listenSpec 返回实际监听的网络与地址。飞牛模式默认只监听 IPv4 通配地址（tcp4，不监听 IPv6），
// 局域网 IPv4 与飞牛桌面可正常访问，但公网 IPv6 无法连入；只有用户在设置中显式开启
// expose_ipv6 后才改用双栈监听（IPv4 + IPv6，含公网 IPv6）。
func (a *App) listenSpec() (network, addr string) {
	if a.paths.Listen == "" {
		return "", ""
	}
	if a.paths.FnOS && a.paths.FnOSPort != "" {
		if a.exposeIPv6() {
			return "tcp", ":" + a.paths.FnOSPort
		}
		return "tcp4", "0.0.0.0:" + a.paths.FnOSPort
	}
	return "tcp", a.paths.Listen
}

func (a *App) exposeIPv6() bool {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	return a.cfg.ExposeIPv6
}

// applyExpose 在用户切换「允许公网 IPv6 访问」后即时切换监听方式，无需重启应用。
func (a *App) applyExpose() error {
	if !a.paths.FnOS || a.paths.FnOSPort == "" {
		return nil
	}
	a.listenMu.Lock()
	sl := a.switchLn
	a.listenMu.Unlock()
	if sl == nil {
		return nil // 尚未开始监听（例如单元测试）
	}
	network, addr := a.listenSpec()
	if err := sl.Swap(network, addr); err != nil {
		return err
	}
	if a.exposeIPv6() {
		a.log("已按设置开启公网 IPv6 访问：监听 %s（%s，IPv4 + IPv6，明文 HTTP，请确保有防火墙或 HTTPS 反向代理保护）", addr, network)
	} else {
		a.log("已按设置关闭公网 IPv6 访问：监听 %s（%s，仅 IPv4，不监听 IPv6）", addr, network)
	}
	return nil
}

func (a *App) listen() (net.Listener, error) {
	if a.paths.Listen != "" {
		network, addr := a.listenSpec()
		sl, err := newSwitchListener(network, addr)
		if err != nil {
			return nil, err
		}
		a.listenMu.Lock()
		a.switchLn = sl
		a.listenMu.Unlock()
		return sl, nil
	}
	if a.paths.DevPort != "" {
		return net.Listen("tcp4", "127.0.0.1:"+a.paths.DevPort)
	}
	_ = os.Remove(a.paths.Socket)
	ln, err := net.Listen("unix", a.paths.Socket)
	if err != nil {
		return nil, err
	}
	mode := socketMode()
	// 统一网关模式下网关进程可能不是应用用户，默认放宽到 0660（仍由 SO_PEERCRED 允许列表校验对端身份）
	if a.paths.Gateway && strings.TrimSpace(os.Getenv("DYNV6_SOCKET_MODE")) == "" {
		mode = 0660
	}
	_ = os.Chmod(a.paths.Socket, mode)
	if err := applySocketGroup(a.paths.Socket); err != nil {
		a.log("设置 Socket 属组失败: %v", err)
	} else if g := strings.TrimSpace(os.Getenv("DYNV6_SOCKET_GROUP")); g != "" {
		a.log("Socket 属组已设置为 %s", g)
	}
	return newPeerListener(ln, a.log), nil
}

func demoEnabled() bool {
	return os.Getenv("DYNV6_DEMO") == "1"
}

func openBrowser(url string) {
	time.Sleep(500 * time.Millisecond)
	if runtime.GOOS == "windows" {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

const localTokenCookie = "dynv6_local"

func loadOrCreateLocalToken(path string) (string, error) {
	if data, err := os.ReadFile(path); err == nil {
		if token := strings.TrimSpace(string(data)); len(token) >= 32 {
			return token, nil
		}
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	if err := atomicWrite(path, []byte(token+"\n"), 0600); err != nil {
		return token, err
	}
	return token, nil
}

func secureEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// initSetupToken 服务模式（TCP 监听）首次启动生成一次性初始化令牌，防止
// 未初始化实例被同网段其他人抢先创建管理员账号。本地回环、本机 Unix Socket 与
// 飞牛统一网关（网关已校验 NAS 登录且仅允许受信 peer 连接）不需要这一步。
func (a *App) initSetupToken() {
	if a.paths.Listen == "" || a.hasAdmin() || a.authBroken {
		return
	}
	token := strings.TrimSpace(os.Getenv("DYNV6_SETUP_TOKEN"))
	if token == "" {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			a.log("生成初始化令牌失败: %v", err)
			return
		}
		token = hex.EncodeToString(buf)
		path := filepath.Join(a.paths.Var, "setup-token")
		if err := atomicWrite(path, []byte(token+"\n"), 0600); err != nil {
			a.log("写入初始化令牌失败: %v", err)
		}
		a.log("首次初始化令牌（请在初始化页面输入，完成后自动删除）：%s", token)
	} else {
		a.log("已使用 DYNV6_SETUP_TOKEN 环境变量提供的初始化令牌（不在日志中显示）")
	}
	a.setupToken = token
}

func (a *App) clearSetupToken() {
	a.setupToken = ""
	_ = os.Remove(filepath.Join(a.paths.Var, "setup-token"))
}

func (a *App) localHostAllowed(r *http.Request) bool {
	if a.paths.DevPort == "" {
		return true
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	port := a.paths.DevPort
	return host == "127.0.0.1:"+port || host == "localhost:"+port || host == "[::1]:"+port
}

func (a *App) localCookieValid(r *http.Request) bool {
	c, err := r.Cookie(localTokenCookie)
	if err != nil {
		return false
	}
	return secureEqual(c.Value, a.localToken)
}

func (a *App) localBearerValid(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	return secureEqual(strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")), a.localToken)
}

func (a *App) setLocalCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     localTokenCookie,
		Value:    a.localToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

// localRequestAllowed 在本地 TCP 模式下校验 Host 与一次性令牌；Unix Socket 模式不走这里。
func (a *App) localRequestAllowed(w http.ResponseWriter, r *http.Request) bool {
	if !a.localHostAllowed(r) {
		http.Error(w, "forbidden host", http.StatusForbidden)
		return false
	}
	if r.URL.Path == "/api/health" {
		return true
	}
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		if q := r.URL.Query().Get("token"); q != "" {
			if secureEqual(q, a.localToken) {
				a.setLocalCookie(w)
				target := r.URL.Path
				if target == "/index.html" {
					target = "/"
				}
				http.Redirect(w, r, target, http.StatusSeeOther)
				return false
			}
			http.Error(w, "invalid token", http.StatusForbidden)
			return false
		}
	}
	if a.localCookieValid(r) || a.localBearerValid(r) || a.sessionValid(r) {
		return true
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeErr(w, http.StatusForbidden, "本地访问令牌缺失或已失效，请从托盘重新打开界面")
	} else {
		http.Error(w, "forbidden", http.StatusForbidden)
	}
	return false
}

// checkCSRF 拦截跨站 POST；前端 fetch 会带 X-Requested-With，命令行可用 Bearer。
// 飞牛 App 内置 WebView 与 file:// 页面会发送 Origin: null 或省略 Origin，此时无法做同源比对，
// 仅依赖自定义头：跨站表单无法设置该头，跨站 fetch 会被浏览器的 CORS 预检拦截。
// 飞牛统一网关会把 Host 改写为回环地址、可能保留浏览器原始 Origin 或不透传 Sec-Fetch-Site，
// 因此同源信号缺失时允许以自定义头（X-Requested-With / Bearer）作为兜底。
func (a *App) checkCSRF(r *http.Request) bool {
	ok := a.csrfAllowed(r)
	if !ok {
		a.log("CSRF 校验失败 %s %s: origin=%q host=%q forwarded-host=%q sec-fetch-site=%q x-requested-with=%q",
			r.Method, r.URL.Path, r.Header.Get("Origin"), r.Host, r.Header.Get("X-Forwarded-Host"),
			r.Header.Get("Sec-Fetch-Site"), r.Header.Get("X-Requested-With"))
	}
	return ok
}

func (a *App) csrfAllowed(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return true
	}
	hasCustom := r.Header.Get("X-Requested-With") == "dynv6" || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ")
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || strings.EqualFold(origin, "null") {
		return hasCustom
	}
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if site == "cross-site" {
		return false
	}
	u, err := neturl.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	fwd := r.Header.Get("X-Forwarded-Host")
	if strings.EqualFold(u.Host, r.Host) || (fwd != "" && strings.EqualFold(u.Host, fwd)) {
		return true
	}
	// 飞牛网关可能改写 Host 且不传 X-Forwarded-Host，此时以浏览器的同源判定为准；
	// 真正的跨站请求会带 Sec-Fetch-Site: cross-site。
	if site == "same-origin" || site == "none" {
		return true
	}
	// 统一网关改写 Host 后同源信号可能缺失；仅网关模式允许以自定义头兜底
	// （跨站表单无法设置自定义头，跨站 fetch 会被浏览器的 CORS 预检拦截）。
	if a.paths.Gateway {
		return hasCustom
	}
	return false
}

func existingDynv6(port string) bool {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get("http://127.0.0.1:" + port + "/api/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var h struct {
		OK  bool   `json:"ok"`
		App string `json:"app"`
	}
	if json.NewDecoder(resp.Body).Decode(&h) != nil {
		return false
	}
	return h.OK && h.App == "dynv6"
}

func main() {
	p := detectPaths()
	_ = os.MkdirAll(p.Etc, 0700)
	_ = os.MkdirAll(p.Var, 0700)
	demo := demoEnabled()
	a := newApp(p, demo)
	if p.DevPort != "" {
		if os.Getenv("DYNV6_DEV_INSECURE") == "1" {
			a.log("警告：DYNV6_DEV_INSECURE=1，本地端口不校验访问令牌；仅用于受信任的本机调试")
		} else {
			token, err := loadOrCreateLocalToken(p.TokenFile)
			if err != nil {
				a.log("本地访问令牌读写失败，本次使用临时令牌: %v", err)
			}
			if token == "" {
				a.log("无法生成本地访问令牌，请检查数据目录权限后重试")
				os.Exit(1)
			}
			a.localAuth = true
			a.localToken = token
			a.log("本地访问令牌已启用（文件 %s）", p.TokenFile)
		}
	}
	if demo {
		if _, err := os.Stat(p.Config); os.IsNotExist(err) {
			if err := a.saveConfig(demoConfig()); err != nil {
				a.log("写入演示配置失败: %v", err)
			}
		}
		a.log("演示模式：只显示示例数据，不执行真实任务（DYNV6_DEMO=1）")
	}
	if err := a.loadConfig(); err != nil {
		a.log("配置读取失败: %v", err)
	}
	a.loadState()
	// 异常退出可能残留 _acme-challenge TXT 记录，启动时异步对账清理
	go a.cleanStaleTXT()
	a.log("dynv6 %s 启动，配置=%s 数据=%s", Version, p.Config, p.Var)
	if hint := vpnInterfaceHint(); hint != "" {
		a.log("网络提示：检测到 %s；如果启用了 VPN/代理/出口节点，IP 探测可能得到出口 IP，而不是家庭宽带 IP", hint)
	}
	if !demo {
		a.startScheduler()
	}
	url := ""
	if p.DevPort != "" {
		url = "http://127.0.0.1:" + p.DevPort + "/"
		if a.localAuth {
			url += "?token=" + neturl.QueryEscape(a.localToken)
		}
	}

	ln, err := a.listen()
	if err != nil {
		if runtime.GOOS == "windows" && p.DevPort != "" {
			if existingDynv6(p.DevPort) {
				a.log("端口 %s 已被已有实例占用，打开已有实例", p.DevPort)
				openBrowser(url)
				return
			}
			a.log("端口 %s 被其他程序占用，请设置 DYNV6_DEV_PORT 或关闭占用程序", p.DevPort)
			os.Exit(1)
		}
		if p.Listen != "" && p.FnOS {
			if _, port, splitErr := net.SplitHostPort(p.Listen); splitErr == nil && existingDynv6(port) {
				a.log("端口 %s 已有 dynv6 实例在运行，本次不再重复启动", port)
				return
			}
		}
		if p.Gateway {
			a.log("监听失败（统一网关 Socket %s）: %v；请确认应用目录可写、旧 Socket 已清理", p.Socket, err)
		} else {
			a.log("监听失败（%s）: %v；如果提示端口被占用，请停止占用该端口的进程或改用 DYNV6_LISTEN 指定其他地址", p.Listen, err)
		}
		os.Exit(1)
	}
	if p.Gateway {
		a.log("飞牛模式：统一网关（Unix Socket=%s，前缀=%s），不监听任何 TCP 端口", p.Socket, p.GatewayPrefix)
	} else if p.Listen != "" {
		if p.FnOS {
			if a.exposeIPv6() {
				a.log("飞牛模式：监听 %s（已在设置中开启公网 IPv6 访问，IPv4 + IPv6；明文 HTTP，请确保有防火墙或 HTTPS 反向代理保护）", ln.Addr())
			} else {
				a.log("飞牛模式：监听 %s（仅 IPv4，不监听 IPv6 / 公网 IPv6）", ln.Addr())
			}
		} else {
			a.log("服务模式：监听 %s（Docker / 反向代理），请通过该地址访问并创建或登录管理员账号", p.Listen)
		}
	} else if p.DevPort == "" {
		a.log("Socket 权限=%04o；如网关不是 root，请设置 DYNV6_SOCKET_MODE=660 和 DYNV6_SOCKET_GROUP=网关组", socketMode())
	}
	a.log("服务已就绪（%s）", ln.Addr().String())
	if url != "" {
		a.log("本地访问地址：%s", url)
	}
	if runtime.GOOS == "windows" && url != "" && os.Getenv("DYNV6_NO_BROWSER") == "" {
		go openBrowser(url)
	}
	srv := &http.Server{
		Handler:           a.handler(),
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		a.log("收到退出信号，正在停止服务")
		_ = srv.Shutdown(shutdownCtx)
		a.cancelCurrent()
	}()
	if runtime.GOOS == "windows" && url != "" {
		go func() {
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				a.log("服务退出: %v", err)
			}
		}()
		runTray(
			func() { openBrowser(url) },
			func() { _ = exec.Command("explorer", p.Var).Start() },
			func() {
				a.cancelCurrent()
				_ = srv.Close()
			},
			func() { a.log("任务栏托盘图标已加载") },
		)
		return
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		a.log("服务退出: %v", err)
		os.Exit(1)
	}
	a.log("服务已停止")
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

// isAdminQuiet 判断管理员权限。服务模式（TCP 监听 / 飞牛统一网关）只认本地管理员会话：
// 网关注入的 X-Trim-* 头仅用于展示用户名，绝不能作为权限依据（H-01）。
// 本机 Unix Socket 模式（非统一网关）由 SO_PEERCRED 限定连接进程，本地调试模式仅绑定回环。
func (a *App) isAdminQuiet(r *http.Request) bool {
	// 本机 Unix Socket 模式由 SO_PEERCRED 限定连接进程（paths.Socket 非空才算该模式）。
	// 统一网关模式例外：网关是共享代理进程，不能把 Socket 连接方直接当管理员。
	if a.paths.Listen == "" && a.paths.DevPort == "" && a.paths.Socket != "" && !a.paths.Gateway {
		return true
	}
	if a.paths.DevPort != "" && !a.localAuth {
		return true
	}
	return a.sessionValid(r)
}

// listenMode 返回当前访问模式，供状态接口与界面展示使用。
func (a *App) listenMode() string {
	if a.paths.Gateway {
		return "gateway"
	}
	if a.paths.Listen != "" {
		return "port"
	}
	if a.paths.DevPort != "" {
		return "local"
	}
	return "socket"
}

func (a *App) isAdmin(r *http.Request) bool {
	if a.isAdminQuiet(r) {
		return true
	}
	a.log("拒绝访问 %s：未登录管理员账号或会话已失效", r.URL.Path)
	return false
}

// publicAPI 服务模式下允许匿名访问：健康检查、鉴权状态、初始化/登录，
// 以及只返回概览级字段的 /api/status（供未登录界面提示登录）。
func publicAPI(path string) bool {
	switch path {
	case "/api/health", "/api/auth/status", "/api/setup/status", "/api/setup/admin", "/api/auth/login", "/api/status":
		return true
	}
	return false
}

func (a *App) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// 页面仍有内联事件/样式，script-src 允许 unsafe-inline；暂不设 frame-ancestors，
		// 飞牛 App WebView / 网关可能以 iframe 嵌入，需真机确认来源后再收紧。
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'")
		if a.localAuth && !a.localRequestAllowed(w, r) {
			return
		}
		path := r.URL.Path
		// 飞牛统一网关会保留 /app/dynv6 前缀转发；按边界匹配剥离，避免误伤 /app/dynv6xxx。
		prefix := a.paths.GatewayPrefix
		if prefix == "" {
			prefix = "/app/dynv6"
		}
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			path = strings.TrimPrefix(path, prefix)
		}
		if path == "" {
			path = "/"
		}
		// 服务模式（Docker / 飞牛网关 / 反向代理）必须持有本地管理员会话；
		// 网关注入的身份头不作为凭据，避免任何能直连端口的客户端伪造管理员。
		if (a.paths.Listen != "" || a.paths.Gateway) && strings.HasPrefix(path, "/api/") && !publicAPI(path) {
			if !a.sessionValid(r) {
				writeErr(w, http.StatusUnauthorized, "请先登录管理员账号")
				return
			}
		}

		switch {
		case path == "/" || path == "/index.html":
			a.serveStatic(w, "index.html")
		case path == "/static/app.js":
			a.serveStatic(w, "app.js")
		case path == "/static/style.css":
			a.serveStatic(w, "style.css")
		case strings.HasPrefix(path, "/static/images/"):
			a.serveImage(w, strings.TrimPrefix(path, "/static/images/"))
		case path == "/api/health":
			writeJSON(w, map[string]any{"ok": true, "app": "dynv6", "version": Version})
		case path == "/api/auth/status":
			a.handleAuthStatus(w, r)
		case path == "/api/setup/status":
			a.handleSetupStatus(w, r)
		case path == "/api/setup/admin":
			a.handleSetupAdmin(w, r)
		case path == "/api/auth/login":
			a.handleLogin(w, r)
		case path == "/api/auth/logout":
			a.handleLogout(w, r)
		case path == "/api/auth/change-password":
			a.handleChangePassword(w, r)
		case path == "/api/status":
			if a.demo {
				writeJSON(w, demoStatus())
				return
			}
			a.handleStatus(w, r)
		case path == "/api/config":
			a.handleConfig(w, r)
		case path == "/api/dirs":
			if a.demo {
				writeJSON(w, demoDirs())
				return
			}
			a.handleDirs(w, r)
		case path == "/api/probe":
			a.handleProbe(w, r)
		case path == "/api/logs":
			if a.demo {
				writeJSON(w, demoLogs())
				return
			}
			a.handleLogs(w, r)
		case path == "/api/files":
			if a.demo {
				writeJSON(w, demoFiles())
				return
			}
			a.handleFiles(w, r)
		case path == "/api/files/get":
			if a.demo {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write([]byte("演示文件：本地测试模式下不提供真实证书\n"))
				return
			}
			a.handleFileGet(w, r)
		case path == "/api/tasks":
			if a.demo {
				writeJSON(w, map[string]any{"ok": true, "tasks": demoTasks()})
				return
			}
			if !a.isAdmin(r) {
				writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
				return
			}
			writeJSON(w, map[string]any{"ok": true, "tasks": a.getTasks()})
		case strings.HasPrefix(path, "/api/actions/"):
			if a.demo {
				writeJSON(w, map[string]any{"ok": true, "task": Task{
					ID: "demo", Name: "演示", Status: "ok", StartedAt: nowISO(),
					Message: "本地测试模式不执行真实任务",
				}})
				return
			}
			a.handleAction(w, r, strings.TrimPrefix(path, "/api/actions/"))
		default:
			http.NotFound(w, r)
		}
	})
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	c := a.getConfig()
	auth := a.authStatus(r)
	admin := a.isAdminQuiet(r)
	if !admin {
		// 非管理员只给概览级信息，不暴露路径、任务、错误详情
		authRequired := ""
		if auth.SetupRequired {
			authRequired = "setup"
		} else if !auth.Authenticated {
			authRequired = "login"
		}
		writeJSON(w, map[string]any{
			"ok":            true,
			"version":       Version,
			"demo":          a.demo,
			"admin":         false,
			"auth_required": authRequired,
			"gateway":       auth.Gateway,
			"listen_mode":   a.listenMode(),
			"username":      auth.Username,
			"configured":    c.Domain != "" && c.Token != "",
			"env":           runtimeEnv(),
			"capabilities":  a.capabilities(),
			"network_hint":  vpnInterfaceHint(),
			"domain":        c.Domain,
		})
		return
	}
	authPaths := a.paths.Accessible
	if authPaths == nil {
		authPaths = []string{}
	}
	writeJSON(w, map[string]any{
		"ok":               true,
		"version":          Version,
		"demo":             a.demo,
		"admin":            true,
		"gateway":          auth.Gateway,
		"listen_mode":      a.listenMode(),
		"username":         auth.Username,
		"configured":       c.Domain != "" && c.Token != "",
		"env":              runtimeEnv(),
		"capabilities":     a.capabilities(),
		"network_hint":     vpnInterfaceHint(),
		"domain":           c.Domain,
		"paths_check":      a.pathChecks(c),
		"authorized_paths": authPaths,
		"state":            a.getState(),
		"tasks":            a.getTasks(),
		"busy":             a.isBusy(),
		"current":          a.currentTask(),
		"stage":            a.currentStage(),
		"paths": map[string]string{
			"output":    a.outDir(c),
			"backup":    a.backupDir(c),
			"acme_home": a.acmeHome(c),
			"config":    a.paths.Config,
		},
		"options": map[string]any{
			"auto_ddns":         c.AutoDDNS,
			"auto_renew":        c.AutoRenew,
			"auto_issue":        c.AutoIssue,
			"renew_days":        c.RenewDays,
			"ca":                c.CA,
			"allow_test_deploy": c.AllowTestDeploy,
			"expose_ipv6":       c.ExposeIPv6,
		},
	})
}

func (a *App) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !a.isAdmin(r) {
			writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
			return
		}
		writeJSON(w, map[string]any{"ok": true, "config": publicConfig(a.getConfig())})
	case http.MethodPost:
		if !a.isAdmin(r) {
			writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
			return
		}
		if !a.checkCSRF(r) {
			writeErr(w, http.StatusForbidden, "请求来源校验失败，请刷新页面后重试")
			return
		}
		var c Config
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&c); err != nil {
			writeErr(w, http.StatusBadRequest, "配置格式错误: "+err.Error())
			return
		}
		before := a.getConfig()
		if err := a.saveConfig(c); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		after := a.getConfig()
		if before.ExposeIPv6 != after.ExposeIPv6 {
			if err := a.applyExpose(); err != nil {
				// 切换失败时回滚配置，避免下次启动仍按失败地址监听
				a.cfgMu.Lock()
				a.cfg.ExposeIPv6 = before.ExposeIPv6
				_ = a.writeConfigLocked(a.cfg)
				a.cfgMu.Unlock()
				writeErr(w, http.StatusBadRequest, "切换监听地址失败："+err.Error())
				return
			}
		}
		if before.Domain != "" && before.Domain != after.Domain {
			a.log("域名已从 %s 变更为 %s：现有证书仍属于旧域名，请重新签发证书", before.Domain, after.Domain)
		}
		if before.Domain != after.Domain || before.CA != after.CA || before.KeyLength != after.KeyLength || before.Wildcard != after.Wildcard {
			// 让调度器尽快重新检查并按新配置签发，而不是等到证书到期
			a.setState(func(s *State) { s.LastCertCheck = "" })
		}
		a.log("配置已更新 domain=%s output=%s ca=%s", after.Domain, a.outDir(after), after.CA)
		if after.CA == "letsencrypt_test" {
			a.log("当前为 Let's Encrypt 测试环境：测试证书默认只导出，不会分发到 Emby/Plex（除非显式允许测试证书分发）")
		}
		writeJSON(w, map[string]any{"ok": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET/POST")
	}
}

func (a *App) handleLogs(w http.ResponseWriter, r *http.Request) {
	if !a.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
		return
	}
	n := 200
	if v := r.URL.Query().Get("n"); v != "" {
		if x, err := strconv.Atoi(v); err == nil && x > 0 {
			n = x
		}
	}
	if n > 500 {
		n = 500
	}
	writeJSON(w, map[string]any{"ok": true, "lines": a.getLogs(n)})
}

func (a *App) handleFiles(w http.ResponseWriter, r *http.Request) {
	if !a.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
		return
	}
	c := a.getConfig()
	dir := a.outDir(c)
	entries, err := os.ReadDir(dir)
	type item struct {
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		ModTime string `json:"mod_time"`
	}
	list := make([]item, 0)
	if err == nil {
		for _, e := range entries {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			list = append(list, item{e.Name(), info.Size(), info.ModTime().Format("2006-01-02 15:04:05")})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	writeJSON(w, map[string]any{"ok": true, "dir": dir, "files": list})
}

func (a *App) handleFileGet(w http.ResponseWriter, r *http.Request) {
	if !a.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
		return
	}
	name := r.URL.Query().Get("name")
	if !safeFileName(name) {
		writeErr(w, http.StatusBadRequest, "文件名不合法")
		return
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".pfx", ".p12", ".pem", ".crt", ".key":
	default:
		writeErr(w, http.StatusBadRequest, "只允许下载证书与私钥文件")
		return
	}
	c := a.getConfig()
	dir := filepath.Clean(a.outDir(c))
	full := filepath.Join(dir, name)
	if filepath.Dir(full) != dir {
		writeErr(w, http.StatusBadRequest, "路径越界")
		return
	}
	if info, err := os.Lstat(full); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		writeErr(w, http.StatusNotFound, "文件不存在")
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		writeErr(w, http.StatusNotFound, "文件不存在")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	// 文件名里若带引号/反斜杠会破坏头部，这里做转义并同时给出 UTF-8 形式
	safe := strings.NewReplacer("\"", "_", "\\", "_", "\r", "_", "\n", "_").Replace(name)
	w.Header().Set("Content-Disposition", "attachment; filename=\""+safe+"\"; filename*=UTF-8''"+neturl.PathEscape(name))
	_, _ = w.Write(data)
}

func (a *App) handleAction(w http.ResponseWriter, r *http.Request, name string) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 POST")
		return
	}
	if !a.isAdmin(r) {
		writeErr(w, http.StatusForbidden, "需要飞牛管理员权限")
		return
	}
	if !a.checkCSRF(r) {
		writeErr(w, http.StatusForbidden, "请求来源校验失败，请刷新页面后重试")
		return
	}
	var fn func(Config) error
	if name == "cancel" {
		writeJSON(w, map[string]any{"ok": true, "canceled": a.cancelCurrent()})
		return
	}
	switch name {
	case "ddns":
		fn = func(c Config) error { return a.runDDNS(true) }
	case "issue":
		fn = func(c Config) error { return a.issueAndDeploy(c, true) }
	case "renew":
		fn = func(c Config) error { return a.renewAndDeploy(c, true) }
	case "check":
		fn = a.checkCert
	case "convert":
		fn = a.convertAndDeploy
	case "deploy":
		fn = a.deploy
	case "test-tg":
		fn = a.testTelegram
	default:
		writeErr(w, http.StatusNotFound, "未知操作")
		return
	}
	lane := "cert"
	if name == "ddns" {
		lane = "ddns"
	} else if name == "test-tg" {
		lane = "notify"
	}
	t, ok := a.startTask(name, lane, fn)
	if !ok {
		writeErr(w, http.StatusConflict, t.Message)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "task": t})
}
