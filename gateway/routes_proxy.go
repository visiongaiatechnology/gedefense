// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// loginCSRFMaxAgeSeconds bounds how long a rendered sign-in form stays usable.
//
// It was 600 seconds, which is shorter than the time an operator may reasonably take
// between opening the page and submitting it. The protection does not come from this
// number: the cookie is HttpOnly and SameSite=Strict so no cross-site page can submit
// it, and the synchronizer token is 24 random bytes. An hour only decides how long a
// stale form is worth honouring.
const loginCSRFMaxAgeSeconds = 3600
const languageCookieName = "vgt_gedefense_lang"

// noticeCookieName carries the reason a sign-in was refused from the POST that refused it
// to the page that explains it, once.
//
// It used to travel in the query string, which made the message a property of the URL
// rather than of what happened: an operator who reloaded - or who simply had the URL in
// their history - was told their form had expired even when it had just been issued fresh
// and worked. A one-shot cookie is consumed by the page that renders it, so the message
// appears exactly once and the next load tells the truth again.
const noticeCookieName = "vgt_gedefense_login_notice"
const noticeStale = "stale"
const noticeFailed = "failed"

// noticeCookie is deliberately short-lived: it only has to survive the redirect that
// carries it, and the page that reads it clears it in the same response.
func noticeCookie(value string) *http.Cookie {
	return &http.Cookie{Name: noticeCookieName, Value: value, Path: "/login", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 30}
}

func clearedNoticeCookie() *http.Cookie {
	return &http.Cookie{Name: noticeCookieName, Value: "", Path: "/login", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1}
}

func (g *gateway) refreshManagementAllowlistLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		if err := g.refreshManagementAllowlist(); err != nil {
			log.Printf("management allowlist refresh failed; keeping the last known policy: %v", err)
		}
	}
}

// refreshManagementAllowlist reads the operator-managed source policy from the
// authenticated control-plane status. The token is already held by the gateway; the
// status answer is bounded before decoding.
func (g *gateway) refreshManagementAllowlist() error {
	endpoint := *g.backend
	endpoint.Path = "/api/v1/status"
	endpoint.RawQuery = ""
	req, err := http.NewRequest(http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	req.Host = g.backend.Host
	req.Header.Set("Authorization", "Bearer "+g.backendToken)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return fmt.Errorf("backend status=%d", resp.StatusCode)
	}
	var payload struct {
		Settings struct {
			ManagementAllowlist []string `json:"management_allowlist"`
		} `json:"settings"`
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 8<<20))
	if err := decoder.Decode(&payload); err != nil {
		return fmt.Errorf("decode backend status: %w", err)
	}
	prefixes := make([]netip.Prefix, 0, len(payload.Settings.ManagementAllowlist))
	for _, raw := range payload.Settings.ManagementAllowlist {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			prefix, err := netip.ParsePrefix(entry)
			if err != nil {
				return fmt.Errorf("invalid management allowlist entry %q: %w", entry, err)
			}
			prefixes = append(prefixes, prefix)
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return fmt.Errorf("invalid management allowlist entry %q: %w", entry, err)
		}
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	g.allowlistMu.Lock()
	g.allowlist = prefixes
	g.allowlistEnforced = true
	g.allowlistMu.Unlock()
	if len(prefixes) == 0 {
		log.Printf("management allowlist is empty; public access denied")
	} else {
		log.Printf("management allowlist loaded: %d source prefix(es)", len(prefixes))
	}
	return nil
}

func (g *gateway) managementAllowed(remoteAddr string) bool {
	g.allowlistMu.RLock()
	enforced := g.allowlistEnforced
	prefixes := append([]netip.Prefix(nil), g.allowlist...)
	g.allowlistMu.RUnlock()
	if !enforced {
		return true
	}
	addr, err := netip.ParseAddr(clientIP(remoteAddr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// loginCopy carries every operator-visible string. The attested facts are part of it
// because they are content, not decoration: each one is something this gateway can prove
// about itself before any credential is presented, and an operator reading a trust
// boundary deserves to read it in their own language.
type loginCopy struct {
	// Identity and the single action.
	ProductSub, Title, Intro, Failed, Stale, PasswordLabel, Submit string
	// V7 lead statement, operator-gateway badge and password-field affordances.
	LeadStatement, LeadSub, Badge, TrustAria string
	ShowPassword, HidePassword, CapsLock     string
	// Attested facts, in the order a trust decision needs them.
	FactsHeading, HostLabel, HostNote                   string
	ChannelLabel, ChannelTLS, ChannelPlain, ChannelNote string
	GrantLabel, GrantValue, CustodyLabel, CustodyValue  string
	// Reference material.
	Support, SupportIntro, Footer string
}

func validLanguage(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "de", "en", "ru":
		return strings.ToLower(strings.TrimSpace(value))
	case "zh", "zh-cn", "zh_cn":
		return "zh-CN"
	default:
		return ""
	}
}

func loginLanguage(r *http.Request) string {
	if value := validLanguage(r.FormValue("lang")); value != "" {
		return value
	}
	if value := validLanguage(r.URL.Query().Get("lang")); value != "" {
		return value
	}
	if cookie, err := r.Cookie(languageCookieName); err == nil {
		if value := validLanguage(cookie.Value); value != "" {
			return value
		}
	}
	accept := strings.ToLower(r.Header.Get("Accept-Language"))
	if strings.HasPrefix(accept, "zh") || strings.Contains(accept, ",zh") {
		return "zh-CN"
	}
	if strings.HasPrefix(accept, "ru") || strings.Contains(accept, ",ru") {
		return "ru"
	}
	if strings.HasPrefix(accept, "en") || strings.Contains(accept, ",en") {
		return "en"
	}
	return "de"
}

func copyForLanguage(lang string) loginCopy {
	switch lang {
	case "en":
		return loginCopy{
			ProductSub: "Security Fabric Gateway", Title: "Operator access",
			Intro: "Prove your identity to reach the control plane on this node.", Failed: "Authentication failed. The attempt was recorded.",
			Stale:         "This sign-in page had expired. A fresh one has been issued - please try again.",
			PasswordLabel: "Operator password", Submit: "Unlock session →",
			LeadStatement: "Defense at the kernel level. Sovereign.",
			LeadSub:       "A two-layer hardened management gateway with post-quantum cryptography, real-time protection status and an unbroken chain of evidence — entirely local.",
			Badge:         "Operator gateway", TrustAria: "Security properties",
			ShowPassword: "Show password", HidePassword: "Hide password", CapsLock: "▲ Caps Lock is active",
			FactsHeading: "Attested at this boundary",
			HostLabel:    "Node", HostNote: "The address this gateway answers on.",
			ChannelLabel: "Channel", ChannelTLS: "TLS, certificate verified", ChannelPlain: "unencrypted transport",
			ChannelNote: "The transport this page was served over.",
			GrantLabel:  "Grants", GrantValue: "Control-plane access for this session, scoped to the actions your role allows.",
			CustodyLabel: "Custody", CustodyValue: "The session lives in a cookie on this host only. Nothing is sent to a third party.",
			Support:      "Support VisionGaiaTechnology",
			SupportIntro: "GeDefense is developed independently. Your support funds sovereign open-source security.",
			Footer:       "Local processing · No cloud dependency · No external assets",
		}
	case "ru":
		return loginCopy{
			ProductSub: "Шлюз безопасности", Title: "Доступ оператора",
			Intro: "Подтвердите личность для доступа к центру управления на этом узле.", Failed: "Ошибка авторизации. Попытка зафиксирована.",
			Stale:         "Страница входа устарела. Выдана новая - попробуйте ещё раз.",
			PasswordLabel: "Пароль оператора", Submit: "Разблокировать сеанс →",
			LeadStatement: "Защита на уровне ядра. Суверенно.",
			LeadSub:       "Двухслойно защищённый шлюз управления с постквантовой криптографией, защитой в реальном времени и непрерывной цепочкой доказательств — полностью локально.",
			Badge:         "Шлюз оператора", TrustAria: "Свойства безопасности",
			ShowPassword: "Показать пароль", HidePassword: "Скрыть пароль", CapsLock: "▲ Включена фиксация заглавных (Caps Lock)",
			FactsHeading: "Подтверждено на этой границе",
			HostLabel:    "Узел", HostNote: "Адрес, на котором отвечает этот шлюз.",
			ChannelLabel: "Канал", ChannelTLS: "TLS, сертификат проверен", ChannelPlain: "незашифрованный канал",
			ChannelNote: "Транспорт, по которому отдана эта страница.",
			GrantLabel:  "Права", GrantValue: "Доступ к центру управления на время сессии, в пределах вашей роли.",
			CustodyLabel: "Хранение", CustodyValue: "Сессия хранится в cookie только на этом узле. Данные не передаются третьим лицам.",
			Support:      "Поддержать VisionGaiaTechnology",
			SupportIntro: "GeDefense развивается независимо. Поддержка финансирует суверенную безопасность с открытым кодом.",
			Footer:       "Локальная обработка · Без облака · Без внешних ресурсов",
		}
	case "zh", "zh-CN", "zh-cn":
		return loginCopy{
			ProductSub: "安全网关", Title: "操作员访问",
			Intro: "验证身份以访问本节点上的控制平面。", Failed: "身份验证失败。本次尝试已被记录。",
			Stale:         "此登录页面已过期。已签发新页面——请重试。",
			PasswordLabel: "操作员密码", Submit: "解锁会话 →",
			LeadStatement: "内核级防御。主权自主。",
			LeadSub:       "双层加固的管理网关，具备后量子密码学、实时防护状态与完整证据链——完全本地运行。",
			Badge:         "操作员网关", TrustAria: "安全特性",
			ShowPassword: "显示密码", HidePassword: "隐藏密码", CapsLock: "▲ 大写锁定（Caps Lock）已开启",
			FactsHeading: "此边界已确认的事实",
			HostLabel:    "节点", HostNote: "此网关应答的地址。",
			ChannelLabel: "通道", ChannelTLS: "TLS，证书已验证", ChannelPlain: "未加密传输",
			ChannelNote: "提供此页面所用的传输方式。",
			GrantLabel:  "权限", GrantValue: "本次会话可访问控制平面，范围限于你角色允许的操作。",
			CustodyLabel: "存储", CustodyValue: "会话仅保存在本节点的 Cookie 中，不会发送给第三方。",
			Support:      "支持 VisionGaiaTechnology",
			SupportIntro: "GeDefense 独立开发。您的支持将资助主权开源安全。",
			Footer:       "本地处理 · 无云依赖 · 零外部资产",
		}
	default:
		return loginCopy{
			ProductSub: "Security Fabric Gateway", Title: "Operator-Zugang",
			Intro: "Weise dich aus, um die Control Plane auf diesem Knoten zu erreichen.", Failed: "Anmeldung fehlgeschlagen. Der Versuch wurde aufgezeichnet.",
			Stale:         "Diese Anmeldeseite war abgelaufen. Eine neue wurde ausgestellt - bitte erneut versuchen.",
			PasswordLabel: "Operator-Passwort", Submit: "Sitzung entsperren →",
			LeadStatement: "Verteidigung auf Kernel-Ebene. Souverän.",
			LeadSub:       "Zweischichtig gesichertes Management-Gateway mit Post-Quantum-Kryptografie, Echtzeit-Schutzstatus und lückenloser Beweiskette — komplett lokal.",
			Badge:         "Operator-Gateway", TrustAria: "Sicherheitsmerkmale",
			ShowPassword: "Passwort anzeigen", HidePassword: "Passwort verbergen", CapsLock: "▲ Feststelltaste (Caps Lock) ist aktiv",
			FactsHeading: "An dieser Grenze belegt",
			HostLabel:    "Knoten", HostNote: "Die Adresse, auf der dieses Gateway antwortet.",
			ChannelLabel: "Kanal", ChannelTLS: "TLS, Zertifikat geprüft", ChannelPlain: "unverschlüsselt",
			ChannelNote: "Der Transport, über den diese Seite ausgeliefert wurde.",
			GrantLabel:  "Umfang", GrantValue: "Zugang zur Control Plane für diese Sitzung, begrenzt auf die Aktionen deiner Rolle.",
			CustodyLabel: "Verwahrung", CustodyValue: "Die Sitzung liegt in einem Cookie ausschließlich auf diesem Knoten. Nichts geht an Dritte.",
			Support:      "VisionGaiaTechnology unterstützen",
			SupportIntro: "GeDefense wird unabhängig entwickelt. Deine Unterstützung finanziert souveräne Open-Source-Sicherheit.",
			Footer:       "Lokale Verarbeitung · Keine Cloud-Abhängigkeit · Keine externen Assets",
		}
	}
}

// loginToken returns the sign-in form token for this browser, reusing the one it already
// holds instead of minting a new one for every page view.
//
// Rotating the token per view turned the cookie into a single shared slot. Any second
// request for the sign-in page overwrote it - the language links the page itself carries
// are enough, because browsers prefetch and prerender them, and a second tab or a
// back/forward restore does the same - and the form the operator was looking at silently
// became stale. Submitting then compared a freshly written cookie against the token that
// page had been rendered with, which is how an operator who did nothing wrong was refused,
// and why reloading could not clear it. A third-party page could break an in-progress
// sign-in the same way, with nothing more than an <img> pointing at this endpoint.
//
// Reuse costs nothing in protection. The token is 24 random bytes bound to an HttpOnly,
// Secure, SameSite=Strict, host-only cookie that no other site can read or set, so a
// cross-site page can neither learn it nor supply it. Rotation was never what defended the
// form; the binding is.
func (g *gateway) loginToken(w http.ResponseWriter, r *http.Request) (string, error) {
	csrf := ""
	if c, err := r.Cookie(csrfCookieName); err == nil && validLoginToken(c.Value) {
		csrf = c.Value
	} else {
		fresh, err := randomToken(24)
		if err != nil {
			return "", err
		}
		csrf = fresh
	}
	// The lifetime is refreshed on every view, so a page that is opened, left and returned
	// to still submits. It bounds how long a rendered form stays usable; it is not what
	// protects it.
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: csrf, Path: "/login", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: loginCSRFMaxAgeSeconds})
	return csrf, nil
}

// validLoginToken accepts only the shape randomToken produces. Anything else is a value
// this host did not issue, and reusing it would put a token in the form that nothing
// meaningful can be compared against.
func validLoginToken(value string) bool {
	if len(value) != 32 {
		return false
	}
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func (g *gateway) loginPage(w http.ResponseWriter, r *http.Request) {
	if g.validSession(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	lang := loginLanguage(r)
	if r.URL.Query().Get("lang") != "" {
		http.SetCookie(w, &http.Cookie{Name: languageCookieName, Value: lang, Path: "/", Secure: true, HttpOnly: false, SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 60 * 60})
	}
	csrf, err := g.loginToken(w, r)
	if err != nil {
		http.Error(w, "temporary failure", http.StatusServiceUnavailable)
		return
	}
	nonce, _ := randomToken(18)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Language", lang)
	// V7: the stylesheet is external (/assets/v7-themes.css) in addition to the
	// nonce-bound inline login style, the scripts are external (/assets/v7-*.js),
	// and the grain/watermark may carry data: URLs. Everything else stays denied and
	// no inline script, inline handler or eval is permitted.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'nonce-"+nonce+"'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	// The reason travels with the request that produced it and is consumed here, so it is
	// shown once and a reload starts from a clean page.
	notice := ""
	if c, err := r.Cookie(noticeCookieName); err == nil {
		notice = c.Value
	}
	http.SetCookie(w, clearedNoticeCookie())
	data := struct {
		CSRF, Nonce, Host, Lang, ProductVersion string
		Copy                                    loginCopy
		Failed                                  bool
		Stale                                   bool
		// Secure reports the transport this page was actually served over. The page
		// states what it observed rather than asserting a policy, because a claim about
		// TLS that is not read from the connection is worth nothing at a trust boundary.
		Secure bool
	}{CSRF: csrf, Nonce: nonce, Host: g.publicHost, Lang: lang, ProductVersion: strings.TrimSuffix(version, "-access"), Copy: copyForLanguage(lang), Failed: notice == noticeFailed, Stale: notice == noticeStale, Secure: r.TLS != nil}
	// The issued fingerprint is what makes a later rejection diagnosable. Without it the
	// log says a token did not match; with it the log says whether the form carried the
	// token this host just issued, which separates a stale page from a missing cookie.
	log.Printf("login page rendered remote=%q host=%q csrf_fp=%s stale=%t", clientIP(r.RemoteAddr), r.Host, fingerprint(csrf), data.Stale)
	if err := loginTemplate.Execute(w, data); err != nil {
		log.Printf("login template: %v", err)
	}
}

// fingerprint names a token in the log without writing it down. Eight hex characters of
// its SHA-256 tell two values apart, and a 24-byte random token is not recoverable from
// that prefix. It exists because the log has to answer "were these the same value?" about
// secrets it must not contain.
func fingerprint(value string) string {
	if value == "" {
		return "-"
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:4])
}

// cookieNames lists which cookies arrived, never what they carried. A rejection caused by
// a cookie the browser did not send looks identical to one caused by a cookie it sent with
// an old value, and the two have different causes and different remedies.
func cookieNames(r *http.Request) string {
	cookies := r.Cookies()
	names := make([]string, 0, len(cookies))
	for _, c := range cookies {
		names = append(names, c.Name)
	}
	return strings.Join(names, ",")
}

func (g *gateway) login(w http.ResponseWriter, r *http.Request) {
	// Login CSRF is enforced by a random synchronizer token stored in an
	// HttpOnly, SameSite cookie and mirrored in the form. Some browsers use an
	// opaque Origin after accepting a self-signed IP certificate. Reject only
	// requests explicitly marked cross-site; do not make the certificate
	// interstitial an authentication oracle.
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		log.Printf("login rejected: cross-site request remote=%q origin=%q", clientIP(r.RemoteAddr), r.Header.Get("Origin"))
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && origin != "null" && !g.sameOrigin(r) {
		log.Printf("login rejected: origin mismatch remote=%q origin=%q host=%q", clientIP(r.RemoteAddr), origin, r.Host)
		http.Error(w, "request rejected", http.StatusForbidden)
		return
	}
	ip := clientIP(r.RemoteAddr)
	now := time.Now()
	if !g.limiter.allow(ip, now) {
		g.reportAuthDenial(r, "sign-in source temporarily locked after repeated failures")
		w.Header().Set("Retry-After", "900")
		http.Error(w, "login temporarily locked", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	csrfCookie, csrfErr := r.Cookie(csrfCookieName)
	csrfCookieValue := ""
	if csrfErr == nil && csrfCookie != nil {
		csrfCookieValue = csrfCookie.Value
	}
	csrfForm := r.Form.Get("csrf")
	csrfErrText := ""
	if csrfErr != nil {
		csrfErrText = csrfErr.Error()
	}
	if csrfErr != nil || csrfCookieValue == "" || subtle.ConstantTimeCompare([]byte(csrfCookieValue), []byte(csrfForm)) != 1 {
		// A stale form is sent back to a fresh one rather than refused outright.
		//
		// This used to return a bare 403 reading "request rejected", which is what an
		// operator saw after leaving the sign-in page open and coming back to it. The
		// message named neither the cause nor a way out, and the only recovery was to
		// guess that reloading the page would help. The page they land on carries a new
		// token, so reloading is exactly what it does - the difference is that it now
		// says so.
		//
		// The rejection itself is unchanged: without a matching token the request is not
		// authenticated, and no password is read.
		// A rejection is only actionable if it says which of the two it was. The
		// distinction that matters is "the browser sent no cookie" against "the browser
		// sent a value that no longer matches", because the first is a cookie-storage or
		// transport problem and the second is a stale or duplicated form. The token is
		// never written to the log; eight hex characters of its digest separate two
		// values without being recoverable, and the cookie names carry no secret.
		log.Printf("login rejected: csrf token rejected remote=%q host=%q cookie_error=%q cookie_present=%t cookie_len=%d cookie_fp=%s form_len=%d form_fp=%s received_cookies=%q raw_cookie_len=%d sec_fetch_site=%q origin=%q user_agent=%q",
			clientIP(r.RemoteAddr), r.Host, csrfErrText, csrfCookieValue != "",
			len(csrfCookieValue), fingerprint(csrfCookieValue),
			len(csrfForm), fingerprint(csrfForm),
			cookieNames(r), len(r.Header.Get("Cookie")),
			r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Origin"), r.Header.Get("User-Agent"))
		http.SetCookie(w, noticeCookie(noticeStale))
		http.Redirect(w, r, "/login?lang="+loginLanguage(r), http.StatusSeeOther)
		return
	}
	password := []byte(r.Form.Get("password"))
	ok, kdfErr := g.verifyPasswordGated(r.Context(), ip, password)
	if kdfErr != nil {
		zero(password)
		if errors.Is(kdfErr, context.Canceled) || errors.Is(kdfErr, context.DeadlineExceeded) {
			// The client is already gone; the gate has released its reservation.
			return
		}
		status := http.StatusServiceUnavailable
		if errors.Is(kdfErr, errKDFIdentityBusy) {
			status = http.StatusTooManyRequests
		}
		log.Printf("login deferred: password verification admission rejected remote=%q reason=%q", ip, kdfErr)
		w.Header().Set("Retry-After", "2")
		http.Error(w, "sign-in verification capacity is saturated; retry shortly", status)
		return
	}
	if !ok {
		zero(password)
		g.limiter.fail(ip, now)
		g.reportAuthDenial(r, "operator password rejected")
		// A distributed flood is slowed on the failure path only: a clean operator never
		// inherits another source's lockout (F-08 / G-WEB-04).
		delay := 250 * time.Millisecond
		if pressure := g.limiter.pressure(now); pressure > 50 {
			delay = 500 * time.Millisecond
		}
		time.Sleep(delay)
		lang := loginLanguage(r)
		http.SetCookie(w, noticeCookie(noticeFailed))
		http.Redirect(w, r, "/login?lang="+lang, http.StatusSeeOther)
		return
	}
	g.passwordMu.RLock()
	needMigration := g.password.algorithm != "argon2id" && g.passwordPath != ""
	g.passwordMu.RUnlock()
	if needMigration {
		if migrated, err := persistAndParseArgon2PasswordRecord(g.passwordPath, password); err != nil {
			log.Printf("password record migration to Argon2id failed: %v", err)
		} else {
			g.passwordMu.Lock()
			g.password = migrated
			g.passwordMu.Unlock()
			log.Printf("password record migrated to Argon2id")
		}
	}
	zero(password)
	g.limiter.success(ip)
	g.ensureSessions()
	session, err := g.sessions.create(now.Add(sessionAbsoluteLifetime))
	if err != nil {
		http.Error(w, "temporary failure", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, g.sessionCookie(session))
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: "", Path: "/login", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
	lang := loginLanguage(r)
	http.SetCookie(w, &http.Cookie{Name: languageCookieName, Value: lang, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 60 * 60})
	http.Redirect(w, r, "/?lang="+lang, http.StatusSeeOther)
}

func (g *gateway) logout(w http.ResponseWriter, r *http.Request) {
	if !g.sameOriginRequired(r) {
		http.Error(w, "origin rejected", http.StatusForbidden)
		return
	}
	// Logout must revoke the server-side record, not only delete the browser cookie: a
	// copied cookie would otherwise stay valid for its whole lifetime (F-09 / CHAIN-007).
	if id, _, ok := g.parseSessionCookie(r); ok {
		g.ensureSessions()
		if session, live := g.sessions.validate(id); live {
			g.sessions.revoke(session)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0)})
	http.SetCookie(w, &http.Cookie{Name: "vgt_gedefense_session", Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0)})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (g *gateway) protectedProxy(w http.ResponseWriter, r *http.Request) {
	// The V7 sign-in document loads four same-origin assets before a session can
	// exist. They are the only paths this catch-all handler serves without a
	// session; loginAssetForRequest accepts the exact, query-free allowlist paths
	// and everything else - including every other /assets/ path - falls through to
	// the session gate below.
	if spec, ok := loginAssetForRequest(r); ok {
		g.serveLoginAsset(w, r, spec)
		return
	}
	session, ok := g.validateSession(w, r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	// The public origin is validated here, never by the internal backend.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !g.sameOriginRequired(r) {
		log.Printf("protected origin rejected method=%q path=%q remote=%q origin=%q host=%q sec_fetch_site=%q", r.Method, r.URL.Path, clientIP(r.RemoteAddr), r.Header.Get("Origin"), r.Host, r.Header.Get("Sec-Fetch-Site"))
		g.reportAuthDenial(r, "protected mutation origin rejected")
		http.Error(w, "origin rejected", http.StatusForbidden)
		return
	}
	ctx := context.WithValue(r.Context(), gatewaySessionContextKey{}, session.id)
	// V6.3.0 AP-9 (R6): a one-time step-up proof elevates exactly one critical
	// request. It is refused on any other route instead of being silently consumed,
	// so a browser cannot burn the capability on the wrong call, and the gateway
	// never attaches a role claim the control plane does not classify as critical.
	critical := gatewayCriticalRouteRequest(r)
	if !critical && strings.TrimSpace(r.Header.Get(gatewayStepUpProofHeader)) != "" {
		log.Printf("step-up proof refused on non-critical route method=%q path=%q session=%s", r.Method, r.URL.Path, shortSessionID(session.id))
		writeGatewayJSONError(w, http.StatusBadRequest, "a step-up proof is only accepted for a critical action")
		return
	}
	if critical {
		claim, handled := g.criticalClaimForRequest(w, r, session)
		if handled {
			if claim.Role == "" {
				// The refusal has already been written (invalid, expired, replayed
				// or session-mismatched proof).
				return
			}
			ctx = context.WithValue(ctx, gatewayCriticalClaimKey{}, claim)
		}
	}
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (g *gateway) sameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	return g.allowHost(parsed.Host)
}

func (g *gateway) sameOriginRequired(r *http.Request) bool {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
		if strings.EqualFold(sfs, "cross-site") || strings.EqualFold(sfs, "same-site") {
			return false
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" || origin == "null" {
		return false
	}
	return g.sameOrigin(r)
}

func (g *gateway) issueSession(exp time.Time) (string, error) {
	g.ensureSessions()
	session, err := g.sessions.create(exp)
	if err != nil {
		return "", err
	}
	return g.signSessionPayload(g.sessionCookiePayload(session)), nil
}

// validSession reports whether the request carries a live, server-side session. Rotation is
// performed by validateSession where a response writer is available.
func (g *gateway) validSession(r *http.Request) bool {
	_, ok := g.validateSession(nil, r)
	return ok
}

// reportAuthDenial forwards a public sign-in failure to the control plane so it lands in
// the signed evidence trail (F-19). The gateway is the only component that sees the public
// source address at this boundary. Reporting is best-effort and de-duplicated: a failed
// sign-in is still the primary response even if the audit report cannot be delivered.
func (g *gateway) reportAuthDenial(r *http.Request, reason string) {
	remote := clientIP(r.RemoteAddr)
	now := time.Now()
	g.denialMu.Lock()
	if now.Sub(g.lastDenialReport) < 2*time.Second {
		g.denialMu.Unlock()
		return
	}
	g.lastDenialReport = now
	g.denialMu.Unlock()
	payload, err := json.Marshal(map[string]string{"remote": remote, "reason": reason})
	if err != nil {
		return
	}
	go func() {
		req, err := http.NewRequest(http.MethodPost, g.backend.String()+"/api/v1/gateway/auth-denials", strings.NewReader(string(payload)))
		if err != nil {
			return
		}
		req.Header.Set("Authorization", "Bearer "+g.backendToken)
		req.Header.Set("Content-Type", "application/json")
		requestID, err := randomToken(24)
		if err != nil {
			return
		}
		req.Header.Set("X-VGT-Request-ID", requestID)
		client := &http.Client{Timeout: 3 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("gateway auth-denial evidence unavailable: %v", err)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
	}()
}

func (g *gateway) selfTestBackend() error {
	endpoint := *g.backend
	endpoint.Path = "/api/v1/status"
	req, err := http.NewRequest(http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	req.Host = g.backend.Host
	req.Header.Set("Authorization", "Bearer "+g.backendToken)
	req.Header.Set("Origin", g.publicOrigin)
	// Apply exactly the same trust-boundary cleanup as the reverse proxy.
	req.Header.Del("Origin")
	req.Header.Del("Referer")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("backend status=%d body=%q", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

var loginTemplate = template.Must(template.New("login").Parse(`<!doctype html>
<html lang="{{.Lang}}" data-v7-theme="obsidian-champagne" data-v7-logo="/gateway/logo.png"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#06050B">
<title>GeDefense {{.ProductVersion}} · VisionGaiaTechnology</title>
<style nonce="{{.Nonce}}">
/* VGT Glass Amethyst — V7 sign-in, ported from login-v7-v2-reference.html.
   Sovereign-gold V7 beside the mark, strong lead typography, the Sir Du smoke-glass
   stage with a counter-rotating vault seal, and a static trust strip. The V7 theme
   tokens and micro-grain arrive from /assets/v7-themes.css; the Classic 6.4.5 blue
   fallback below keeps the login coherent when the operator removes data-v7-theme. */
:root {
  color-scheme: dark;
  font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  --lg-accent: var(--v7-accent, #A78BFA);
  --lg-accent-2: var(--v7-accent-2, #DFC498);
  --lg-text: #F2F0F9;
  --lg-bright: #FAF9FF;
  --lg-muted: #9A95B0;
  --lg-dim: #6B6682;
  --lg-green: #34D399;
  --lg-gold: #F7DFA0;
  --lg-amber: #F4C76A;
  --lg-red: #FF647C;
  --lg-hair: rgba(255, 255, 255, 0.08);
  --lg-hair-soft: rgba(255, 255, 255, 0.055);
  --lg-act-a: rgba(16, 13, 28, 0.72);
  --lg-act-b: rgba(10, 8, 18, 0.82);
  --lg-field: rgba(7, 6, 14, 0.78);
}
/* Classic 6.4.5 fallback. The switcher removes data-v7-theme for the original
   design and writes the operator's chosen accent inline, so custom accents still
   win while the untouched default is the familiar blue command-center palette. */
html:not([data-v7-theme]) {
  --v7-accent: #4CC9FF;
  --v7-accent-2: #E7BD57;
  --lg-accent: var(--v7-accent, #4CC9FF);
  --lg-accent-2: var(--v7-accent-2, #E7BD57);
  --lg-text: #E9F5FB;
  --lg-bright: #E9F5FB;
  --lg-muted: #7D95A6;
  --lg-dim: #5B7183;
  --lg-green: #37D9AE;
  --lg-gold: #F7DFA0;
  --lg-amber: #F4C76A;
  --lg-red: #FF647C;
  --lg-hair: rgba(126, 196, 232, 0.12);
  --lg-hair-soft: rgba(126, 196, 232, 0.10);
  --lg-act-a: rgba(7, 15, 23, 0.96);
  --lg-act-b: rgba(4, 10, 17, 0.94);
  --lg-field: #061019;
}
* { box-sizing: border-box; }
html, body { height: 100%; margin: 0; }
body {
  min-height: 100vh;
  color: var(--lg-text);
  font-size: 16px;
  background-color: #04080d;
  background-image: radial-gradient(130% 100% at 6% 0%, rgba(22, 70, 99, 0.26), transparent 58%);
  -webkit-font-smoothing: antialiased;
  overflow-x: hidden;
}
.shell {
  min-height: 100vh;
  display: grid;
  grid-template-columns: minmax(0, 1.25fr) minmax(410px, 490px);
  position: relative;
  z-index: 1;
}
.plane { display: flex; flex-direction: column; padding: clamp(32px, 4.6vw, 64px); }
.attest { position: relative; justify-content: space-between; gap: 24px; background: transparent; }

/* ---------- LEFT: ATTESTATION & SIR DU STAGE ---------- */
/* 1. Brand with the brushed Sovereign-Gold V7 badge. */
.brand { display: flex; align-items: center; gap: 16px; }
.mark {
  width: 54px;
  height: 50px;
  flex: 0 0 54px;
  display: block;
  object-fit: contain;
  filter: drop-shadow(0 10px 22px rgba(0, 0, 0, 0.52));
}
.brand-title-row { display: flex; align-items: center; gap: 10px; }
.brand strong {
  display: block;
  font-size: 1.56rem;
  font-weight: 690;
  letter-spacing: -0.032em;
  color: var(--lg-bright);
}
.brand .v7-gold {
  display: inline-flex;
  align-items: center;
  padding: 3px 9px;
  border-radius: 7px;
  font-size: 0.7rem;
  font-weight: 820;
  letter-spacing: 0.11em;
  line-height: 1.25;
  color: var(--lg-gold);
  background: linear-gradient(180deg, rgba(245, 208, 120, 0.25) 0%, rgba(196, 146, 52, 0.14) 100%);
  border: 1px solid rgba(235, 192, 92, 0.58);
  box-shadow: inset 0 1px 0 rgba(255, 240, 196, 0.42), 0 0 16px rgba(230, 182, 76, 0.24);
  text-shadow: 0 0 10px rgba(245, 202, 102, 0.35);
}
.brand .brand-edition-badge {
  display: inline-flex;
  align-items: center;
  margin-top: 6px;
  padding: 2px 8px;
  border-radius: 5px;
  font-size: 0.62rem;
  font-weight: 700;
  letter-spacing: 0.085em;
  line-height: 1.28;
  text-transform: uppercase;
  color: color-mix(in srgb, var(--lg-accent-2, #DFC498) 92%, #ffffff 8%);
  background: color-mix(in srgb, var(--lg-accent-2, #DFC498) 11%, rgba(255, 255, 255, 0.03));
  border: 1px solid color-mix(in srgb, var(--lg-accent-2, #DFC498) 32%, transparent);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
  white-space: nowrap;
}
.brand small {
  display: block;
  color: var(--lg-dim);
  font-size: 0.74rem;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  margin-top: 4px;
}

.attest-main {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(240px, 320px);
  gap: clamp(28px, 3.8vw, 60px);
  align-items: center;
  flex: 1;
  min-height: 0;
  margin: 12px 0;
}
.lead-statement {
  margin: 0 0 10px;
  font-size: clamp(1.72rem, 2.7vw, 2.48rem);
  font-weight: 660;
  letter-spacing: -0.036em;
  line-height: 1.1;
  color: var(--lg-bright);
  max-width: 18ch;
}
.lead-sub {
  margin: 0 0 28px;
  font-size: 0.9rem;
  line-height: 1.58;
  color: var(--lg-muted);
  max-width: 48ch;
}

/* Attested live facts, in the order a trust decision needs them. */
.facts { max-width: 600px; }
.facts h2 {
  margin: 0 0 14px;
  color: var(--lg-accent-2);
  color: color-mix(in srgb, var(--lg-accent-2) 82%, var(--lg-muted));
  font-size: 0.6rem;
  font-weight: 760;
  letter-spacing: 0.17em;
  text-transform: uppercase;
}
.facts dl { margin: 0; }
.fact {
  display: grid;
  grid-template-columns: 112px minmax(0, 1fr);
  gap: 18px;
  align-items: baseline;
  padding: 13px 0;
  border-top: 1px solid var(--lg-hair-soft);
}
.fact:last-child { border-bottom: 1px solid var(--lg-hair-soft); }
.fact dt { color: var(--lg-dim); font-size: 0.58rem; font-weight: 740; letter-spacing: 0.14em; text-transform: uppercase; }
.fact dd { margin: 0; min-width: 0; font-size: 0.89rem; line-height: 1.48; color: var(--lg-text); }
.fact dd small { display: block; color: var(--lg-muted); font-size: 0.74rem; margin-top: 2px; line-height: 1.45; }
.fact code {
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  font-size: 0.82rem;
  color: var(--lg-accent);
  color: color-mix(in srgb, var(--lg-accent) 78%, #FFFFFF);
  overflow-wrap: anywhere;
}
.fact dd[data-channel="secure"] { color: var(--lg-green); font-weight: 580; }
.fact dd[data-channel="plain"] { color: var(--lg-amber); font-weight: 580; }

/* 2. & 3. Architectural Sir Du smoke-glass stage with the subtle counter-rotating vault seal. */
.mascot-stage {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 36px 24px 26px;
  border-radius: 26px;
  border: 1px solid rgba(255, 255, 255, 0.08);
  border-top-color: rgba(255, 255, 255, 0.16);
  background:
    radial-gradient(240px 220px at 50% 42%, rgba(167, 139, 250, 0.22), transparent 72%),
    radial-gradient(190px 100px at 50% 82%, rgba(223, 196, 152, 0.15), transparent 75%),
    linear-gradient(180deg, rgba(22, 18, 36, 0.42), rgba(10, 8, 18, 0.62));
  background:
    radial-gradient(240px 220px at 50% 42%, color-mix(in srgb, var(--lg-accent) 22%, transparent), transparent 72%),
    radial-gradient(190px 100px at 50% 82%, color-mix(in srgb, var(--lg-accent-2) 15%, transparent), transparent 75%),
    linear-gradient(180deg, rgba(22, 18, 36, 0.42), rgba(10, 8, 18, 0.62));
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.12), 0 28px 70px -28px rgba(0, 0, 0, 0.85);
  backdrop-filter: blur(18px) saturate(125%);
  -webkit-backdrop-filter: blur(18px) saturate(125%);
  overflow: hidden;
}
.mascot-stage::before {
  content: "";
  position: absolute;
  top: 0;
  left: 16%;
  right: 16%;
  height: 1px;
  pointer-events: none;
  background: linear-gradient(90deg, transparent, rgba(223, 196, 152, 0.55), transparent);
  background: linear-gradient(90deg, transparent, color-mix(in srgb, var(--lg-accent-2) 55%, rgba(255, 255, 255, 0.4)), transparent);
}
.vault-seal {
  position: absolute;
  top: 50%;
  left: 50%;
  width: 280px;
  height: 280px;
  transform: translate(-50%, -54%);
  pointer-events: none;
  opacity: 0.45;
}
.vault-ring-outer {
  fill: none;
  stroke: rgba(167, 139, 250, 0.42);
  stroke: color-mix(in srgb, var(--lg-accent) 40%, rgba(255, 255, 255, 0.12));
  stroke-width: 1;
  stroke-dasharray: 2 10;
  transform-origin: center;
  animation: lg-orbit 68s linear infinite;
}
.vault-ring-inner {
  fill: none;
  stroke: rgba(223, 196, 152, 0.3);
  stroke: color-mix(in srgb, var(--lg-accent-2) 34%, transparent);
  stroke-width: 0.9;
  stroke-dasharray: 36 18;
  transform-origin: center;
  animation: lg-orbit-rev 52s linear infinite;
}
@keyframes lg-orbit { to { transform: rotate(360deg); } }
@keyframes lg-orbit-rev { to { transform: rotate(-360deg); } }

.mascot {
  position: relative;
  z-index: 1;
  margin: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}
.mascot img {
  display: block;
  width: 224px;
  max-width: 100%;
  height: auto;
  max-height: 270px;
  object-fit: contain;
  filter: drop-shadow(0 22px 30px rgba(0, 0, 0, 0.58));
}
.mascot-plinth {
  width: 132px;
  height: 12px;
  border-radius: 50%;
  margin-top: -12px;
  background: radial-gradient(ellipse at center, rgba(167, 139, 250, 0.34) 0%, transparent 72%);
  background: radial-gradient(ellipse at center, color-mix(in srgb, var(--lg-accent) 34%, rgba(0, 0, 0, 0.8)) 0%, transparent 72%);
  filter: blur(4px);
}
.mascot figcaption {
  margin-top: 4px;
  font-size: 0.58rem;
  font-weight: 780;
  letter-spacing: 0.3em;
  text-transform: uppercase;
  color: var(--lg-dim);
}

/* 4. Static trust strip: cryptographic facts only, never live system data. */
.trust-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0;
  padding-top: 16px;
  border-top: 1px solid var(--lg-hair-soft);
}
.trust-item {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 2px 18px;
  border-left: 1px solid var(--lg-hair-soft);
  font-size: 0.68rem;
  color: var(--lg-muted);
  letter-spacing: 0.02em;
}
.trust-item:first-child { padding-left: 0; border-left: 0; }
.trust-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--lg-green);
  box-shadow: 0 0 8px rgba(52, 211, 153, 0.55);
  flex-shrink: 0;
}
.trust-dot.gold { background: var(--lg-gold); box-shadow: 0 0 8px rgba(247, 223, 160, 0.45); }
.trust-dot.accent { background: var(--lg-accent); box-shadow: 0 0 8px var(--lg-accent); }
.attest-foot { margin: 10px 0 0; color: var(--lg-dim); font-size: 0.68rem; letter-spacing: 0.02em; }

/* ---------- RIGHT: OPERATOR TERMINAL ---------- */
.act {
  position: relative;
  background: linear-gradient(180deg, var(--lg-act-a), var(--lg-act-b));
  background:
    radial-gradient(420px 260px at 50% -10%, color-mix(in srgb, var(--lg-accent) 16%, transparent), transparent 70%),
    linear-gradient(180deg, rgba(16, 13, 28, 0.78), rgba(9, 7, 16, 0.88));
  border-left: 1px solid var(--lg-hair);
  box-shadow: inset 1px 0 0 rgba(255, 255, 255, 0.05), -26px 0 68px rgba(0, 0, 0, 0.52);
  backdrop-filter: blur(28px) saturate(135%);
  -webkit-backdrop-filter: blur(28px) saturate(135%);
  gap: 0;
}
.act::before {
  content: "";
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 1px;
  pointer-events: none;
  background: linear-gradient(90deg, transparent, rgba(167, 139, 250, 0.42), transparent);
  background: linear-gradient(90deg, transparent, color-mix(in srgb, var(--lg-accent) 52%, rgba(255, 255, 255, 0.34)), transparent);
}

.lang { display: flex; gap: 4px; justify-content: flex-end; margin: 0 0 24px; }
.lang a {
  color: var(--lg-dim);
  text-decoration: none;
  border: 1px solid transparent;
  border-radius: 7px;
  padding: 5px 10px;
  font-size: 0.66rem;
  font-weight: 680;
  letter-spacing: 0.05em;
}
.lang a:hover { color: var(--lg-text); border-color: var(--lg-hair); }
.lang a.active {
  color: var(--lg-bright);
  border-color: rgba(167, 139, 250, 0.38);
  border-color: color-mix(in srgb, var(--lg-accent) 38%, transparent);
  background: rgba(167, 139, 250, 0.13);
  background: color-mix(in srgb, var(--lg-accent) 13%, transparent);
}
.lang a:focus-visible { outline: 2px solid var(--lg-accent); outline-offset: 2px; }

.act-body { margin: auto 0; padding: 20px 0; }
.terminal-badge {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 10px;
  border-radius: 999px;
  margin-bottom: 14px;
  font-size: 0.58rem;
  font-weight: 760;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  color: var(--lg-accent-2);
  color: color-mix(in srgb, var(--lg-accent-2) 86%, #FFFFFF);
  border: 1px solid rgba(223, 196, 152, 0.32);
  border-color: color-mix(in srgb, var(--lg-accent-2) 32%, transparent);
  background: rgba(223, 196, 152, 0.10);
  background: color-mix(in srgb, var(--lg-accent-2) 10%, transparent);
}
.terminal-badge svg {
  width: 11px;
  height: 11px;
  fill: none;
  stroke: currentColor;
  stroke-width: 2.1;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.act h1 {
  margin: 0;
  font-size: 1.88rem;
  font-weight: 670;
  letter-spacing: -0.034em;
  color: var(--lg-bright);
}
.act .intro { margin: 10px 0 0; color: var(--lg-muted); font-size: 0.85rem; line-height: 1.6; }
.act-body form { display: flex; flex-direction: column; gap: 16px; margin: 28px 0 0; }
.field { display: flex; flex-direction: column; gap: 8px; }
.field label {
  color: var(--lg-muted);
  font-size: 0.61rem;
  font-weight: 740;
  letter-spacing: 0.14em;
  text-transform: uppercase;
}
.pw-wrap { position: relative; display: flex; align-items: center; }
.pw-wrap input {
  width: 100%;
  height: 50px;
  border-radius: 11px;
  border: 1px solid rgba(255, 255, 255, 0.12);
  background: var(--lg-field);
  color: var(--lg-bright);
  padding: 0 46px 0 15px;
  font-size: 0.95rem;
  font-family: inherit;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
  transition: border-color 0.16s ease, box-shadow 0.16s ease;
}
.pw-wrap input:focus {
  border-color: rgba(167, 139, 250, 0.68);
  border-color: color-mix(in srgb, var(--lg-accent) 68%, transparent);
  outline: none;
  box-shadow: 0 0 0 3px rgba(167, 139, 250, 0.18), inset 0 1px 0 rgba(255, 255, 255, 0.08);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--lg-accent) 18%, transparent), inset 0 1px 0 rgba(255, 255, 255, 0.08);
}
.pw-eye {
  position: absolute;
  right: 8px;
  width: 34px;
  height: 34px;
  display: grid;
  place-items: center;
  border-radius: 8px;
  border: 0;
  background: transparent;
  color: var(--lg-dim);
  cursor: pointer;
  padding: 0;
  font-family: inherit;
}
.pw-eye:hover { color: var(--lg-bright); background: rgba(255, 255, 255, 0.06); }
.pw-eye:focus-visible { outline: 2px solid var(--lg-accent); outline-offset: 2px; color: var(--lg-bright); }
.pw-eye svg {
  width: 17px;
  height: 17px;
  fill: none;
  stroke: currentColor;
  stroke-width: 1.9;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.caps-hint {
  margin: 0;
  font-size: 0.7rem;
  color: #F3D08E;
  display: flex;
  align-items: center;
  gap: 6px;
}
.caps-hint[hidden] { display: none !important; }

/* The single action: cut amethyst with a top specular and a soft accent shadow. */
button.lg-submit {
  height: 50px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 9px;
  border-radius: 11px;
  border: 1px solid rgba(167, 139, 250, 0.56);
  border-color: color-mix(in srgb, var(--lg-accent) 56%, transparent);
  background: linear-gradient(180deg, rgba(167, 139, 250, 0.34) 0%, rgba(126, 108, 200, 0.20) 100%);
  background: linear-gradient(180deg, color-mix(in srgb, var(--lg-accent) 34%, rgba(255, 255, 255, 0.08)) 0%, color-mix(in srgb, var(--lg-accent) 20%, rgba(10, 8, 20, 0.68)) 100%);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.26), 0 14px 30px -14px rgba(167, 139, 250, 0.62);
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.26), 0 14px 30px -14px color-mix(in srgb, var(--lg-accent) 62%, transparent);
  color: var(--lg-bright);
  font-family: inherit;
  font-size: 0.9rem;
  font-weight: 650;
  letter-spacing: -0.005em;
  cursor: pointer;
  transition: filter 0.15s ease, transform 0.12s ease;
}
button.lg-submit svg {
  width: 15px;
  height: 15px;
  fill: none;
  stroke: currentColor;
  stroke-width: 2;
  stroke-linecap: round;
  stroke-linejoin: round;
}
button.lg-submit:hover { filter: brightness(1.08); transform: translateY(-1px); }
button.lg-submit:focus-visible { outline: 2px solid var(--lg-accent); outline-offset: 2px; }
button.lg-submit:active { transform: translateY(1px); }
button.lg-submit:disabled { opacity: 0.62; cursor: progress; }

.error {
  margin-top: 14px;
  padding: 11px 13px;
  border: 1px solid rgba(255, 100, 124, 0.38);
  background: rgba(255, 100, 124, 0.08);
  border-radius: 10px;
  color: #FF9BAD;
  font-size: 0.8rem;
  line-height: 1.5;
}
.error + .error { margin-top: 8px; }
.error ~ form { margin-top: 16px; }

.act-foot { margin-top: auto; }
.support { margin-top: 28px; border-top: 1px solid var(--lg-hair); padding-top: 16px; }
.support summary { cursor: pointer; color: var(--lg-muted); font-size: 0.78rem; font-weight: 560; list-style: none; }
.support summary::-webkit-details-marker { display: none; }
.support summary:after { content: "+"; float: right; color: var(--lg-gold); }
.support[open] summary:after { content: "\2212"; }
.support summary:focus-visible { outline: 2px solid var(--lg-accent); outline-offset: 3px; border-radius: 5px; }
.support-body { padding-top: 12px; color: var(--lg-muted); font-size: 0.74rem; line-height: 1.55; }
.support-body p { margin: 0 0 12px; }
.support-grid { display: grid; gap: 8px; }
.support-grid a, .support-grid div {
  display: grid;
  grid-template-columns: 62px minmax(0, 1fr);
  gap: 9px;
  align-items: baseline;
  min-width: 0;
  color: var(--lg-muted);
  text-decoration: none;
  font-size: 0.66rem;
}
.support-grid a:hover { color: var(--lg-text); }
.support-grid a:hover code { color: var(--lg-text); }
.support-grid a:focus-visible { outline: 2px solid var(--lg-accent); outline-offset: 2px; border-radius: 4px; }
.support-grid b { color: var(--lg-accent-2); font-weight: 650; }
.support-grid code {
  min-width: 0;
  font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
  color: var(--lg-muted);
  overflow-wrap: anywhere;
}

/* Keep the /login corner watermark smaller and lower so it stays clear of the
   attested facts; higher specificity than the theme rule that loads afterwards. */
html body.v7-login-page img.v7-watermark.pos-corner {
  left: 26px;
  right: auto;
  bottom: 6px;
  width: min(7vw, 66px);
  max-height: 54px;
}

@media (max-width: 1280px) {
  .attest-main { grid-template-columns: 1fr; align-items: start; gap: 28px; }
  .mascot-stage { max-width: 340px; width: 100%; }
}
@media (max-width: 920px) {
  .shell { grid-template-columns: 1fr; }
  .act { order: 1; border-left: 0; border-bottom: 1px solid var(--lg-hair); }
  .attest { order: 2; }
}
@media (max-width: 520px) {
  .plane { padding: 22px; }
  .attest-main { margin: 4px 0; }
  .lead-statement { font-size: 1.55rem; }
  .fact { grid-template-columns: 1fr; gap: 3px; }
  .act h1 { font-size: 1.3rem; }
  .support-grid a, .support-grid div { grid-template-columns: 1fr; gap: 2px; }
  .trust-item { padding: 2px 10px; font-size: 0.64rem; }
  .mascot-stage { padding: 28px 18px 22px; }
  .mascot img { width: 180px; max-height: 220px; }
  .vault-seal { width: 230px; height: 230px; }
}
@media (prefers-reduced-motion: reduce) {
  .vault-ring-outer, .vault-ring-inner { animation: none; }
  *, *::before, *::after { transition: none !important; animation: none !important; }
}
</style><link rel="stylesheet" href="/assets/v7-themes.css"></head>
<body class="v7-login-page">
<main class="shell">
<section class="plane attest">
  <div class="brand">
    <img class="mark" src="/gateway/logo.png" alt="" aria-hidden="true">
    <div>
      <div class="brand-title-row"><strong>GeDefense</strong><span class="v7-gold">V7</span></div>
      <span class="brand-edition-badge">Community Edition</span>
      <small>{{.Copy.ProductSub}} · {{.ProductVersion}}</small>
    </div>
  </div>
  <div class="attest-main">
    <div class="lead">
      <h2 class="lead-statement">{{.Copy.LeadStatement}}</h2>
      <p class="lead-sub">{{.Copy.LeadSub}}</p>
      <div class="facts">
        <h2>{{.Copy.FactsHeading}}</h2>
        <dl>
          <div class="fact"><dt>{{.Copy.HostLabel}}</dt><dd><code>{{.Host}}</code><small>{{.Copy.HostNote}}</small></dd></div>
          <div class="fact"><dt>{{.Copy.ChannelLabel}}</dt><dd data-channel="{{if .Secure}}secure{{else}}plain{{end}}">{{if .Secure}}{{.Copy.ChannelTLS}}{{else}}{{.Copy.ChannelPlain}}{{end}}<small>{{.Copy.ChannelNote}}</small></dd></div>
          <div class="fact"><dt>{{.Copy.GrantLabel}}</dt><dd>{{.Copy.GrantValue}}</dd></div>
          <div class="fact"><dt>{{.Copy.CustodyLabel}}</dt><dd>{{.Copy.CustodyValue}}</dd></div>
        </dl>
      </div>
    </div>
    <div class="mascot-stage">
      <svg class="vault-seal" viewBox="0 0 280 280" aria-hidden="true">
        <circle cx="140" cy="140" r="126" class="vault-ring-outer"></circle>
        <circle cx="140" cy="140" r="98" class="vault-ring-inner"></circle>
      </svg>
      <figure class="mascot"><img src="/gateway/sirdu.png" alt="Sir Du, the GeDefense Entenprise mascot" width="600" height="657" decoding="async"><div class="mascot-plinth" aria-hidden="true"></div><figcaption>ENTENPRISE</figcaption></figure>
    </div>
  </div>
  <div class="trust-strip" role="group" aria-label="{{.Copy.TrustAria}}">
    <span class="trust-item"><i class="trust-dot" aria-hidden="true"></i>TLS 1.3 · ML-KEM-768</span>
    <span class="trust-item"><i class="trust-dot gold" aria-hidden="true"></i>Argon2id · Step-Up RBAC</span>
    <span class="trust-item"><i class="trust-dot accent" aria-hidden="true"></i>Local-First · Zero Cloud</span>
  </div>
  <p class="attest-foot">{{.Copy.Footer}}</p>
</section>
<section class="plane act">
  <nav class="lang" aria-label="Language"><a href="/login?lang=de" class="{{if eq .Lang "de"}}active{{end}}">DE</a><a href="/login?lang=en" class="{{if eq .Lang "en"}}active{{end}}">EN</a><a href="/login?lang=ru" class="{{if eq .Lang "ru"}}active{{end}}">RU</a><a href="/login?lang=zh-CN" class="{{if or (eq .Lang "zh") (eq .Lang "zh-CN")}}active{{end}}">ZH</a></nav>
  <div class="act-body">
    <span class="terminal-badge"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>{{.Copy.Badge}}</span>
    <h1>{{.Copy.Title}}</h1>
    <p class="intro">{{.Copy.Intro}}</p>
    {{if .Stale}}<div class="error" role="alert">{{.Copy.Stale}}</div>{{end}}{{if .Failed}}<div class="error" role="alert">{{.Copy.Failed}}</div>{{end}}
    <form method="post" action="/login"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="lang" value="{{.Lang}}"><div class="field"><label for="password">{{.Copy.PasswordLabel}}</label><div class="pw-wrap"><input id="password" name="password" type="password" autocomplete="current-password" minlength="12" maxlength="1024" required autofocus><button type="button" id="pwToggle" class="pw-eye" aria-label="{{.Copy.ShowPassword}}" aria-pressed="false" data-label-show="{{.Copy.ShowPassword}}" data-label-hide="{{.Copy.HidePassword}}"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg></button></div><p id="capsHint" class="caps-hint" role="status" hidden>{{.Copy.CapsLock}}</p></div><button type="submit" class="lg-submit"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/></svg>{{.Copy.Submit}}</button></form>
  </div>
  <div class="act-foot">
    <details class="support"><summary>{{.Copy.Support}}</summary><div class="support-body"><p>{{.Copy.SupportIntro}}</p><div class="support-grid"><a href="https://paypal.me/dergoldenelotus" rel="noreferrer noopener"><b>PayPal</b><code>paypal.me/dergoldenelotus</code></a><div><b>Bitcoin</b><code>bc1q3ue5gq822tddmkdrek79adlkm36fatat3lz0dm</code></div><div><b>ETH</b><code>0xD37DEfb09e07bD775EaaE9ccDaFE3a5b2348Fe85</code></div><div><b>USDT</b><code>ERC-20 · 0xD37DEfb09e07bD775EaaE9ccDaFE3a5b2348Fe85</code></div></div></div></details>
  </div>
</section>
</main>
<script src="/assets/v7-i18n.js"></script>
<script src="/assets/v7-login-ux.js" defer></script>
<script src="/assets/v7-switcher.js"></script>
</body></html>`))
