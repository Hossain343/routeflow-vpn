//! Settings UI: a tiny web server on 127.0.0.1 only (browser = the GUI). Every API call needs the
//! secret token from config.json (kept in the page URL printed in the log), and the Host header is
//! checked, so other web sites and other programs cannot drive it.
use crate::config::{self, write_atomic, Settings};
use crate::httpx::{header, parse_head, Buffered};
use crate::lists;
use crate::logger;
use crate::proxy::{self, Target};
use crate::state::{self, Shared};
use crate::update;
use crate::upstream::{self, UpKind, UpstreamSpec};
use crate::net;
use crate::util::{ct_eq, fmt_host_port, fmt_utc, hex_encode, is_benign, pct_decode, random_bytes, unix_secs};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const HTML: &str = include_str!("ui.html");

const LOGIN_HTML: &str = include_str!("login.html");
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);

static FAILS: AtomicU32 = AtomicU32::new(0);
static LOCK_UNTIL: AtomicU64 = AtomicU64::new(0);

fn sessions() -> &'static Mutex<HashMap<String, Instant>> {
    static S: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cookie_sid(cookie: &str) -> Option<String> {
    for part in cookie.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k == "vsp_sid" {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn session_valid(cookie: &str) -> bool {
    match cookie_sid(cookie) {
        Some(id) => {
            let m = sessions().lock().unwrap_or_else(|e| e.into_inner());
            m.get(&id).map(|t| t.elapsed() < SESSION_TTL).unwrap_or(false)
        }
        None => false,
    }
}

fn new_session() -> String {
    let id = hex_encode(&random_bytes(24));
    let mut m = sessions().lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|_, t| t.elapsed() < SESSION_TTL);
    m.insert(id.clone(), Instant::now());
    id
}

fn end_session(cookie: &str) {
    if let Some(id) = cookie_sid(cookie) {
        sessions().lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }
}

/// Everybody has to log in again (used when the panel password changes).
pub fn clear_sessions() {
    sessions().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn login_locked() -> bool {
    unix_secs() < LOCK_UNTIL.load(Ordering::Relaxed)
}

fn login_failed() {
    let n = FAILS.fetch_add(1, Ordering::Relaxed) + 1;
    if n >= 8 {
        LOCK_UNTIL.store(unix_secs() + 60, Ordering::Relaxed);
        FAILS.store(0, Ordering::Relaxed);
    }
}

fn login_ok() {
    FAILS.store(0, Ordering::Relaxed);
}

/// Address the panel listens on: `local` = this PC only, `lan` = the real network card's address
/// (every device on that network can open it), `all` = every address, or an explicit IP.
pub fn ui_bind_ip(s: &Settings, nic_ip: Option<Ipv4Addr>) -> IpAddr {
    let v = s.ui_listen.trim().to_ascii_lowercase();
    match v.as_str() {
        "" | "local" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "lan" | "auto" => match nic_ip {
            Some(ip) => IpAddr::V4(ip),
            None => IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        "all" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        other => other.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    }
}

/// The short address to type: no path, no token; port 80 is left out.
pub fn ui_url(ip: IpAddr, port: u16, nic_ip: Option<Ipv4Addr>) -> String {
    let host = if ip.is_unspecified() {
        nic_ip.map(|i| i.to_string()).unwrap_or_else(|| "127.0.0.1".to_string())
    } else {
        ip.to_string()
    };
    if port == 80 {
        format!("http://{}/", host)
    } else {
        format!("http://{}/", fmt_host_port(&host, port))
    }
}

/// Starts the panel. Returns the address to open, or None if no port was free.
pub async fn start(st: Arc<Shared>) -> Option<String> {
    let s = st.settings.load_full();
    let nic_ip = st.nic.load_full().map(|n| n.ip);
    let want = s.ui_listen.trim().to_ascii_lowercase();
    if (want == "lan" || want == "auto") && nic_ip.is_none() {
        log_warn!("the panel is set to 'lan' but the real network card is unknown; it listens on this PC only (127.0.0.1)");
    }
    let ip = ui_bind_ip(&s, nic_ip);
    let mut bound: Option<TcpListener> = None;
    for p in s.ui_port..s.ui_port.saturating_add(20) {
        if p == s.port {
            continue;
        }
        if let Ok(l) = TcpListener::bind(SocketAddr::new(ip, p)).await {
            bound = Some(l);
            break;
        }
    }
    let listener = match bound {
        Some(l) => l,
        None => {
            log_err!("the panel cannot listen on {}:{} (busy or not allowed)", ip, s.ui_port);
            return None;
        }
    };
    let addr = listener.local_addr().ok()?;
    *st.ui_addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(addr);
    if !ip.is_loopback() {
        let port = addr.port();
        let ok = tokio::task::spawn_blocking(move || net::add_ui_firewall_rule(port)).await.unwrap_or(false);
        if !ok {
            log_warn!(
                "could not add a Windows Firewall rule for the panel port {} (run as Administrator, or allow it when Windows asks)",
                addr.port()
            );
        }
    }
    let (tx, rx) = watch::channel(false);
    *st.ui_stop.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    tokio::spawn(accept_loop(st.clone(), listener, rx));
    Some(ui_url(ip, addr.port(), nic_ip))
}

/// Waits for "move the panel" requests (sent by apply_settings through `ui_restart`) and carries
/// them out. A separate long-lived task, so the settings code does not have to spawn UI code itself
/// (that would make the compiler's Send check go around in a circle).
pub async fn restart_watcher(st: Arc<Shared>) {
    loop {
        st.ui_restart.notified().await;
        // let the answer to the save request leave through the old address first
        tokio::time::sleep(Duration::from_millis(500)).await;
        let _ = restart(st.clone()).await;
    }
}

/// Move the panel to the address/port currently in the settings.
pub async fn restart(st: Arc<Shared>) -> Option<String> {
    let old = st.ui_stop.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(tx) = old {
        let _ = tx.send(true);
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    let url = start(st.clone()).await;
    match &url {
        Some(u) => log_info!("the panel is now at {}", u),
        None => log_err!("the panel could not restart on its new address"),
    }
    url
}

async fn accept_loop(st: Arc<Shared>, listener: TcpListener, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            res = listener.accept() => match res {
                Ok((sock, from)) => {
                    let st2 = st.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle(st2, sock, from).await {
                            if !is_benign(&e) {
                                log_warn!("settings panel request failed: {}", e);
                            }
                        }
                    });
                }
                Err(e) => {
                    log_err!("settings panel: accept failed: {}", e);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                }
            },
            _ = stop.changed() => { break; }
        }
    }
}

async fn respond_h(s: &mut TcpStream, code: u16, ctype: &str, body: &[u8], extra: &[(&str, &str)]) -> io::Result<()> {
    let reason = match code {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self' 'unsafe-inline'; frame-ancestors 'none'\r\nConnection: close\r\n",
        code,
        reason,
        ctype,
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes()).await?;
    s.write_all(body).await?;
    s.flush().await?;
    let _ = s.shutdown().await;
    Ok(())
}

async fn respond(s: &mut TcpStream, code: u16, ctype: &str, body: &[u8]) -> io::Result<()> {
    respond_h(s, code, ctype, body, &[]).await
}

fn query_param(q: &str, key: &str) -> String {
    for kv in q.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            if k == key {
                return pct_decode(v);
            }
        }
    }
    String::new()
}

/// DNS-rebinding guard: a web site cannot reach the panel through a host NAME that points at us;
/// only localhost and IP addresses are accepted in the Host header.
fn host_allowed(h: &str) -> bool {
    let h = h.trim().to_ascii_lowercase();
    let host: String = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else {
        h.rsplit_once(':').map(|x| x.0).unwrap_or(h.as_str()).to_string()
    };
    host == "localhost" || host.parse::<IpAddr>().is_ok()
}

async fn handle(st: Arc<Shared>, sock: TcpStream, from: SocketAddr) -> io::Result<()> {
    let mut c = Buffered::new(sock);
    let raw = match tokio::time::timeout(Duration::from_secs(10), c.read_head()).await {
        Ok(Ok(Some(h))) => h,
        Ok(Ok(None)) | Err(_) => return Ok(()),
        Ok(Err(e)) => return Err(e),
    };
    let head = match parse_head(&raw) {
        Ok(h) => h,
        Err(m) => return respond(&mut c.inner, 400, "text/plain", m.as_bytes()).await,
    };
    let mut parts = head.first.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();

    if !host_allowed(header(&head.headers, "host").unwrap_or("")) {
        return respond(&mut c.inner, 403, "text/plain", b"open the panel by its IP address").await;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let clen: usize = header(&head.headers, "content-length").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
    if clen > 1_000_000 {
        return respond(&mut c.inner, 413, "text/plain", b"too large").await;
    }
    let body = if clen > 0 { c.read_exact_vec(clen).await? } else { Vec::new() };

    let settings = st.settings.load_full();
    let token = settings.ui_token.clone();
    let need_login = !settings.ui_password.is_empty();
    let cookie = header(&head.headers, "cookie").unwrap_or("").to_string();
    let logged_in = !need_login || session_valid(&cookie);

    if method == "POST" && path == "/login" {
        if !need_login {
            return respond(&mut c.inner, 200, "application/json", b"{\"ok\":true}").await;
        }
        if login_locked() {
            return respond(&mut c.inner, 429, "application/json", b"{\"ok\":false,\"error\":\"too many wrong passwords, wait a minute\"}").await;
        }
        let given = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("password").and_then(|x| x.as_str()).map(|s| s.to_string()))
            .unwrap_or_default();
        if ct_eq(given.as_bytes(), settings.ui_password.as_bytes()) {
            login_ok();
            let sid = new_session();
            let set_cookie = format!("vsp_sid={}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200", sid);
            return respond_h(&mut c.inner, 200, "application/json", b"{\"ok\":true}", &[("Set-Cookie", set_cookie.as_str())]).await;
        }
        login_failed();
        log_warn!("panel login from {}: wrong password", from);
        tokio::time::sleep(Duration::from_millis(800)).await;
        return respond(&mut c.inner, 401, "application/json", b"{\"ok\":false,\"error\":\"wrong password\"}").await;
    }
    if method == "POST" && path == "/logout" {
        end_session(&cookie);
        return respond_h(
            &mut c.inner,
            200,
            "application/json",
            b"{\"ok\":true}",
            &[("Set-Cookie", "vsp_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")],
        )
        .await;
    }
    if method == "GET" && (path == "/" || path == "/index.html") {
        if !logged_in {
            return respond(&mut c.inner, 200, "text/html; charset=utf-8", LOGIN_HTML.as_bytes()).await;
        }
        let page = HTML.replace("__TOKEN__", &token);
        return respond(&mut c.inner, 200, "text/html; charset=utf-8", page.as_bytes()).await;
    }
    if path.starts_with("/api/") {
        if !logged_in {
            return respond(&mut c.inner, 401, "application/json", b"{\"error\":\"login required\"}").await;
        }
        let given = header(&head.headers, "x-token").unwrap_or("");
        if !ct_eq(given.as_bytes(), token.as_bytes()) {
            return respond(&mut c.inner, 401, "application/json", b"{\"error\":\"missing or wrong token\"}").await;
        }
        let (code, json) = api(&st, &method, &path, &query, &body).await;
        let bytes = serde_json::to_vec(&json).unwrap_or_else(|_| b"{}".to_vec());
        return respond(&mut c.inner, code, "application/json", &bytes).await;
    }
    respond(&mut c.inner, 404, "text/plain", b"not found").await
}

fn divert_target(st: &Shared, which: &str) -> Option<(PathBuf, &'static str)> {
    match which {
        "router" => Some((st.paths.router_divert.clone(), config::ROUTER_HELP)),
        "vpn" => Some((st.paths.vpn_divert.clone(), config::VPN_HELP)),
        _ => None,
    }
}

async fn api(st: &Arc<Shared>, method: &str, path: &str, query: &str, body: &[u8]) -> (u16, serde_json::Value) {
    use serde_json::json;
    match (method, path) {
        ("GET", "/api/state") => (200, state_json(st).await),
        ("GET", "/api/log") => (200, json!({ "lines": logger::tail(100) })),
        ("POST", "/api/settings") => match serde_json::from_slice::<Settings>(body) {
            Ok(s) => match state::apply_settings(st, s).await {
                Ok(notes) => (200, json!({ "ok": true, "notes": notes })),
                Err(e) => (400, json!({ "ok": false, "error": e })),
            },
            Err(e) => (400, json!({ "ok": false, "error": format!("invalid settings: {}", e) })),
        },
        ("POST", "/api/proxy") => {
            let on = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("on").and_then(|x| x.as_bool()));
            match on {
                Some(true) => match proxy::start(st).await {
                    Ok(a) => (200, json!({ "ok": true, "listen": a.to_string() })),
                    Err(e) => {
                        log_err!("proxy start failed: {}", e);
                        (400, json!({ "ok": false, "error": e }))
                    }
                },
                Some(false) => {
                    proxy::stop(st).await;
                    (200, json!({ "ok": true }))
                }
                None => (400, json!({ "ok": false, "error": "send {\"on\": true|false}" })),
            }
        }
        ("POST", "/api/update") => {
            if st.updating.load(Ordering::SeqCst) {
                (409, json!({ "ok": false, "error": "an update is already running" }))
            } else {
                tokio::spawn(update::run(st.clone()));
                (202, json!({ "ok": true }))
            }
        }
        ("GET", "/api/divert") => match divert_target(st, &query_param(query, "which")) {
            Some((p, help)) => {
                let text = match tokio::fs::read_to_string(&p).await {
                    Ok(t) => t,
                    Err(_) => serde_json::to_string_pretty(&json!({ "_help": help, "domains": [], "ips": [] })).unwrap_or_default(),
                };
                (200, json!({ "text": text }))
            }
            None => (400, json!({ "error": "which must be router or vpn" })),
        },
        ("POST", "/api/divert") => {
            let (p, _) = match divert_target(st, &query_param(query, "which")) {
                Some(x) => x,
                None => return (400, json!({ "ok": false, "error": "which must be router or vpn" })),
            };
            let text = match serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("text").and_then(|x| x.as_str()).map(|s| s.to_string()))
            {
                Some(t) => t,
                None => return (400, json!({ "ok": false, "error": "send {\"text\": \"...\"}" })),
            };
            let warnings = match lists::parse_divert(&text) {
                Ok((_, w)) => w,
                Err(e) => return (400, json!({ "ok": false, "error": e })),
            };
            if let Err(e) = write_atomic(&p, text.as_bytes()) {
                return (400, json!({ "ok": false, "error": e }));
            }
            let _ = state::reload_diverts(st).await;
            (200, json!({ "ok": true, "warnings": warnings }))
        }
        ("GET", "/api/decide") => {
            let host = query_param(query, "host");
            let host = host.trim();
            if host.is_empty() {
                (400, json!({ "error": "give a host name or an IP address" }))
            } else {
                let t = Target::new(host, 443);
                let d = proxy::decide(st, &t);
                (200, json!({ "host": t.host_string(), "route": d.route.as_str(), "reason": d.reason }))
            }
        }
        ("POST", "/api/test") => {
            let _ = state::refresh_nic(st).await;
            // one after the other: both routes may meet the same address, and a modem route made for
            // one must not be in place while the other connects
            let a = probe(st, false).await;
            let b = probe(st, true).await;
            (200, json!({ "vpn": a, "router": b }))
        }
        ("POST", "/api/logsave") => {
            let on = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("on").and_then(|x| x.as_bool()));
            match on {
                Some(true) => match logger::start_session(&st.paths.base) {
                    Ok(p) => {
                        if !st.settings.load_full().log_connections {
                            log_warn!("'Log every connection' is off in Settings, so the saved log only has warnings and errors");
                        }
                        (200, json!({ "ok": true, "file": p.display().to_string() }))
                    }
                    Err(e) => (400, json!({ "ok": false, "error": e })),
                },
                Some(false) => {
                    let p = logger::stop_session();
                    (200, json!({ "ok": true, "file": p.map(|x| x.display().to_string()) }))
                }
                None => (400, json!({ "ok": false, "error": "send {\"on\": true|false}" })),
            }
        }
        ("POST", "/api/tracesave") => {
            let on = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("on").and_then(|x| x.as_bool()));
            match on {
                Some(true) => match logger::start_trace(&st.paths.base) {
                    Ok(p) => {
                        let st2 = st.clone();
                        tokio::spawn(async move {
                            state::trace_snapshot(&st2).await;
                            state::spawn_trace_watcher(st2.clone());
                        });
                        (200, json!({ "ok": true, "file": p.display().to_string() }))
                    }
                    Err(e) => (400, json!({ "ok": false, "error": e })),
                },
                Some(false) => {
                    let p = logger::stop_trace();
                    (200, json!({ "ok": true, "file": p.map(|x| x.display().to_string()) }))
                }
                None => (400, json!({ "ok": false, "error": "send {\"on\": true|false}" })),
            }
        }
        ("POST", "/api/failsave") => {
            let on = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("on").and_then(|x| x.as_bool()));
            match on {
                Some(true) => match logger::start_fail(&st.paths.base) {
                    Ok(p) => (200, json!({ "ok": true, "file": p.display().to_string() })),
                    Err(e) => (400, json!({ "ok": false, "error": e })),
                },
                Some(false) => {
                    let p = logger::stop_fail();
                    (200, json!({ "ok": true, "file": p.map(|x| x.display().to_string()) }))
                }
                None => (400, json!({ "ok": false, "error": "send {\"on\": true|false}" })),
            }
        }
        ("POST", "/api/foreign-update") => {
            if st.updating.load(Ordering::SeqCst) {
                (409, json!({ "ok": false, "error": "an update is already running" }))
            } else {
                tokio::spawn(update::run_foreign(st.clone()));
                (202, json!({ "ok": true }))
            }
        }
        ("POST", "/api/speedtest") => (200, speedtest(st).await),
        ("POST", "/api/nic/refresh") => match state::refresh_nic(st).await {
            Ok(n) => (200, json!({ "ok": true, "ip": n.ip.to_string() })),
            Err(e) => (200, json!({ "ok": false, "error": e })),
        },
        ("POST", "/api/quit") => {
            st.quit.notify_one();
            (200, json!({ "ok": true }))
        }
        _ => (404, json!({ "error": "unknown endpoint" })),
    }
}

async fn open_route(st: &Arc<Shared>, via_router: bool, host: &str) -> Result<TcpStream, String> {
    let t = Target::new(host, 80);
    let r = if via_router {
        proxy::connect_router(st, &t).await.map(|(s, _lease)| s)
    } else {
        proxy::connect_vpn_target(st, &t).await
    };
    r.map_err(|e| e.to_string())
}

async fn http_get_body(mut s: TcpStream, host: &str, path: &str) -> Result<String, String> {
    let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: vpnshare\r\n\r\n", path, host);
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), s.take(16384).read_to_end(&mut buf)).await;
    if let Ok(Err(e)) = &read {
        return Err(e.to_string());
    }
    if buf.is_empty() {
        return Err("empty answer".into());
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    Ok(text.split("\r\n\r\n").nth(1).unwrap_or("").trim().to_string())
}

/// What the outside world sees when we leave through the VPN route (`false`) or the modem (`true`):
/// the exit IP, the local socket address that carried the request (for the modem route it must be
/// the real network card's address), and, best effort, the country/ISP of that exit IP.
async fn probe(st: &Arc<Shared>, via_router: bool) -> serde_json::Value {
    use serde_json::json;
    let mut last = String::from("no attempt");
    for (host, path) in [("api.ipify.org", "/"), ("1.1.1.1", "/cdn-cgi/trace")] {
        let s = match open_route(st, via_router, host).await {
            Ok(s) => s,
            Err(e) => {
                last = e;
                continue;
            }
        };
        let local = s.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".to_string());
        let remote = s.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".to_string());
        let body = match http_get_body(s, host, path).await {
            Ok(b) => b,
            Err(e) => {
                last = e;
                continue;
            }
        };
        let ip = body
            .lines()
            .find_map(|l| l.strip_prefix("ip=").map(|x| x.trim().to_string()))
            .unwrap_or_else(|| body.chars().take(45).collect());
        if ip.is_empty() {
            last = "unreadable answer".into();
            continue;
        }
        let mut info = String::new();
        if ip.parse::<std::net::IpAddr>().is_ok() {
            if let Ok(s2) = open_route(st, via_router, "ip-api.com").await {
                let p = format!("/json/{}?fields=status,country,isp,org", ip);
                if let Ok(b2) = http_get_body(s2, "ip-api.com", &p).await {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&b2) {
                        let c = v.get("country").and_then(|x| x.as_str()).unwrap_or("?");
                        let isp = v.get("isp").and_then(|x| x.as_str()).unwrap_or("?");
                        info = format!("{} - {}", c, isp);
                    }
                }
            }
        }
        return json!({ "exit": ip, "local": local, "remote": remote, "service": host, "info": info });
    }
    json!({ "error": last })
}

const SPEED_LIMIT: usize = 12 * 1024 * 1024;

/// Download up to ~12 MB over an already connected socket. Returns (ms to first byte, Mbit/s, bytes).
async fn download_timed(mut s: TcpStream, host: &str, path: &str) -> Result<(u128, f64, usize), String> {
    let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: vpnshare-speedtest\r\n\r\n", path, host);
    let t0 = std::time::Instant::now();
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    let mut first: Option<(std::time::Instant, usize)> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
    loop {
        let n = match tokio::time::timeout_at(deadline, s.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if first.is_none() {
            first = Some((std::time::Instant::now(), n));
        }
        total += n;
        if total >= SPEED_LIMIT {
            break;
        }
    }
    let (tf, n0) = first.ok_or_else(|| "no data received".to_string())?;
    let ttfb = tf.duration_since(t0).as_millis();
    let secs = tf.elapsed().as_secs_f64().max(0.001);
    let mbps = ((total - n0) as f64 * 8.0) / 1_000_000.0 / secs;
    Ok((ttfb, mbps, total))
}

/// The same download, but through this program's own SOCKS5 listener (needs the proxy ON).
async fn via_proxy(st: &Arc<Shared>, host: &str, path: &str) -> Result<(u128, f64, usize), String> {
    let addr = proxy::is_running(st).await.ok_or_else(|| "the proxy is OFF: switch it ON first".to_string())?;
    let s = st.settings.load_full();
    let ip = if addr.ip().is_unspecified() {
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    } else {
        addr.ip()
    };
    let spec = UpstreamSpec {
        kind: UpKind::Socks5,
        host: ip.to_string(),
        port: addr.port(),
        user: if s.username.is_empty() { None } else { Some(s.username.clone()) },
        pass: if s.username.is_empty() { None } else { Some(s.password.clone()) },
    };
    let mut sock = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(SocketAddr::new(ip, addr.port())))
        .await
        .map_err(|_| "connecting to our own listener timed out".to_string())?
        .map_err(|e| e.to_string())?;
    upstream::socks5_connect(&mut sock, &spec, host, 80).await.map_err(|e| e.to_string())?;
    download_timed(sock, host, path).await
}

fn dl_json(r: Result<(u128, f64, usize), String>) -> serde_json::Value {
    use serde_json::json;
    match r {
        Ok((ttfb, mbps, bytes)) => json!({
            "ttfb_ms": ttfb as u64,
            "mbps": (mbps * 10.0).round() / 10.0,
            "mb": ((bytes as f64) / 1_000_000.0 * 10.0).round() / 10.0,
        }),
        Err(e) => json!({ "error": e }),
    }
}

/// Where is the bottleneck? Same file, once straight over the VPN route from inside the program,
/// once through the program's own proxy. If both match, the relay is not the limit.
async fn speedtest(st: &Arc<Shared>) -> serde_json::Value {
    use serde_json::json;
    let mut last = String::from("no attempt");
    for (host, path) in [("speedtest.tele2.net", "/10MB.zip"), ("cachefly.cachefly.net", "/10mb.test")] {
        let t = Target::new(host, 80);
        let direct = match proxy::connect_vpn_target(st, &t).await {
            Ok(s) => download_timed(s, host, path).await,
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = &direct {
            last = format!("{}: {}", host, e);
            continue;
        }
        let via = via_proxy(st, host, path).await;
        return json!({ "target": host, "direct_vpn": dl_json(direct), "via_proxy": dl_json(via) });
    }
    json!({ "error": last })
}

async fn state_json(st: &Arc<Shared>) -> serde_json::Value {
    use serde_json::json;
    let s = st.settings.load_full();
    let nic = st.nic.load_full();
    let lists = st.lists.load_full();
    let dv = st.diverts.load_full();
    let ir = st.ir.load_full();
    let resolver = st.upstream.load_full();
    let ip_net = resolver.describe().await;
    let running = proxy::is_running(st).await;
    let release = st.release.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let release_json = release.map(|m| {
        json!({
            "tag": m.tag,
            "requested": m.requested,
            "source": m.source,
            "installed_at": fmt_utc(m.installed_at),
            "files": m.files.len(),
            "verified": m.files.iter().filter(|f| f.verified).count(),
        })
    });
    let foreign_json = update::foreign_meta(st).map(|m| {
        json!({
            "tier": m.tier,
            "version": m.version,
            "entries": m.entries,
            "size": m.size,
            "installed_at": fmt_utc(m.installed_at),
        })
    });
    let nic_json = nic.as_ref().map(|n| {
        json!({
            "name": n.name,
            "ip": n.ip.to_string(),
            "index": n.index,
            "gateway": n.gateway.map(|g| g.to_string()),
        })
    });
    let ui_url_now: Option<String> = {
        let addr = *st.ui_addr.lock().unwrap_or_else(|e| e.into_inner());
        let nic_ip = nic.as_ref().map(|n| n.ip);
        addr.map(|a| ui_url(ui_bind_ip(&s, nic_ip), a.port(), nic_ip))
    };
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "running": running.is_some(),
        "listen": running.map(|a| a.to_string()),
        "nic": nic_json,
        "ip_net": ip_net,
        "lists": {
            "source": lists.info.source,
            "iran": lists.info.iran,
            "ads": lists.info.ads,
            "foreign_ads": lists.info.foreign_ads,
            "proxy": lists.info.proxy,
            "notes": lists.info.notes,
        },
        "ranges": ir.len(),
        "diverts": {
            "router_domains": dv.router.domains.len(),
            "router_ranges": dv.router.ips.len(),
            "vpn_domains": dv.vpn.domains.len(),
            "vpn_ranges": dv.vpn.ips.len(),
        },
        "release": release_json,
        "updating": st.updating.load(Ordering::SeqCst),
        "stats": st.stats.json(),
        "dns_cache": st.dns.cached_entries(),
        "log_file": logger::session_path().map(|p| p.display().to_string()),
        "trace_file": logger::trace_path().map(|p| p.display().to_string()),
        "fail_file": logger::fail_path().map(|p| p.display().to_string()),
        "foreign": foreign_json,
        "ui_url": ui_url_now,
        "uptime_secs": st.started.elapsed().as_secs(),
        "settings": &*s,
    })
}
