//! Shared application state. Rules, settings, NIC and upstream live behind `ArcSwap`, so the proxy
//! reads them lock-free per connection and a reload swaps a whole consistent snapshot atomically.
use crate::config::{self, Paths, Settings};
use crate::dns::ModemDns;
use crate::lists;
use crate::net::{self, NicInfo};
use crate::proxy::{self, ProxyHandle};
use crate::rules::{Diverts, Flags, IpSet, ListInfo, ListSet};
use crate::ui;
use crate::update::{self, ForeignMeta, ReleaseMeta};
use crate::upstream::{self, UpstreamMode, UpstreamResolver};
use arc_swap::{ArcSwap, ArcSwapOption};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{watch, Mutex as AsyncMutex, Notify};

pub struct Stats {
    pub active: AtomicU64,
    pub total: AtomicU64,
    pub router: AtomicU64,
    pub vpn: AtomicU64,
    pub blocked: AtomicU64,
    pub failed: AtomicU64,
    pub up: AtomicU64,
    pub down: AtomicU64,
}

impl Stats {
    fn new() -> Stats {
        Stats {
            active: AtomicU64::new(0),
            total: AtomicU64::new(0),
            router: AtomicU64::new(0),
            vpn: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
        }
    }
    pub fn json(&self) -> serde_json::Value {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        serde_json::json!({
            "active": g(&self.active), "total": g(&self.total), "router": g(&self.router),
            "vpn": g(&self.vpn), "blocked": g(&self.blocked), "failed": g(&self.failed),
            "bytes_up": g(&self.up), "bytes_down": g(&self.down),
        })
    }
}

pub struct Shared {
    pub paths: Paths,
    pub settings: ArcSwap<Settings>,
    pub lists: ArcSwap<ListSet>,
    pub diverts: ArcSwap<Diverts>,
    pub ir: ArcSwap<IpSet>,
    pub upstream: ArcSwap<UpstreamResolver>,
    pub nic: ArcSwapOption<NicInfo>,
    pub dns: ModemDns,
    pub stats: Stats,
    pub proxy: AsyncMutex<Option<ProxyHandle>>,
    pub updating: AtomicBool,
    pub release: Mutex<Option<ReleaseMeta>>,
    pub foreign_release: Mutex<Option<ForeignMeta>>,
    pub ui_addr: Mutex<Option<SocketAddr>>,
    pub ui_stop: Mutex<Option<watch::Sender<bool>>>,
    /// apply_settings asks for the panel to move; ui::restart_watcher carries it out
    pub ui_restart: Notify,
    pub quit: Notify,
    pub started: Instant,
}

pub fn flags_of(s: &Settings) -> Flags {
    Flags {
        ads_block: s.ads_block,
        foreign_ads_block: s.foreign_ads_block,
        use_proxy_category: s.use_proxy_category,
        domestic_tld_direct: s.domestic_tld_direct,
    }
}

impl Shared {
    pub fn new(paths: Paths, settings: Settings) -> Arc<Shared> {
        Arc::new(Shared {
            paths,
            settings: ArcSwap::from_pointee(settings),
            lists: ArcSwap::from_pointee(ListSet::default()),
            diverts: ArcSwap::from_pointee(Diverts::default()),
            ir: ArcSwap::from_pointee(IpSet::default()),
            upstream: ArcSwap::from_pointee(UpstreamResolver::new(UpstreamMode::Auto, 0, Vec::new())),
            nic: ArcSwapOption::empty(),
            dns: ModemDns::new(),
            stats: Stats::new(),
            proxy: AsyncMutex::new(None),
            updating: AtomicBool::new(false),
            release: Mutex::new(None),
            foreign_release: Mutex::new(None),
            ui_addr: Mutex::new(None),
            ui_stop: Mutex::new(None),
            ui_restart: Notify::new(),
            quit: Notify::new(),
            started: Instant::now(),
        })
    }
}

/// Load everything from disk once at startup. Failures are logged and the app still starts
/// (with empty lists, the *.ir rule and the divert files keep working).
pub async fn bootstrap(st: &Arc<Shared>) {
    config::ensure_divert_templates(&st.paths);
    let _ = reload_diverts(st).await;
    let _ = reload_ir(st).await;
    let _ = refresh_nic(st).await;
    rebuild_upstream(st);
    update::load_manifest(st);
    update::load_foreign_manifest(st);
    if reload_lists(st).await.is_err() {
        log_warn!("no domain lists yet: press the update button in the settings UI (the *.ir rule and the divert files work meanwhile)");
    }
}

pub async fn reload_lists(st: &Arc<Shared>) -> Result<ListInfo, String> {
    let dir = st.paths.assets.clone();
    let pref = st.settings.load_full().list_source.clone();
    let foreign = st.paths.data.join("foreign_ads.txt");
    let res = tokio::task::spawn_blocking(move || lists::build_listset(&dir, &pref, &foreign))
        .await
        .map_err(|e| format!("list loader crashed: {}", e))?;
    match res {
        Ok(ls) => {
            let info = ls.info.clone();
            log_info!(
                "lists loaded from {}: {} Iranian, {} ads, {} foreign ads, {} proxy-category domains",
                info.source, info.iran, info.ads, info.foreign_ads, info.proxy
            );
            for n in &info.notes {
                log_info!("lists: {}", n);
            }
            st.lists.store(Arc::new(ls));
            Ok(info)
        }
        Err(e) => {
            log_err!("lists not loaded (previous lists stay active): {}", e);
            Err(e)
        }
    }
}

pub async fn reload_diverts(st: &Arc<Shared>) -> Result<(), String> {
    let r = st.paths.router_divert.clone();
    let v = st.paths.vpn_divert.clone();
    let res = tokio::task::spawn_blocking(move || lists::load_diverts(&r, &v))
        .await
        .map_err(|e| format!("divert loader crashed: {}", e))?;
    match res {
        Ok((d, warns)) => {
            for w in &warns {
                log_warn!("divert files: {}", w);
            }
            log_info!(
                "divert files loaded: router {} domains + {} ranges, vpn {} domains + {} ranges",
                d.router.domains.len(), d.router.ips.len(), d.vpn.domains.len(), d.vpn.ips.len()
            );
            st.diverts.store(Arc::new(d));
            Ok(())
        }
        Err(e) => {
            log_err!("divert files not reloaded (the previous rules stay active): {}", e);
            Err(e)
        }
    }
}

pub async fn reload_ir(st: &Arc<Shared>) -> Result<usize, String> {
    let p = st.paths.ripe.clone();
    let res = tokio::task::spawn_blocking(move || lists::load_ripe(&p))
        .await
        .map_err(|e| format!("RIPE loader crashed: {}", e))?;
    match res {
        Ok((set, bad)) => {
            if bad > 0 {
                log_warn!("RIPE_IR.json: {} entries could not be parsed", bad);
            }
            let n = set.len();
            if n == 0 {
                log_warn!("RIPE_IR.json is missing or empty: Iranian IP addresses are only recognised through the divert files (press update)");
            } else {
                log_info!("RIPE_IR.json loaded: {} merged Iranian ranges", n);
            }
            st.ir.store(Arc::new(set));
            Ok(n)
        }
        Err(e) => {
            log_err!("RIPE_IR.json not reloaded (the previous ranges stay active): {}", e);
            Err(e)
        }
    }
}

pub async fn refresh_nic(st: &Arc<Shared>) -> Result<NicInfo, String> {
    let s = st.settings.load_full();
    match net::detect_nic(&s.nic_ip, &s.router_ip).await {
        Ok(n) => {
            log_info!(
                "real network card: {} ({}), index {}, modem {}",
                n.name,
                n.ip,
                n.index,
                n.gateway.map(|g| g.to_string()).unwrap_or_else(|| "unknown".into())
            );
            st.nic.store(Some(Arc::new(n.clone())));
            st.dns.clear();
            Ok(n)
        }
        Err(e) => {
            log_err!("cannot detect the real network card: {}", e);
            st.nic.store(None);
            Err(e)
        }
    }
}

pub fn rebuild_upstream(st: &Arc<Shared>) {
    let s = st.settings.load_full();
    let mode = match upstream::parse_upstream_setting(&s.upstream, &s.upstream_user, &s.upstream_pass) {
        Ok(m) => m,
        Err(e) => {
            log_err!("upstream setting ignored ({}); using auto", e);
            UpstreamMode::Auto
        }
    };
    let mut hosts: Vec<String> = Vec::new();
    if let Some(n) = st.nic.load_full() {
        hosts.push(n.ip.to_string());
    }
    if !s.listen_host.eq_ignore_ascii_case("auto") {
        hosts.push(s.listen_host.clone());
    }
    st.upstream.store(Arc::new(UpstreamResolver::new(mode, s.port, hosts)));
}

/// Validate, persist and apply new settings to the running engine. Rules, auth, upstream and the
/// divert tables take effect for the next connection; a changed listen address/port restarts the
/// listener. Connections that are already open keep the route they were given.
pub async fn apply_settings(st: &Arc<Shared>, mut new: Settings) -> Result<Vec<String>, String> {
    new.validate()?;
    let old = st.settings.load_full();
    if new.ui_token.trim().is_empty() {
        new.ui_token = old.ui_token.clone();
    }
    config::save(&st.paths, &new)?;
    st.settings.store(Arc::new(new.clone()));

    let mut notes: Vec<String> = Vec::new();
    let nic_before = st.nic.load_full().map(|n| n.ip);
    if old.nic_ip != new.nic_ip || old.router_ip != new.router_ip {
        match refresh_nic(st).await {
            Ok(_) => notes.push("network card detected again".to_string()),
            Err(e) => notes.push(format!("network card: {}", e)),
        }
    }
    let nic_after = st.nic.load_full().map(|n| n.ip);
    if old.router_dns != new.router_dns {
        st.dns.clear();
    }
    rebuild_upstream(st);
    if old.list_source != new.list_source {
        match reload_lists(st).await {
            Ok(i) => notes.push(format!("lists reloaded from {}", i.source)),
            Err(e) => notes.push(format!("lists: {}", e)),
        }
    }
    if old.foreign_ads_tier != new.foreign_ads_tier {
        notes.push("foreign ads strength applies when you press its update button".to_string());
    }
    let listen_changed = old.listen_host != new.listen_host
        || old.port != new.port
        || (new.listen_host.eq_ignore_ascii_case("auto") && nic_before != nic_after);
    if listen_changed && proxy::is_running(st).await.is_some() {
        proxy::stop(st).await;
        match proxy::start(st).await {
            Ok(a) => notes.push(format!("proxy restarted on {}", a)),
            Err(e) => return Err(format!("settings were saved, but the proxy could not restart: {}", e)),
        }
    }
    if old.ui_listen != new.ui_listen || old.ui_port != new.ui_port || old.ui_password != new.ui_password {
        if old.ui_password != new.ui_password {
            ui::clear_sessions();
        }
        if old.ui_listen != new.ui_listen || old.ui_port != new.ui_port {
            let nic_ip = st.nic.load_full().map(|n| n.ip);
            let url = ui::ui_url(ui::ui_bind_ip(&new, nic_ip), new.ui_port, nic_ip);
            notes.push(format!("the panel is moving to {} - open that address (if the port is busy the next free one is used, see the log)", url));
            st.ui_restart.notify_one();
        }
    }
    notes.push("new login, upstream and rules apply to new connections right away; connections already open finish on their old route".to_string());
    log_info!("settings applied");
    Ok(notes)
}

fn mtime(p: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// File watcher (hot reload of manual edits), automatic list updates, DNS cache clean-up.
pub fn spawn_background(st: Arc<Shared>) {
    let w = st.clone();
    tokio::spawn(async move {
        let mut last = [mtime(&w.paths.router_divert), mtime(&w.paths.vpn_divert), mtime(&w.paths.ripe)];
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let now = [mtime(&w.paths.router_divert), mtime(&w.paths.vpn_divert), mtime(&w.paths.ripe)];
            if now[0] != last[0] || now[1] != last[1] {
                log_info!("divert file changed on disk: reloading");
                let _ = reload_diverts(&w).await;
            }
            if now[2] != last[2] {
                log_info!("RIPE_IR.json changed on disk: reloading");
                let _ = reload_ir(&w).await;
            }
            last = now;
        }
    });

    let g = st.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            g.dns.gc();
        }
    });

    let u = st.clone();
    tokio::spawn(async move {
        let mut last_try: Option<Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            let hours = u.settings.load_full().auto_update_hours;
            if hours == 0 || u.updating.load(Ordering::SeqCst) {
                continue;
            }
            if let Some(t) = last_try {
                if t.elapsed() < Duration::from_secs(3600) {
                    continue;
                }
            }
            let due = match u.release.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                Some(m) => crate::util::unix_secs().saturating_sub(m.installed_at) >= u64::from(hours) * 3600,
                None => true,
            };
            if due {
                last_try = Some(Instant::now());
                log_info!("automatic update starting");
                update::run(u.clone()).await;
            }
        }
    });

    let fgn = st.clone();
    tokio::spawn(async move {
        let mut last_try: Option<Instant> = None;
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        loop {
            tick.tick().await;
            let hours = fgn.settings.load_full().foreign_auto_update_hours;
            if hours == 0 || fgn.updating.load(Ordering::SeqCst) {
                continue;
            }
            if let Some(t) = last_try {
                if t.elapsed() < Duration::from_secs(3600) {
                    continue;
                }
            }
            let due = match fgn.foreign_release.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                Some(m) => crate::util::unix_secs().saturating_sub(m.installed_at) >= u64::from(hours) * 3600,
                None => true,
            };
            if due {
                last_try = Some(Instant::now());
                log_info!("automatic foreign ads update starting");
                update::run_foreign(fgn.clone()).await;
            }
        }
    });
}

// ------------------------------------------------------------------ health watcher + routing debug helpers

static TRACE_GEN: AtomicU64 = AtomicU64::new(0);

fn describe_nic(n: &NicInfo) -> String {
    format!(
        "{} {} index {} modem {}",
        n.name,
        n.ip,
        n.index,
        n.gateway.map(|g| g.to_string()).unwrap_or_else(|| "unknown".to_string())
    )
}

/// Keeps the "real network card" in use correct while the program runs: if the card's address or
/// index changes (DHCP, cable replugged, adapter reset by a VPN) or the modem address changes, the
/// card is detected again, stale host routes are removed and, when the proxy listens on the card's
/// address, the proxy is restarted on the new one. Cheap checks every 15 s (an API call and, every
/// minute, `route print`).
pub fn spawn_health_watcher(st: Arc<Shared>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        let mut n: u32 = 0;
        loop {
            tick.tick().await;
            n = n.wrapping_add(1);
            if n % 2 == 0 {
                let removed = tokio::task::spawn_blocking(|| net::sweep_idle_routes(net::ROUTE_IDLE)).await.unwrap_or(0);
                if removed > 0 {
                    log_trace!("removed {} idle routes of the modem card", removed);
                }
            }
            let nic = match st.nic.load_full() {
                Some(x) => x,
                None => {
                    if refresh_nic(&st).await.is_ok() {
                        rebuild_upstream(&st);
                        log_info!("the real network card was found now");
                    }
                    continue;
                }
            };
            let (ip, idx, gw) = (nic.ip, nic.index, nic.gateway);
            let check_gw = n % 4 == 0;
            let probe = tokio::task::spawn_blocking(move || {
                (net::ifindex_for_ip(ip), if check_gw { net::current_gateway(ip) } else { None })
            })
            .await;
            let (now_idx, now_gw) = match probe {
                Ok(x) => x,
                Err(_) => continue,
            };
            let changed = now_idx != Some(idx) || (check_gw && now_gw.is_some() && now_gw != gw);
            if !changed {
                continue;
            }
            log_warn!(
                "the network card changed (interface {:?} instead of {}, modem {:?} instead of {:?}); detecting it again",
                now_idx, idx, now_gw, gw
            );
            let _ = refresh_nic(&st).await;
            rebuild_upstream(&st);
            let removed = tokio::task::spawn_blocking(net::cleanup_host_routes).await.unwrap_or(0);
            if removed > 0 {
                log_info!("removed {} host routes that belonged to the old card setup", removed);
            }
            let s = st.settings.load_full();
            let new_ip = st.nic.load_full().map(|x| x.ip);
            if s.listen_host.eq_ignore_ascii_case("auto")
                && new_ip.is_some()
                && new_ip != Some(ip)
                && proxy::is_running(&st).await.is_some()
            {
                log_warn!("the card address changed, restarting the proxy on the new address");
                proxy::stop(&st).await;
                match proxy::start(&st).await {
                    Ok(a) => log_info!("proxy restarted on {}", a),
                    Err(e) => log_err!("proxy restart failed: {}", e),
                }
            }
        }
    });
}

/// First entry of the routing debug log: settings that matter for routing, what the program uses
/// right now, and the machine's own view (routing table, adapters, interface metrics, system proxy).
pub async fn trace_snapshot(st: &Arc<Shared>) {
    let s = st.settings.load_full();
    let nic = st.nic.load_full();
    let up = st.upstream.load_full().describe().await;
    let lists = st.lists.load_full();
    let ir = st.ir.load_full();
    let dv = st.diverts.load_full();
    let sys = tokio::task::spawn_blocking(upstream::read_system_proxy)
        .await
        .map(|i| format!("{:?}", i))
        .unwrap_or_else(|e| format!("unreadable: {}", e));
    let diag = tokio::task::spawn_blocking(net::diagnostics_snapshot)
        .await
        .unwrap_or_else(|e| format!("diagnostics crashed: {}", e));
    let mut t = String::new();
    t.push_str(&format!("===== ROUTING DEBUG LOG START: vpnshare v{} =====\n", env!("CARGO_PKG_VERSION")));
    t.push_str(&format!(
        "proxy: {}:{}  upstream setting '{}'  router_dns '{}'  nic_ip '{}'  router_ip '{}'\n",
        s.listen_host, s.port, s.upstream, s.router_dns, s.nic_ip, s.router_ip
    ));
    t.push_str(&format!(
        "rules: ads_block={} foreign_ads_block={} proxy_category={} domestic_tld_direct={} list_source={} sniff_sni={} udp={} buffer={}KB\n",
        s.ads_block, s.foreign_ads_block, s.use_proxy_category, s.domestic_tld_direct, s.list_source, s.sniff_sni, s.udp_enabled, s.relay_buffer_kb
    ));
    t.push_str(&format!(
        "real network card in use: {}\n",
        match &nic {
            Some(n) => describe_nic(n),
            None => "NONE (not detected)".to_string(),
        }
    ));
    t.push_str(&format!("VPN route (ip net): {}\n", up));
    t.push_str(&format!("Windows system proxy as read now: {}\n", sys));
    t.push_str(&format!(
        "lists: source {} | {} Iranian, {} ads, {} foreign ads, {} proxy-category domains | {} Iranian IP ranges | divert router {}+{}, vpn {}+{}\n",
        lists.info.source,
        lists.info.iran,
        lists.info.ads,
        lists.info.foreign_ads,
        lists.info.proxy,
        ir.len(),
        dv.router.domains.len(),
        dv.router.ips.len(),
        dv.vpn.domains.len(),
        dv.vpn.ips.len()
    ));
    t.push_str(&diag);
    crate::logger::trace(t);
}

/// While the routing debug log is on: every 10 s record changes of the default / VPN routes and any
/// difference between the card the program uses and the card Windows reports now.
pub fn spawn_trace_watcher(st: Arc<Shared>) {
    let gen = TRACE_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    tokio::spawn(async move {
        let mut last_rows = String::new();
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            if TRACE_GEN.load(Ordering::SeqCst) != gen || !crate::logger::trace_on() {
                break;
            }
            let rows = tokio::task::spawn_blocking(net::route_rows)
                .await
                .unwrap_or_else(|e| format!("(crashed: {})", e));
            if rows != last_rows {
                log_trace!("ROUTE TABLE: default and VPN half-default routes are now:\n{}", rows);
                last_rows = rows;
            }
            let s = st.settings.load_full();
            let in_use = st.nic.load_full();
            match net::detect_nic(&s.nic_ip, &s.router_ip).await {
                Ok(now) => match &in_use {
                    Some(u) if u.ip == now.ip && u.index == now.index && u.gateway == now.gateway => {}
                    Some(u) => log_trace!(
                        "NIC DIFFERS: in use [{}] | Windows reports now [{}]",
                        describe_nic(u),
                        describe_nic(&now)
                    ),
                    None => log_trace!("NIC: none in use, Windows reports [{}]", describe_nic(&now)),
                },
                Err(e) => log_trace!("NIC detection failed: {}", e),
            }
        }
    });
}
