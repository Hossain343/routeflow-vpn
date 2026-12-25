//! Tiny logger: a ring buffer for the UI (last N lines) plus a rotating log file written by a
//! background thread, so logging never blocks the proxy hot path.
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Mutex, MutexGuard, OnceLock};

const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// "Log save": while active, every line is also written to its own file (logs.log, logs2.log, ...).
struct Session {
    tx: Sender<String>,
    path: PathBuf,
}

struct Logger {
    ring: Mutex<VecDeque<String>>,
    cap: usize,
    tx: Mutex<Option<Sender<String>>>,
    session: Mutex<Option<Session>>,
    trace: Mutex<Option<Session>>,
    fail: Mutex<Option<Session>>,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn init(path: PathBuf, cap: usize) {
    let (tx, rx) = channel::<String>();
    let logger = Logger {
        ring: Mutex::new(VecDeque::with_capacity(cap + 1)),
        cap,
        tx: Mutex::new(Some(tx)),
        session: Mutex::new(None),
        trace: Mutex::new(None),
        fail: Mutex::new(None),
    };
    if LOGGER.set(logger).is_err() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("log-writer".into())
        .spawn(move || writer_thread(path, rx));
}

fn open_append(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

fn writer_thread(path: PathBuf, rx: Receiver<String>) {
    let mut file = match open_append(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot open log file {}: {}", path.display(), e);
            for _ in rx.iter() {}
            return;
        }
    };
    let mut size = file.metadata().map(|m| m.len()).unwrap_or(0);
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        while let Ok(more) = rx.try_recv() {
            batch.push(more);
            if batch.len() >= 256 {
                break;
            }
        }
        for line in batch {
            let bytes = line.len() as u64 + 1;
            if size + bytes > MAX_FILE_BYTES {
                let _ = file.flush();
                let _ = std::fs::rename(&path, path.with_extension("log.old"));
                if let Ok(f) = open_append(&path) {
                    file = f;
                    size = 0;
                }
            }
            if writeln!(file, "{}", line).is_ok() {
                size += bytes;
            }
        }
        let _ = file.flush();
    }
}

#[cfg(windows)]
fn now_hms() -> String {
    #[repr(C)]
    struct SystemTime {
        year: u16,
        month: u16,
        dow: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        ms: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(st: *mut SystemTime);
    }
    let mut st = SystemTime { year: 0, month: 0, dow: 0, day: 0, hour: 0, minute: 0, second: 0, ms: 0 };
    unsafe { GetLocalTime(&mut st) };
    format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second)
}

#[cfg(not(windows))]
fn now_hms() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{:02}:{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
}

pub fn log(level: &str, msg: String) {
    let line = format!("{} {:<5} {}", now_hms(), level, msg);
    match LOGGER.get() {
        Some(l) => {
            {
                let mut ring = lock(&l.ring);
                if ring.len() >= l.cap {
                    ring.pop_front();
                }
                ring.push_back(line.clone());
            }
            if let Some(tx) = lock(&l.tx).as_ref() {
                let _ = tx.send(line.clone());
            }
            if let Some(s) = lock(&l.session).as_ref() {
                let _ = s.tx.send(line.clone());
            }
            if let Some(s) = lock(&l.trace).as_ref() {
                let _ = s.tx.send(line);
            }
        }
        None => eprintln!("{}", line),
    }
}

static TRACE_ON: AtomicBool = AtomicBool::new(false);

/// True while the routing debug log is being saved (a single atomic load, so tracing costs nothing when off).
pub fn trace_on() -> bool {
    TRACE_ON.load(Ordering::Relaxed)
}

fn create_next_file(dir: &Path, stem: &str) -> Result<(File, PathBuf), String> {
    for n in 1..10_000u32 {
        let name = if n == 1 { format!("{}.log", stem) } else { format!("{}{}.log", stem, n) };
        let path = dir.join(&name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => return Ok((f, path)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("cannot create {}: {}", path.display(), e)),
        }
    }
    Err(format!("there are already 9999 {} files", stem))
}

fn session_writer(file: File, rx: Receiver<String>) {
    let mut w = std::io::BufWriter::new(file);
    while let Ok(first) = rx.recv() {
        let _ = writeln!(w, "{}", first);
        while let Ok(more) = rx.try_recv() {
            let _ = writeln!(w, "{}", more);
        }
        let _ = w.flush();
    }
    let _ = w.flush();
}

fn open_session(dir: &Path, stem: &str) -> Result<Session, String> {
    let (file, path) = create_next_file(dir, stem)?;
    let (tx, rx) = channel::<String>();
    std::thread::Builder::new()
        .name(format!("{}-writer", stem))
        .spawn(move || session_writer(file, rx))
        .map_err(|e| format!("cannot start the {} file writer: {}", stem, e))?;
    Ok(Session { tx, path })
}

/// "Log save": every line from now on goes to the next free file logs.log, logs2.log, logs3.log ...
pub fn start_session(dir: &Path) -> Result<PathBuf, String> {
    let l = LOGGER.get().ok_or_else(|| "the logger is not running".to_string())?;
    if let Some(s) = lock(&l.session).as_ref() {
        return Ok(s.path.clone());
    }
    let s = open_session(dir, "logs")?;
    let path = s.path.clone();
    *lock(&l.session) = Some(s);
    log("INFO", format!("log saving started: everything from now on is written to {}", path.display()));
    Ok(path)
}

pub fn stop_session() -> Option<PathBuf> {
    let l = LOGGER.get()?;
    let s = lock(&l.session).take()?;
    let _ = s.tx.send(format!("{} INFO  log saving stopped", now_hms()));
    Some(s.path)
}

pub fn session_path() -> Option<PathBuf> {
    let l = LOGGER.get()?;
    lock(&l.session).as_ref().map(|s| s.path.clone())
}

fn now_hms_ms() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_millis())
        .unwrap_or(0);
    format!("{}.{:03}", now_hms(), ms)
}

/// "Routing debug log": routing.log, routing2.log ... holds every normal log line AND the detailed
/// TRACE lines (DNS answers, which addresses were tried, socket addresses, timings, route table
/// changes) so one file explains how each connection was routed.
pub fn start_trace(dir: &Path) -> Result<PathBuf, String> {
    let l = LOGGER.get().ok_or_else(|| "the logger is not running".to_string())?;
    if let Some(s) = lock(&l.trace).as_ref() {
        return Ok(s.path.clone());
    }
    let s = open_session(dir, "routing")?;
    let path = s.path.clone();
    *lock(&l.trace) = Some(s);
    TRACE_ON.store(true, Ordering::Relaxed);
    log("INFO", format!("routing debug log started: {}", path.display()));
    Ok(path)
}

pub fn stop_trace() -> Option<PathBuf> {
    TRACE_ON.store(false, Ordering::Relaxed);
    let l = LOGGER.get()?;
    let s = lock(&l.trace).take()?;
    let _ = s.tx.send(format!("{} INFO  routing debug log stopped", now_hms_ms()));
    Some(s.path)
}

pub fn trace_path() -> Option<PathBuf> {
    let l = LOGGER.get()?;
    lock(&l.trace).as_ref().map(|s| s.path.clone())
}

/// One TRACE line (may contain several lines of text). Does nothing unless the routing debug log is on.
pub fn trace(msg: String) {
    if !trace_on() {
        return;
    }
    if let Some(l) = LOGGER.get() {
        if let Some(s) = lock(&l.trace).as_ref() {
            let _ = s.tx.send(format!("{} TRACE {}", now_hms_ms(), msg));
        }
    }
}

/// "Fail logs": fails.log, fails2.log ... holds ONLY the connections that were blocked or failed
/// (see `fail` below), nothing else — successful connections never reach this file.
pub fn start_fail(dir: &Path) -> Result<PathBuf, String> {
    let l = LOGGER.get().ok_or_else(|| "the logger is not running".to_string())?;
    if let Some(s) = lock(&l.fail).as_ref() {
        return Ok(s.path.clone());
    }
    let s = open_session(dir, "fails")?;
    let path = s.path.clone();
    // first line of the file, sent before the session is installed so no fail line can overtake it
    let _ = s.tx.send(format!(
        "{} INFO  fail log started: only blocked/failed connections are saved to {}",
        now_hms(),
        path.display()
    ));
    *lock(&l.fail) = Some(s);
    log("INFO", format!("fail log started: only blocked/failed connections are saved to {}", path.display()));
    Ok(path)
}

pub fn stop_fail() -> Option<PathBuf> {
    let l = LOGGER.get()?;
    let s = lock(&l.fail).take()?;
    let _ = s.tx.send(format!("{} INFO  fail log stopped", now_hms()));
    Some(s.path)
}

pub fn fail_path() -> Option<PathBuf> {
    let l = LOGGER.get()?;
    lock(&l.fail).as_ref().map(|s| s.path.clone())
}

/// One blocked/failed connection line for the fail log. It goes ONLY to the fail file (not the
/// ring, the main log file, or the other saved logs): the call sites keep emitting their normal
/// log line exactly as before, and this is the copy that is saved to the fail file. Does nothing
/// unless the fail log is on (one mutex lock, only on the already-rare blocked/failed path).
pub fn fail(msg: String) {
    if let Some(l) = LOGGER.get() {
        if let Some(s) = lock(&l.fail).as_ref() {
            let _ = s.tx.send(format!("{} WARN  {}", now_hms(), msg));
        }
    }
}

/// The most recent `n` lines (what the UI shows).
pub fn tail(n: usize) -> Vec<String> {
    match LOGGER.get() {
        Some(l) => {
            let ring = lock(&l.ring);
            let skip = ring.len().saturating_sub(n);
            ring.iter().skip(skip).cloned().collect()
        }
        None => Vec::new(),
    }
}
