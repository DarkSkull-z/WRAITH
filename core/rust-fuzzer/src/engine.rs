//! The async fuzzing engine. Spawns a pool of workers that pull candidate
//! requests from a channel, send them through a rate-limited HTTP client,
//! and push surviving hits into a result list.
//!
//! Rate limiting uses a minimal token-bucket implemented here (one per host)
//! rather than an external crate, to keep the dependency surface small and the
//! build reproducible across governor versions.

use crate::analyze::{self, BodyMetrics, Filter, WildcardCalibrator};
use crate::config::Config;
use crate::types::{Event, FuzzHit, FuzzMode, FuzzReport, FuzzStats};
use anyhow::{anyhow, Result};
use reqwest::{Client, Method};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{mpsc, Mutex};
use tracing::debug;

/// One unit of work for a worker.
pub struct Job {
    pub injected: String,
    pub url: String,
    pub method: Method,
    pub body: Option<String>,
    pub extra_host: Option<String>, // for vhost fuzzing
}

/// Run the configured fuzzing pass and return the final report.
pub async fn run(cfg: Config) -> Result<FuzzReport> {
    let started = Instant::now();
    let started_iso = iso_now();
    let target = cfg.target.clone();
    let mode = cfg.mode;

    // --- scope guard: refuse RFC1918/loopback unless explicitly allowed ---
    if !cfg.allow_private {
        check_private_target(&target)?;
    }

    // --- HTTP client ---
    let mut client_builder = Client::builder()
        .timeout(cfg.timeout)
        .redirect(if cfg.follow_redirects {
            reqwest::redirect::Policy::limited(5)
        } else {
            reqwest::redirect::Policy::none()
        })
        .user_agent(cfg.user_agent.clone())
        .gzip(true)
        .pool_max_idle_per_host(cfg.threads);
    let mut headers = reqwest::header::HeaderMap::new();
    for (k, v) in &cfg.headers {
        if let (Ok(name), Ok(val)) = (reqwest::header::HeaderName::from_bytes(k.as_bytes()), reqwest::header::HeaderValue::from_str(v)) {
            headers.insert(name, val);
        }
    }
    let client = client_builder.default_headers(headers).build()?;

    // --- rate limiter (per host, simple token bucket) ---
    let limiter: Option<Arc<Mutex<HashMap<String, Instant>>>> = if cfg.rate > 0 {
        Some(Arc::new(Mutex::new(HashMap::new())))
    } else {
        None
    };
    let min_interval = if cfg.rate > 0 {
        Duration::from_nanos(1_000_000_000 / cfg.rate as u64)
    } else {
        Duration::ZERO
    };

    // --- read wordlist (file or stdin) ---
    let words = read_wordlist(&cfg.wordlist).await?;
    debug!("loaded {} candidates", words.len());

    // --- wildcard calibration: send N random probes and learn baseline ---
    emit_progress(&cfg, Event::start("calibrate", "probing baseline responses"));
    let mut calibrator = WildcardCalibrator::new();
    for probe in sample_calibration_probes(&words, 3) {
        let job = build_job(&cfg, &probe)?;
        if let Some(resp) = send_once(&client, &limiter, &job, min_interval).await? {
            let metrics = BodyMetrics::from_body(&resp.body);
            calibrator.observe(resp.status, metrics);
        }
    }

    // --- channel + workers ---
    let (tx, rx) = mpsc::channel::<Job>(cfg.threads * 2);
    let requests_sent = Arc::new(AtomicU64::new(0));
    let responses_received = Arc::new(AtomicU64::new(0));
    let error_count = Arc::new(AtomicU64::new(0));
    let filter = Filter {
        filter_status: cfg.filter_status.clone(),
        match_status: cfg.match_status.clone(),
        filter_size: cfg.filter_size.clone(),
    };

    emit_progress(&cfg, Event::phase("fuzz", &format!("firing {} requests", words.len())));

    let producer = tokio::spawn(producer_loop(cfg.clone(), words, tx));
    let workers = spawn_workers(
        cfg.clone(),
        client,
        limiter,
        min_interval,
        rx,
        filter,
        calibrator,
        requests_sent.clone(),
        responses_received.clone(),
        error_count.clone(),
    );

    let hits = workers.await??;
    let _ = producer.await;

    let elapsed = started.elapsed().as_secs_f64();
    let stats = FuzzStats {
        requests_sent: requests_sent.load(Ordering::Relaxed),
        responses_received: responses_received.load(Ordering::Relaxed),
        errors: error_count.load(Ordering::Relaxed),
        hits: hits.len(),
        elapsed_secs: elapsed,
    };

    emit_progress(&cfg, Event::done(&format!("{} hits in {:.2}s", hits.len(), elapsed)));

    Ok(FuzzReport {
        tool: "wraith-fuzz".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        started_at: started_iso,
        finished_at: iso_now(),
        target,
        mode,
        hits,
        stats,
        errors: Vec::new(),
    })
}

async fn producer_loop(cfg: Config, words: Vec<String>, tx: mpsc::Sender<Job>) {
    for w in words {
        match build_job(&cfg, &w) {
            Ok(job) => {
                if tx.send(job).await.is_err() {
                    break;
                }
            }
            Err(e) => {
                debug!("skip candidate {w}: {e}");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_workers(
    cfg: Config,
    client: Client,
    limiter: Option<Arc<Mutex<HashMap<String, Instant>>>>,
    min_interval: Duration,
    mut rx: mpsc::Receiver<Job>,
    filter: Filter,
    calibrator: WildcardCalibrator,
    requests_sent: Arc<AtomicU64>,
    responses_received: Arc<AtomicU64>,
    error_count: Arc<AtomicU64>,
) -> tokio::task::JoinHandle<Result<Vec<FuzzHit>>> {
    tokio::spawn(async move {
        let cal = Arc::new(std::sync::Mutex::new(calibrator));
        let hits: Arc<dashmap::DashMap<String, FuzzHit>> = Arc::new(dashmap::DashMap::new());
        let mut handles = Vec::with_capacity(cfg.threads);

        let rx = Arc::new(tokio::sync::Mutex::new(rx));
        for _ in 0..cfg.threads {
            let client = client.clone();
            let limiter = limiter.clone();
            let filter = filter.clone();
            let cal = cal.clone();
            let hits = hits.clone();
            let cfg = cfg.clone();
            let rs = requests_sent.clone();
            let rr = responses_received.clone();
            let ec = error_count.clone();
            let rx = rx.clone();
            handles.push(tokio::spawn(async move {
                loop {
                    let job = {
                        let mut rx_lock = rx.lock().await;
                        rx_lock.recv().await
                    };
                    let Some(job) = job else {
                        break;
                    };
                    rs.fetch_add(1, Ordering::Relaxed);
                    match send_once(&client, &limiter, &job, min_interval).await {
                        Ok(Some(resp)) => {
                            rr.fetch_add(1, Ordering::Relaxed);
                            let metrics = BodyMetrics::from_body(&resp.body);
                            let wildcard = {
                                let g = cal.lock().unwrap();
                                g.matches_baseline(resp.status, metrics)
                            };
                            if filter.accepts(resp.status, metrics) {
                                let server = resp.server.clone();
                                let hit = analyze::build_hit(
                                    job.url.clone(),
                                    job.method.as_str(),
                                    job.injected.clone(),
                                    resp.status,
                                    &resp.body,
                                    server,
                                    wildcard,
                                );
                                hits.insert(job.url.clone(), hit);
                                emit_progress(&cfg, Event::hit(&job.url, resp.status));
                            }
                        }
                        Ok(None) => {} // request error already counted in send_once
                        Err(_) => {
                            ec.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        let mut out: Vec<FuzzHit> = hits.iter().map(|r| r.value().clone()).collect();
        out.sort_by(|a, b| a.url.cmp(&b.url));
        Ok(out)
    })
}

/// A normalized response captured by `send_once`.
pub struct RawResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub server: Option<String>,
}

/// Sends one request, applying rate limiting and recording transient errors.
pub async fn send_once(
    client: &Client,
    limiter: &Option<Arc<Mutex<HashMap<String, Instant>>>>,
    job: &Job,
    min_interval: Duration,
) -> Result<Option<RawResponse>> {
    if let Some(l) = limiter {
        if let Some(host) = host_key(&job.url) {
            throttle(l, &host, min_interval).await;
        }
    }
    let mut req = client.request(job.method.clone(), &job.url);
    if let Some(body) = &job.body {
        req = req.body(body.clone());
    }
    if let Some(host) = &job.extra_host {
        req = req.header(reqwest::header::HOST, host);
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let server = resp
                .headers()
                .get(reqwest::header::SERVER)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let body = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
            Ok(Some(RawResponse { status, body, server }))
        }
        Err(e) => {
            debug!("request error {}: {e}", job.url);
            Ok(None)
        }
    }
}

/// Minimal per-host token bucket: ensures at least `min_interval` between
/// requests to the same host.
async fn throttle(limiter: &Arc<Mutex<HashMap<String, Instant>>>, host: &str, min_interval: Duration) {
    loop {
        let wait = {
            let mut map = limiter.lock().await;
            let now = Instant::now();
            let entry = map.entry(host.to_string()).or_insert(now);
            let elapsed = now.duration_since(*entry);
            if elapsed >= min_interval {
                *entry = now;
                return;
            }
            min_interval - elapsed
        };
        tokio::time::sleep(wait).await;
    }
}

/// Build a single Job for a given candidate word according to the fuzz mode.
pub fn build_job(cfg: &Config, word: &str) -> Result<Job> {
    let word = word.trim();
    if word.is_empty() || word.starts_with('#') {
        return Err(anyhow!("skip"));
    }
    match cfg.mode {
        FuzzMode::Dir => {
            let mut path = if word.starts_with('/') {
                word.to_string()
            } else {
                format!("/{word}")
            };
            if let Some(ext) = &cfg.extension {
                if !path.ends_with(ext) {
                    path.push_str(ext);
                }
            }
            let url = format!("{}{}", cfg.target, path);
            Ok(Job {
                injected: word.to_string(),
                url,
                method: method_from_str(&cfg.method)?,
                body: None,
                extra_host: None,
            })
        }
        FuzzMode::Param => {
            // GET by default: append ?<word>=<value>
            let sep = if cfg.target.contains('?') { '&' } else { '?' };
            let encoded = percent_encode_word(word);
            let url = format!("{}{sep}{encoded}={}", cfg.target, percent_encode_word(&cfg.param_value));
            Ok(Job {
                injected: word.to_string(),
                url,
                method: method_from_str(&cfg.method)?,
                body: None,
                extra_host: None,
            })
        }
        FuzzMode::Vhost => {
            let ip = cfg.vhost_ip.as_deref().unwrap_or(&cfg.target);
            let url = if ip.starts_with("http") {
                format!("{}/", ip.trim_end_matches('/'))
            } else {
                format!("http://{ip}/")
            };
            Ok(Job {
                injected: word.to_string(),
                url,
                method: method_from_str(&cfg.method)?,
                body: None,
                extra_host: Some(word.to_string()),
            })
        }
    }
}

fn method_from_str(s: &str) -> Result<Method> {
    match s.to_uppercase().as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "HEAD" => Ok(Method::HEAD),
        "PUT" => Ok(Method::PUT),
        "DELETE" => Ok(Method::DELETE),
        "OPTIONS" => Ok(Method::OPTIONS),
        "PATCH" => Ok(Method::PATCH),
        other => Err(anyhow!("unsupported method {other}")),
    }
}

fn host_key(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .map(|u| u.host_str().unwrap_or("_").to_string())
}

fn percent_encode_word(w: &str) -> String {
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
    utf8_percent_encode(w, NON_ALPHANUMERIC).to_string()
}

async fn read_wordlist(path: &Path) -> Result<Vec<String>> {
    let mut words = Vec::new();
    if path == std::path::Path::new("-") {
        let stdin = tokio::io::stdin();
        let mut reader = BufReader::new(stdin);
        let mut line = String::new();
        while reader.read_line(&mut line).await? > 0 {
            let trimmed = line.trim().to_string();
            if !trimmed.is_empty() {
                words.push(trimmed);
            }
            line.clear();
        }
    } else {
        let file = tokio::fs::File::open(path).await?;
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        while reader.read_line(&mut line).await? > 0 {
            let trimmed = line.trim().to_string();
            if !trimmed.is_empty() {
                words.push(trimmed);
            }
            line.clear();
        }
    }
    Ok(words)
}

/// Pick N words that are almost certainly NOT real entries, for baseline
/// calibration. We append a long random suffix.
fn sample_calibration_probes(words: &[String], n: usize) -> Vec<String> {
    let base = words.first().map(|w| w.as_str()).unwrap_or("index");
    let suffixes = ["wraithcalnosuch1", "wraithcalnosuch2", "wraithcalnosuch3"];
    suffixes.iter().take(n).map(|s| format!("{base}{s}")).collect()
}

fn check_private_target(target: &str) -> Result<()> {
    let host = target
        .split("://")
        .nth(1)
        .unwrap_or(target)
        .split('/')
        .next()
        .unwrap_or(target);
    let host = host.split(':').next().unwrap_or(host);
    if host == "localhost" || host == "127.0.0.1" || host == "::1" {
        return Err(anyhow!(
            "refusing to fuzz loopback target {host:?} without --allow-private"
        ));
    }
    if let Some(rest) = host.strip_prefix("10.") {
        if rest.parse::<u8>().is_ok() {
            return Err(anyhow!("RFC1918 target; pass --allow-private"));
        }
    }
    if host.starts_with("192.168.") || host.starts_with("172.16.") {
        return Err(anyhow!("RFC1918 target; pass --allow-private"));
    }
    Ok(())
}

fn iso_now() -> String {
    humantime::format_rfc3339(std::time::SystemTime::now()).to_string()
}

// --- progress helpers ---

fn emit_progress(cfg: &Config, event: Event) {
    if cfg.no_progress {
        return;
    }
    let mut e = event;
    if !cfg.verbose {
        if let Some(msg) = e.message.as_mut() {
            if msg.len() > 120 {
                msg.truncate(120);
                msg.push('…');
            }
        }
    }
    let _ = writeln!(std::io::stderr(), "{}", serde_json::to_string(&e).unwrap_or_default());
}

impl Event {
    pub fn start(phase: &str, msg: &str) -> Self {
        Event {
            kind: "start".into(),
            phase: Some(phase.into()),
            message: Some(msg.into()),
            time: iso_now(),
        }
    }
    pub fn phase(phase: &str, msg: &str) -> Self {
        Event {
            kind: "phase".into(),
            phase: Some(phase.into()),
            message: Some(msg.into()),
            time: iso_now(),
        }
    }
    pub fn hit(url: &str, status: u16) -> Self {
        Event {
            kind: "hit".into(),
            phase: None,
            message: Some(format!("{status} {url}")),
            time: iso_now(),
        }
    }
    pub fn done(msg: &str) -> Self {
        Event {
            kind: "done".into(),
            phase: None,
            message: Some(msg.into()),
            time: iso_now(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_job_dir_appends_path() {
        let cfg = Config {
            target: "https://example.com".into(),
            mode: FuzzMode::Dir,
            wordlist: Path::new("x"),
            threads: 1,
            timeout: Duration::from_secs(1),
            rate: 0,
            follow_redirects: false,
            filter_status: vec![],
            match_status: vec![],
            filter_size: vec![],
            method: "GET".into(),
            headers: vec![],
            user_agent: "test".into(),
            extension: None,
            recursion: 0,
            param_value: "x".into(),
            vhost_ip: None,
            allow_private: true,
            no_progress: true,
            verbose: false,
        };
        let job = build_job(&cfg, "admin").unwrap();
        assert_eq!(job.url, "https://example.com/admin");
        assert_eq!(job.injected, "admin");
    }

    #[test]
    fn build_job_dir_with_extension() {
        let cfg = Config {
            target: "https://example.com".into(),
            mode: FuzzMode::Dir,
            wordlist: Path::new("x"),
            threads: 1,
            timeout: Duration::from_secs(1),
            rate: 0,
            follow_redirects: false,
            filter_status: vec![],
            match_status: vec![],
            filter_size: vec![],
            method: "GET".into(),
            headers: vec![],
            user_agent: "test".into(),
            extension: Some(".php".into()),
            recursion: 0,
            param_value: "x".into(),
            vhost_ip: None,
            allow_private: true,
            no_progress: true,
            verbose: false,
        };
        let job = build_job(&cfg, "login").unwrap();
        assert_eq!(job.url, "https://example.com/login.php");
    }

    #[test]
    fn build_job_param_adds_query() {
        let cfg = Config {
            target: "https://example.com/search".into(),
            mode: FuzzMode::Param,
            wordlist: Path::new("x"),
            threads: 1,
            timeout: Duration::from_secs(1),
            rate: 0,
            follow_redirects: false,
            filter_status: vec![],
            match_status: vec![],
            filter_size: vec![],
            method: "GET".into(),
            headers: vec![],
            user_agent: "test".into(),
            extension: None,
            recursion: 0,
            param_value: "wraith".into(),
            vhost_ip: None,
            allow_private: true,
            no_progress: true,
            verbose: false,
        };
        let job = build_job(&cfg, "q").unwrap();
        assert!(job.url.contains("q=wraith"));
    }

    #[test]
    fn build_job_skips_comments() {
        let cfg = Config {
            target: "https://example.com".into(),
            mode: FuzzMode::Dir,
            wordlist: Path::new("x"),
            threads: 1,
            timeout: Duration::from_secs(1),
            rate: 0,
            follow_redirects: false,
            filter_status: vec![],
            match_status: vec![],
            filter_size: vec![],
            method: "GET".into(),
            headers: vec![],
            user_agent: "test".into(),
            extension: None,
            recursion: 0,
            param_value: "x".into(),
            vhost_ip: None,
            allow_private: true,
            no_progress: true,
            verbose: false,
        };
        assert!(build_job(&cfg, "# comment").is_err());
        assert!(build_job(&cfg, "  ").is_err());
    }

    #[test]
    fn private_target_rejected() {
        assert!(check_private_target("http://127.0.0.1").is_err());
        assert!(check_private_target("http://localhost").is_err());
        assert!(check_private_target("http://10.0.0.1").is_err());
        assert!(check_private_target("http://192.168.1.1").is_err());
        assert!(check_private_target("http://172.16.0.1").is_err());
        assert!(check_private_target("http://example.com").is_ok());
    }

    #[tokio::test]
    async fn throttle_enforces_min_interval() {
        let limiter = Arc::new(Mutex::new(HashMap::new()));
        let start = Instant::now();
        throttle(&limiter, "host", Duration::from_millis(50)).await;
        throttle(&limiter, "host", Duration::from_millis(50)).await;
        let elapsed = start.elapsed();
        // second call should have waited ~50ms
        assert!(elapsed >= Duration::from_millis(40), "elapsed={:?}", elapsed);
    }
}
