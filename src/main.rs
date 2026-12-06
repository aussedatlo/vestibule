//! Vestibule: an auth-request gate for a reverse proxy (Caddy `forward_auth`, nginx
//! `auth_request`, Traefik `forwardAuth`…). Standalone: it calls no other service.
//!
//! For each request the proxy forwards to `/check`:
//!
//! 1. ACME HTTP-01 paths: 200 at once, nothing written.
//! 2. One line is appended to the log file, before anything else:
//!    `<unix ms> <ip> <host> <method> <uri>`, for a log-watching ban tool
//!    to ban the IP in the firewall for the long term.
//! 3. A URI matching the trap regex (`scanner.regex`) marks the IP as a scanner: 403.
//! 4. A marked IP: 403.
//! 5. If the IP first appeared less than `VESTIBULE_WATCH_MS` ago, the request waits
//!    `VESTIBULE_HOLD_MS`, then 403 if the IP was marked meanwhile, otherwise 200. A burst is
//!    therefore held until its trap request arrives, and every held request is refused.
//! 6. Otherwise: 200 at once.
//!
//! A firewall ban only stops what the scanner sends next; the 403 covers the requests already
//! inside the proxy. A proxy can also drop the connection on the 403 instead of answering.
//!
//! The only state is in memory: per IP, when it first appeared, when it was last seen, and
//! whether it is marked. An IP idle for `VESTIBULE_FORGET_MS` is forgotten, mark included.

use std::{
    collections::HashMap,
    convert::Infallible,
    env,
    fs::{File, OpenOptions},
    io::Write,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use http_body_util::Full;
use hyper::{
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
    HeaderMap, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use regex::Regex;
use tokio::net::{TcpListener, TcpStream};

const DEFAULT_BYPASS: &str = "/.well-known/acme-challenge/";
/// The scanner paths; a log-watching ban tool can use the same file.
const DEFAULT_TRAP: &str = include_str!("../scanner.regex");

#[derive(Debug)]
struct Config {
    listen: SocketAddr,
    hold: Duration,
    watch: Duration,
    forget: Duration,
    log_file: String,
    trap: Regex,
    bypass: Vec<String>,
    ip_header: String,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        Self::from_vars(|name| env::var(name).ok())
    }

    fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let var = |name: &str, default: &str| get(name).unwrap_or_else(|| default.to_string());
        let ms = |name: &str, default: &str| {
            var(name, default).trim().parse().map(Duration::from_millis).map_err(|e| format!("{name}: {e}"))
        };
        Ok(Self {
            listen: var("VESTIBULE_LISTEN", "0.0.0.0:8080")
                .parse()
                .map_err(|e| format!("VESTIBULE_LISTEN: {e}"))?,
            hold: ms("VESTIBULE_HOLD_MS", "100")?,
            watch: ms("VESTIBULE_WATCH_MS", "10000")?,
            forget: ms("VESTIBULE_FORGET_MS", "600000")?,
            log_file: var("VESTIBULE_LOG_FILE", "/logs/vestibule.log"),
            trap: Regex::new(var("VESTIBULE_TRAP_REGEX", DEFAULT_TRAP).trim())
                .map_err(|e| format!("VESTIBULE_TRAP_REGEX: {e}"))?,
            bypass: var("VESTIBULE_BYPASS_PREFIXES", DEFAULT_BYPASS)
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect(),
            ip_header: var("VESTIBULE_IP_HEADER", "x-real-ip").to_ascii_lowercase(),
        })
    }
}

struct Seen {
    first: Instant,
    last: Instant,
    marked: bool,
}

/// What to do with a request, decided before any wait.
#[derive(Debug, PartialEq)]
enum Verdict {
    Pass,
    Refuse,
    Hold,
}

struct Vestibule {
    cfg: Config,
    ips: Mutex<HashMap<IpAddr, Seen>>,
    log: Mutex<File>,
}

/// IPv6 clients usually own a whole /64: track the prefix, not the address.
fn key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
    }
}

fn unix_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64() * 1000.0
}

impl Vestibule {
    fn new(cfg: Config, log: File) -> Self {
        Self { cfg, ips: Mutex::new(HashMap::new()), log: Mutex::new(log) }
    }

    /// Record a request from `ip` for `uri` and decide, without waiting.
    fn record(&self, ip: IpAddr, uri: &str, now: Instant) -> Verdict {
        let mut ips = self.ips.lock().unwrap();
        let seen = ips.entry(key(ip)).or_insert(Seen { first: now, last: now, marked: false });
        seen.last = now;
        if !seen.marked && self.cfg.trap.is_match(uri) {
            seen.marked = true;
            eprintln!("{:.3} scanner {ip} {uri}", unix_ms());
        }
        if seen.marked {
            Verdict::Refuse
        } else if now.duration_since(seen.first) < self.cfg.watch {
            Verdict::Hold
        } else {
            Verdict::Pass
        }
    }

    fn marked(&self, ip: IpAddr) -> bool {
        self.ips.lock().unwrap().get(&key(ip)).is_some_and(|seen| seen.marked)
    }

    /// Forget IPs idle for `forget` or longer, marks included.
    fn cleanup(&self, now: Instant) {
        let forget = self.cfg.forget;
        self.ips.lock().unwrap().retain(|_, seen| now.duration_since(seen.last) < forget);
    }

    fn write_line(&self, ip: IpAddr, host: &str, method: &str, uri: &str) {
        let line = format!("{:.3} {ip} {host} {method} {uri}\n", unix_ms());
        if let Err(e) = self.log.lock().unwrap().write_all(line.as_bytes()) {
            eprintln!("{:.3} warn cannot write {}: {e}", unix_ms(), self.cfg.log_file);
        }
    }

    /// The decision for one forwarded request, from the headers the proxy sets.
    async fn check(&self, headers: &HeaderMap) -> StatusCode {
        let get = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
        let uri = get("x-forwarded-uri").unwrap_or("/");
        if self.cfg.bypass.iter().any(|p| uri.starts_with(p.as_str())) {
            return StatusCode::OK;
        }
        // Fail open: a missing or bad IP header is a config error, not an attack.
        let Some(ip) = get(&self.cfg.ip_header).and_then(|v| v.trim().parse::<IpAddr>().ok()) else {
            eprintln!("{:.3} warn no valid {} header, letting {uri} through", unix_ms(), self.cfg.ip_header);
            return StatusCode::OK;
        };
        self.write_line(ip, get("x-forwarded-host").unwrap_or("-"), get("x-forwarded-method").unwrap_or("-"), uri);
        match self.record(ip, uri, Instant::now()) {
            Verdict::Pass => StatusCode::OK,
            Verdict::Refuse => StatusCode::FORBIDDEN,
            Verdict::Hold => {
                tokio::time::sleep(self.cfg.hold).await;
                if self.marked(ip) {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::OK
                }
            }
        }
    }
}

fn reply(status: StatusCode) -> Response<Full<Bytes>> {
    let mut res = Response::new(Full::new(Bytes::new()));
    *res.status_mut() = status;
    res
}

async fn handle(v: Arc<Vestibule>, req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(reply(match req.uri().path() {
        "/healthz" => StatusCode::OK,
        "/check" => v.check(req.headers()).await,
        _ => StatusCode::NOT_FOUND,
    }))
}

fn serve_connection(v: Arc<Vestibule>, stream: TcpStream) {
    let _ = stream.set_nodelay(true);
    tokio::spawn(async move {
        let svc = service_fn(move |req| handle(v.clone(), req));
        let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
    });
}

#[tokio::main]
async fn main() {
    let cfg = Config::from_env().unwrap_or_else(|e| {
        eprintln!("config error: {e}");
        std::process::exit(2);
    });
    let log = OpenOptions::new().create(true).append(true).open(&cfg.log_file).unwrap_or_else(|e| {
        eprintln!("cannot open {}: {e}", cfg.log_file);
        std::process::exit(1);
    });
    eprintln!(
        "vestibule listening on {} (hold {:?} during the first {:?} of an IP, forget after {:?} idle, log {}, bypass {:?}, ip header {})",
        cfg.listen, cfg.hold, cfg.watch, cfg.forget, cfg.log_file, cfg.bypass, cfg.ip_header
    );
    let listener = TcpListener::bind(cfg.listen).await.unwrap_or_else(|e| {
        eprintln!("bind {}: {e}", cfg.listen);
        std::process::exit(1);
    });
    let v = Arc::new(Vestibule::new(cfg, log));

    let cleaner = v.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            cleaner.cleanup(Instant::now());
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    serve_connection(v.clone(), stream);
                }
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const IP: &str = "203.0.113.7";
    const HOLD: Duration = Duration::from_millis(60);

    // ---- helpers ----

    fn config() -> Config {
        let mut cfg = Config::from_vars(|_| None).unwrap();
        cfg.hold = HOLD;
        cfg
    }

    fn known_only() -> Config {
        let mut cfg = config();
        cfg.watch = Duration::ZERO;
        cfg
    }

    fn vestibule(name: &str, cfg: Config) -> (Vestibule, String) {
        let path = env::temp_dir().join(format!("vestibule-{}-{name}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = OpenOptions::new().create(true).append(true).open(&path).unwrap();
        let path = path.to_string_lossy().into_owned();
        let mut cfg = cfg;
        cfg.log_file = path.clone();
        (Vestibule::new(cfg, file), path)
    }

    fn headers(ip: Option<&str>, uri: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(ip) = ip {
            h.insert("x-real-ip", ip.parse().unwrap());
        }
        h.insert("x-forwarded-uri", uri.parse().unwrap());
        h.insert("x-forwarded-host", "blog.example.org".parse().unwrap());
        h.insert("x-forwarded-method", "GET".parse().unwrap());
        h
    }

    fn lines(path: &str) -> Vec<String> {
        std::fs::read_to_string(path).unwrap().lines().map(String::from).collect()
    }

    fn spawn_check(v: &Arc<Vestibule>, ip: &'static str, uri: String) -> tokio::task::JoinHandle<StatusCode> {
        let v = v.clone();
        tokio::spawn(async move { v.check(&headers(Some(ip), &uri)).await })
    }

    // ---- config ----

    #[test]
    fn config_defaults() {
        let cfg = Config::from_vars(|_| None).unwrap();
        assert_eq!(cfg.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(cfg.hold, Duration::from_millis(100));
        assert_eq!(cfg.watch, Duration::from_secs(10));
        assert_eq!(cfg.forget, Duration::from_secs(600));
        assert_eq!(cfg.log_file, "/logs/vestibule.log");
        assert_eq!(cfg.trap.as_str(), DEFAULT_TRAP.trim());
        assert_eq!(cfg.bypass, vec![DEFAULT_BYPASS.to_string()]);
        assert_eq!(cfg.ip_header, "x-real-ip");
    }

    #[test]
    fn config_from_environment() {
        let vars: HashMap<&str, &str> = [
            ("VESTIBULE_LISTEN", "127.0.0.1:9000"),
            ("VESTIBULE_HOLD_MS", "80"),
            ("VESTIBULE_WATCH_MS", "5000"),
            ("VESTIBULE_FORGET_MS", "1000"),
            ("VESTIBULE_LOG_FILE", "/tmp/v.log"),
            ("VESTIBULE_TRAP_REGEX", "^/secret"),
            ("VESTIBULE_BYPASS_PREFIXES", " /a/ , ,/b/"),
            ("VESTIBULE_IP_HEADER", "X-Client-IP"),
        ]
        .into();
        let cfg = Config::from_vars(|n| vars.get(n).map(|v| v.to_string())).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(cfg.hold, Duration::from_millis(80));
        assert_eq!(cfg.watch, Duration::from_secs(5));
        assert_eq!(cfg.forget, Duration::from_secs(1));
        assert_eq!(cfg.log_file, "/tmp/v.log");
        assert_eq!(cfg.trap.as_str(), "^/secret");
        assert_eq!(cfg.bypass, vec!["/a/".to_string(), "/b/".to_string()]);
        assert_eq!(cfg.ip_header, "x-client-ip");
    }

    #[test]
    fn config_errors() {
        let bad = |name: &'static str, value: &'static str| {
            Config::from_vars(move |n| (n == name).then(|| value.to_string())).unwrap_err()
        };
        assert!(bad("VESTIBULE_HOLD_MS", "abc").contains("VESTIBULE_HOLD_MS"));
        assert!(bad("VESTIBULE_WATCH_MS", "-1").contains("VESTIBULE_WATCH_MS"));
        assert!(bad("VESTIBULE_FORGET_MS", "1.5").contains("VESTIBULE_FORGET_MS"));
        assert!(bad("VESTIBULE_LISTEN", "nope").contains("VESTIBULE_LISTEN"));
        assert!(bad("VESTIBULE_TRAP_REGEX", "(").contains("VESTIBULE_TRAP_REGEX"));
    }

    // ---- the trap regex ----

    #[test]
    fn trap_regex() {
        let t = config().trap;
        for p in ["/.env", "/.env.anthropic", "/.git/config", "/api/.env", "/wp-login.php",
                  "/config.json", "/phpinfo.php", "/backup.sql", "/.aws/credentials", "//.env",
                  "/@fs/etc/passwd", "/PHPMyAdmin/", "/cgi-bin/luci", "/actuator/health"] {
            assert!(t.is_match(p), "{p} should be a trap");
        }
        for p in ["/", "/index.php", "/remote.php/dav/files/u/.git", "/config.js",
                  "/settings.json", "/types/credentials.json", "/.claude/settings.json",
                  "/blog/environment", "/?q=/.env", "/.well-known/security.txt"] {
            assert!(!t.is_match(p), "{p} should not be a trap");
        }
    }

    // ---- the decision, without waiting ----

    #[test]
    fn new_ip_is_held_for_ten_seconds_then_passes() {
        let (v, _) = vestibule("verdict", config());
        let t0 = Instant::now();
        let ip = IP.parse().unwrap();
        assert_eq!(v.record(ip, "/", t0), Verdict::Hold);
        assert_eq!(v.record(ip, "/a", t0 + Duration::from_millis(9_999)), Verdict::Hold);
        assert_eq!(v.record(ip, "/b", t0 + Duration::from_secs(10)), Verdict::Pass);
        assert_eq!(v.record(ip, "/c", t0 + Duration::from_secs(60)), Verdict::Pass);
    }

    #[test]
    fn watch_counts_from_the_first_request_not_the_last() {
        let (v, _) = vestibule("watch-first", config());
        let t0 = Instant::now();
        let ip = IP.parse().unwrap();
        for s in 0..10 {
            v.record(ip, "/", t0 + Duration::from_secs(s));
        }
        assert_eq!(v.record(ip, "/", t0 + Duration::from_secs(10)), Verdict::Pass);
    }

    #[test]
    fn trap_marks_new_and_known_ips_and_every_later_request_is_refused() {
        let (v, _) = vestibule("trap", config());
        let t0 = Instant::now();
        let (new, known): (IpAddr, IpAddr) = (IP.parse().unwrap(), "198.51.100.4".parse().unwrap());
        assert_eq!(v.record(new, "/.env", t0), Verdict::Refuse);
        assert_eq!(v.record(new, "/", t0), Verdict::Refuse);
        v.record(known, "/", t0);
        assert_eq!(v.record(known, "/", t0 + Duration::from_secs(30)), Verdict::Pass);
        assert_eq!(v.record(known, "/.git/config", t0 + Duration::from_secs(30)), Verdict::Refuse);
        assert_eq!(v.record(known, "/", t0 + Duration::from_secs(31)), Verdict::Refuse);
    }

    #[test]
    fn a_mark_lasts_while_the_ip_keeps_coming() {
        let (v, _) = vestibule("mark-stays", config());
        let t0 = Instant::now();
        let ip = IP.parse().unwrap();
        v.record(ip, "/.env", t0);
        for m in 1..=30 {
            let t = t0 + Duration::from_secs(m * 60);
            v.cleanup(t);
            assert_eq!(v.record(ip, "/", t), Verdict::Refuse, "minute {m}");
        }
    }

    #[test]
    fn forgotten_after_ten_minutes_idle_mark_included() {
        let (v, _) = vestibule("forget", config());
        let t0 = Instant::now();
        let ip = IP.parse().unwrap();
        v.record(ip, "/.env", t0);
        v.cleanup(t0 + Duration::from_secs(599));
        assert!(v.marked(ip), "still marked after 599 s idle");
        let t1 = t0 + Duration::from_secs(600);
        v.cleanup(t1);
        assert!(v.ips.lock().unwrap().is_empty());
        assert_eq!(v.record(ip, "/", t1), Verdict::Hold, "forgotten, so new again");
    }

    #[test]
    fn active_ip_is_never_forgotten() {
        let (v, _) = vestibule("active", config());
        let t0 = Instant::now();
        let ip = IP.parse().unwrap();
        for m in 0..30 {
            let t = t0 + Duration::from_secs(m * 60);
            v.record(ip, "/", t);
            v.cleanup(t);
        }
        assert_eq!(v.ips.lock().unwrap().len(), 1);
    }

    #[test]
    fn ipv6_is_tracked_per_64_and_mapped_ipv4_as_ipv4() {
        let (v, _) = vestibule("ipv6", config());
        let t0 = Instant::now();
        v.record("2001:db8:1:2::1".parse().unwrap(), "/.env", t0);
        assert!(v.marked("2001:db8:1:2:ffff::9".parse().unwrap()), "same /64 is marked");
        assert!(!v.marked("2001:db8:1:3::1".parse().unwrap()), "next /64 is not");
        v.record("::ffff:203.0.113.7".parse().unwrap(), "/.env", t0);
        assert!(v.marked(IP.parse().unwrap()));
        assert_eq!(v.ips.lock().unwrap().len(), 2);
    }

    // ---- the log line ----

    #[tokio::test]
    async fn every_request_is_written_before_the_hold() {
        let (v, path) = vestibule("line", config());
        let v = Arc::new(v);
        let task = spawn_check(&v, IP, "/a?x=1".into());
        tokio::time::sleep(HOLD / 3).await;
        let log = lines(&path);
        assert!(!task.is_finished(), "still held");
        let fields: Vec<&str> = log[0].split(' ').collect();
        assert_eq!(fields.len(), 5, "{log:?}");
        assert!(fields[0].parse::<f64>().unwrap() > 1.7e12, "unix ms");
        assert_eq!(&fields[1..], ["203.0.113.7", "blog.example.org", "GET", "/a?x=1"]);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn known_trap_and_refused_requests_are_written_too() {
        let (v, path) = vestibule("line-all", known_only());
        v.check(&headers(Some(IP), "/a")).await;
        v.check(&headers(Some(IP), "/.env")).await;
        v.check(&headers(Some(IP), "/b")).await;
        let log = lines(&path);
        assert_eq!(log.len(), 3);
        assert!(log[1].ends_with(" /.env"));
    }

    #[tokio::test]
    async fn written_line_matches_a_log_ban_rule() {
        // A ban rule on the log: ^\S+ <IP> \S+ \S+ <scanner.regex without its ^>, <IP> = an IPv4 address.
        let (v, path) = vestibule("rule", known_only());
        v.check(&headers(Some(IP), "/.env")).await;
        v.check(&headers(Some("198.51.100.4"), "/index.php")).await;
        let trap = DEFAULT_TRAP.trim().strip_prefix('^').unwrap();
        let rule = Regex::new(&format!(r"^\S+ (\b(?:\d{{1,3}}\.){{3}}\d{{1,3}}\b) \S+ \S+ {trap}")).unwrap();
        let log = lines(&path);
        assert_eq!(&rule.captures(&log[0]).expect("trap line matches")[1], IP);
        assert!(!rule.is_match(&log[1]), "a normal line does not");
    }

    #[tokio::test]
    async fn missing_host_and_method_are_written_as_dashes() {
        let (v, path) = vestibule("dashes", known_only());
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", IP.parse().unwrap());
        h.insert("x-forwarded-uri", "/x".parse().unwrap());
        v.check(&h).await;
        assert_eq!(lines(&path)[0].split_once(' ').unwrap().1, "203.0.113.7 - - /x");
    }

    #[tokio::test]
    async fn lines_stay_whole_under_a_burst() {
        let (v, path) = vestibule("whole", known_only());
        let v = Arc::new(v);
        let burst: Vec<_> = (0..200).map(|i| spawn_check(&v, IP, format!("/p{i}"))).collect();
        for r in burst {
            r.await.unwrap();
        }
        let log = lines(&path);
        assert_eq!(log.len(), 200);
        assert!(log.iter().all(|l| l.split(' ').count() == 5), "no interleaved lines");
    }

    // ---- held requests ----

    #[tokio::test]
    async fn new_ip_waits_the_hold_on_every_request_of_its_watch() {
        let (v, _) = vestibule("window", config());
        for path in ["/", "/style.css", "/app.js"] {
            let t0 = Instant::now();
            assert_eq!(v.check(&headers(Some(IP), path)).await, StatusCode::OK);
            assert!(t0.elapsed() >= HOLD, "{path} held");
        }
    }

    #[tokio::test]
    async fn known_ip_and_trap_are_answered_at_once() {
        let (v, _) = vestibule("fast", known_only());
        let t0 = Instant::now();
        assert_eq!(v.check(&headers(Some(IP), "/")).await, StatusCode::OK);
        assert_eq!(v.check(&headers(Some(IP), "/.env")).await, StatusCode::FORBIDDEN);
        assert_eq!(v.check(&headers(Some(IP), "/")).await, StatusCode::FORBIDDEN);
        assert!(t0.elapsed() < HOLD / 2, "{:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn a_burst_held_before_its_trap_is_refused_with_it() {
        let (v, _) = vestibule("burst", config());
        let v = Arc::new(v);
        let t0 = Instant::now();
        let before: Vec<_> = (0..20).map(|i| spawn_check(&v, IP, format!("/p{i}"))).collect();
        tokio::time::sleep(HOLD / 3).await;
        assert_eq!(spawn_check(&v, IP, "/.env".into()).await.unwrap(), StatusCode::FORBIDDEN);
        let after: Vec<_> = (0..20).map(|i| spawn_check(&v, IP, format!("/q{i}"))).collect();
        for r in before.into_iter().chain(after) {
            assert_eq!(r.await.unwrap(), StatusCode::FORBIDDEN);
        }
        assert!(t0.elapsed() < HOLD * 3, "{:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn a_trap_after_the_hold_is_too_late_for_earlier_requests() {
        let (v, _) = vestibule("late", config());
        assert_eq!(v.check(&headers(Some(IP), "/")).await, StatusCode::OK);
        assert_eq!(v.check(&headers(Some(IP), "/.env")).await, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_clean_burst_passes_after_one_hold() {
        let (v, _) = vestibule("clean-burst", config());
        let v = Arc::new(v);
        let t0 = Instant::now();
        let burst: Vec<_> = (0..60).map(|i| spawn_check(&v, IP, format!("/p{i}"))).collect();
        for r in burst {
            assert_eq!(r.await.unwrap(), StatusCode::OK);
        }
        assert!(t0.elapsed() >= HOLD && t0.elapsed() < HOLD * 3, "{:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn another_ips_trap_does_not_refuse_this_one() {
        let (v, _) = vestibule("neighbour", config());
        let v = Arc::new(v);
        let held = spawn_check(&v, IP, "/".into());
        assert_eq!(v.check(&headers(Some("203.0.113.70"), "/.env")).await, StatusCode::FORBIDDEN);
        assert_eq!(held.await.unwrap(), StatusCode::OK);
    }

    #[tokio::test]
    async fn one_ip_being_new_does_not_delay_another() {
        let (v, _) = vestibule("other", config());
        let v = Arc::new(v);
        let t0 = Instant::now();
        v.record("198.51.100.4".parse().unwrap(), "/", t0 - Duration::from_secs(20));
        let held = spawn_check(&v, IP, "/".into());
        assert_eq!(v.check(&headers(Some("198.51.100.4"), "/")).await, StatusCode::OK);
        assert!(t0.elapsed() < HOLD / 2, "the known IP was not delayed");
        held.await.unwrap();
    }

    // ---- requests that skip everything ----

    #[tokio::test]
    async fn acme_challenge_passes_at_once_even_when_marked_and_is_not_written() {
        let (v, path) = vestibule("acme", config());
        v.check(&headers(Some(IP), "/.env")).await;
        let t0 = Instant::now();
        assert_eq!(v.check(&headers(Some(IP), "/.well-known/acme-challenge/token")).await, StatusCode::OK);
        assert!(t0.elapsed() < HOLD / 2);
        assert_eq!(lines(&path).len(), 1, "only the trap line");
    }

    #[tokio::test]
    async fn missing_or_bad_ip_header_passes_at_once_and_is_not_recorded() {
        let (v, path) = vestibule("noip", config());
        let t0 = Instant::now();
        assert_eq!(v.check(&headers(None, "/.env")).await, StatusCode::OK);
        assert_eq!(v.check(&headers(Some("not-an-ip"), "/.env")).await, StatusCode::OK);
        assert!(t0.elapsed() < HOLD / 2);
        assert!(lines(&path).is_empty());
        assert!(v.ips.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn ip_header_name_is_configurable() {
        let mut cfg = config();
        cfg.ip_header = "x-client-ip".into();
        let (v, path) = vestibule("header", cfg);
        let mut h = headers(None, "/.env");
        h.insert("x-client-ip", "198.51.100.4".parse().unwrap());
        assert_eq!(v.check(&h).await, StatusCode::FORBIDDEN);
        assert!(lines(&path)[0].contains(" 198.51.100.4 "));
    }

    // ---- over HTTP, as the proxy calls it ----

    async fn http_get(addr: SocketAddr, path: &str, extra: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: vestibule\r\nConnection: close\r\n{extra}\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out.lines().next().unwrap_or_default().to_string()
    }

    #[tokio::test]
    async fn http_routes() {
        let (v, path) = vestibule("http", config());
        let v = Arc::new(v);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                serve_connection(v.clone(), s);
            }
        });
        assert_eq!(http_get(addr, "/healthz", "").await, "HTTP/1.1 200 OK");
        assert_eq!(http_get(addr, "/other", "").await, "HTTP/1.1 404 Not Found");
        let trap = "X-Real-IP: 203.0.113.7\r\nX-Forwarded-Uri: /.env\r\nX-Forwarded-Host: blog.example.org\r\nX-Forwarded-Method: GET\r\n";
        assert_eq!(http_get(addr, "/check", trap).await, "HTTP/1.1 403 Forbidden");
        let other = "X-Real-IP: 198.51.100.4\r\nX-Forwarded-Uri: /\r\n";
        assert_eq!(http_get(addr, "/check", other).await, "HTTP/1.1 200 OK");
        assert_eq!(lines(&path).len(), 2, "only /check requests are written");
    }
}
