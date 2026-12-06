//! End-to-end: runs the real binary, asks it about requests the way a reverse proxy would
//! (X-Real-IP + X-Forwarded-*), and checks what lands in the log file.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const HOLD_MS: u64 = 200;

struct Vestibule {
    child: Child,
    port: u16,
    log: PathBuf,
}

impl Vestibule {
    /// Start the binary on a free port, logging to `log` (appended to, never truncated).
    /// Tests run in parallel: if another one took the port first, start again on a new one.
    fn start(log: &Path) -> Self {
        loop {
            let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let child = Command::new(env!("CARGO_BIN_EXE_vestibule"))
                .env("VESTIBULE_LISTEN", format!("127.0.0.1:{port}"))
                .env("VESTIBULE_LOG_FILE", log)
                .env("VESTIBULE_HOLD_MS", HOLD_MS.to_string())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut v = Self { child, port, log: log.to_path_buf() };
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if v.child.try_wait().unwrap().is_some() {
                    break; // could not bind: try another port
                }
                if v.get("/healthz", &[]) == 200 {
                    return v;
                }
                assert!(Instant::now() < deadline, "vestibule did not start");
                thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// One HTTP/1.1 request to the vestibule; returns the status code (0 if no connection).
    fn get(&self, path: &str, headers: &[(&str, &str)]) -> u16 {
        let Ok(mut s) = TcpStream::connect(("127.0.0.1", self.port)) else { return 0 };
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: vestibule\r\nConnection: close\r\n");
        for (k, v) in headers {
            req += &format!("{k}: {v}\r\n");
        }
        let mut out = String::new();
        if s.write_all(format!("{req}\r\n").as_bytes()).and_then(|_| s.read_to_string(&mut out)).is_err() {
            return 0;
        }
        out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
    }

    /// A request as the proxy forwards it.
    fn check(&self, ip: &str, uri: &str) -> u16 {
        self.get("/check", &[
            ("X-Real-IP", ip),
            ("X-Forwarded-Uri", uri),
            ("X-Forwarded-Host", "example.org"),
            ("X-Forwarded-Method", "GET"),
        ])
    }

    fn lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.log).unwrap_or_default().lines().map(String::from).collect()
    }
}

impl Drop for Vestibule {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn log_path(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("vestibule-e2e-{}-{name}.log", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

fn unix_ms() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64() * 1000.0
}

/// Split a line into `<unix ms> <ip> <host> <method> <uri>`.
fn fields(line: &str) -> (f64, String, String, String, String) {
    let f: Vec<&str> = line.splitn(5, ' ').collect();
    assert_eq!(f.len(), 5, "not 5 fields: {line:?}");
    let (ms, frac) = f[0].split_once('.').expect("ms with decimals");
    assert!(ms.len() == 13 && frac.len() == 3, "timestamp is not unix ms with 3 decimals: {line:?}");
    (f[0].parse().unwrap(), f[1].into(), f[2].into(), f[3].into(), f[4].into())
}

#[test]
fn one_line_per_request_in_order() {
    let v = Vestibule::start(&log_path("order"));
    let before = unix_ms();
    assert_eq!(v.check("198.51.100.1", "/"), 200);
    assert_eq!(v.check("198.51.100.1", "/about?x=1"), 200);
    assert_eq!(v.check("2001:db8::1", "/"), 200);
    let after = unix_ms();

    let lines = v.lines();
    assert_eq!(lines.len(), 3);
    let parsed: Vec<_> = lines.iter().map(|l| fields(l)).collect();
    let got: Vec<_> = parsed.iter().map(|(_, ip, host, m, uri)| format!("{ip} {host} {m} {uri}")).collect();
    assert_eq!(got, [
        "198.51.100.1 example.org GET /",
        "198.51.100.1 example.org GET /about?x=1",
        "2001:db8::1 example.org GET /",
    ]);
    for w in parsed.windows(2) {
        assert!(w[0].0 <= w[1].0, "timestamps go back: {lines:?}");
    }
    assert!(parsed.iter().all(|p| p.0 >= before - 1.0 && p.0 <= after + 1.0), "timestamps off the clock");
}

#[test]
fn line_is_written_when_the_request_arrives_not_after_the_hold() {
    let v = Vestibule::start(&log_path("hold"));
    let sent = unix_ms();
    assert_eq!(v.check("198.51.100.2", "/"), 200);
    let answered = unix_ms();
    assert!(answered - sent >= HOLD_MS as f64, "a new IP is held");
    let (ms, ..) = fields(&v.lines()[0]);
    assert!(ms - sent < HOLD_MS as f64 / 2.0, "written {:.0} ms after sending", ms - sent);
}

#[test]
fn a_parallel_burst_is_written_whole_and_refused() {
    let v = Vestibule::start(&log_path("burst"));
    let codes: Vec<u16> = thread::scope(|s| {
        let handles: Vec<_> = (0..30)
            .map(|i| {
                let uri = match i {
                    0 => "/".to_string(),
                    1 => "/.env".to_string(),
                    _ => format!("/page-{i}"),
                };
                let v = &v;
                s.spawn(move || v.check("198.51.100.3", &uri))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(codes.iter().all(|&c| c == 403), "{codes:?}");

    let lines = v.lines();
    assert_eq!(lines.len(), 30);
    let mut uris: Vec<String> = lines.iter().map(|l| fields(l).4).collect();
    uris.sort();
    let mut want: Vec<String> = ["/".into(), "/.env".into()].into_iter().chain((2..30).map(|i| format!("/page-{i}"))).collect();
    want.sort();
    assert_eq!(uris, want, "every request written once, no torn lines");
}

#[test]
fn refused_requests_are_written_too() {
    let v = Vestibule::start(&log_path("refused"));
    assert_eq!(v.check("198.51.100.4", "/wp-login.php"), 403);
    assert_eq!(v.check("198.51.100.4", "/"), 403);
    let uris: Vec<String> = v.lines().iter().map(|l| fields(l).4).collect();
    assert_eq!(uris, ["/wp-login.php", "/"]);
}

#[test]
fn not_written_acme_health_and_requests_without_ip() {
    let v = Vestibule::start(&log_path("skip"));
    assert_eq!(v.check("198.51.100.5", "/.well-known/acme-challenge/token"), 200);
    assert_eq!(v.get("/healthz", &[]), 200);
    assert_eq!(v.get("/check", &[("X-Forwarded-Uri", "/")]), 200);
    assert_eq!(v.get("/check", &[("X-Real-IP", "not-an-ip"), ("X-Forwarded-Uri", "/")]), 200);
    assert!(v.lines().is_empty(), "{:?}", v.lines());
}

#[test]
fn missing_host_and_method_are_dashes() {
    let v = Vestibule::start(&log_path("dashes"));
    v.get("/check", &[("X-Real-IP", "198.51.100.6"), ("X-Forwarded-Uri", "/x")]);
    let (_, ip, host, method, uri) = fields(&v.lines()[0]);
    assert_eq!((ip.as_str(), host.as_str(), method.as_str(), uri.as_str()), ("198.51.100.6", "-", "-", "/x"));
}

#[test]
fn log_is_appended_across_restarts() {
    let path = log_path("restart");
    {
        let v = Vestibule::start(&path);
        v.check("198.51.100.7", "/first");
    }
    let v = Vestibule::start(&path);
    v.check("198.51.100.7", "/second");
    let uris: Vec<String> = v.lines().iter().map(|l| fields(l).4).collect();
    assert_eq!(uris, ["/first", "/second"]);
}

#[test]
fn exits_when_the_log_file_cannot_be_opened() {
    let status = Command::new(env!("CARGO_BIN_EXE_vestibule"))
        .env("VESTIBULE_LISTEN", "127.0.0.1:0")
        .env("VESTIBULE_LOG_FILE", "/nonexistent-dir/vestibule.log")
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
}
