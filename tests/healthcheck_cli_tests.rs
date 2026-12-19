//! `blockchain healthcheck` is the container healthcheck in the shell-less distroless image,
//! so its exit code must track the HTTP status of the probed endpoint.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::thread;

/// Serves exactly one HTTP response with `status_line`, returning the request it received.
fn one_shot_server(status_line: &'static str) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/health", listener.local_addr().unwrap());
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        // Read until the end of the request headers (TCP may deliver it in pieces).
        let mut req = Vec::new();
        let mut chunk = [0u8; 256];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            match sock.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&chunk[..n]),
            }
        }
        let body = "{}";
        let _ = write!(
            sock,
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        String::from_utf8_lossy(&req).into_owned()
    });
    (url, handle)
}

fn healthcheck(url: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blockchain"))
        .args(["healthcheck", "--url", url, "--timeout-secs", "2"])
        .output()
        .unwrap()
}

#[test]
fn healthcheck_succeeds_on_2xx_and_sends_get_to_path() {
    let (url, server) = one_shot_server("HTTP/1.1 200 OK");
    let out = healthcheck(&url);
    let req = server.join().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        req.starts_with("GET /health HTTP/1.1\r\n"),
        "request was: {req:?}"
    );
}

#[test]
fn healthcheck_fails_on_non_2xx() {
    let (url, server) = one_shot_server("HTTP/1.1 503 Service Unavailable");
    let out = healthcheck(&url);
    server.join().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("HTTP 503"));
}

#[test]
fn healthcheck_fails_when_nothing_listens() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let out = healthcheck(&format!("http://127.0.0.1:{port}/health"));
    assert!(!out.status.success());
}

#[test]
fn healthcheck_rejects_non_http_urls() {
    let out = healthcheck("https://127.0.0.1:8080/health");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("http://"));
}
