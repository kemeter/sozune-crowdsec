//! Loads the compiled CrowdSec guest into the http-wasm host with a fake LAPI
//! and checks both outcomes: an IP with a decision is blocked (403), an IP with
//! none is allowed through.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use http_wasm_host::{
    FetchRequest, FetchResponse, Fetcher, HeaderKind, Host, Limits, Next, Plugin,
};

fn guest_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let status = Command::new("cargo")
            .args(["build", "--release", "--target", "wasm32-unknown-unknown"])
            .current_dir(&dir)
            .status()
            .expect("cargo build for guest");
        assert!(status.success());
        std::fs::read(dir.join("target/wasm32-unknown-unknown/release/sozune_crowdsec.wasm"))
            .expect("read guest wasm")
    })
}

/// Fake LAPI: returns a fixed body for any request, and records the URL +
/// X-Api-Key it received so the test can assert the guest built them right.
struct FakeLapi {
    body: String,
    seen_url: Mutex<String>,
    seen_key: Mutex<String>,
}

impl Fetcher for FakeLapi {
    fn fetch(&self, request: FetchRequest) -> Result<FetchResponse, String> {
        *self.seen_url.lock().unwrap() = request.url.clone();
        for (n, v) in &request.headers {
            if n.eq_ignore_ascii_case("x-api-key") {
                *self.seen_key.lock().unwrap() = v.clone();
            }
        }
        Ok(FetchResponse {
            status: 200,
            headers: vec![],
            body: self.body.clone().into_bytes(),
        })
    }
}

#[derive(Default)]
struct TestHost {
    req_headers: HashMap<String, Vec<String>>,
    status: u32,
    resp_body: Vec<u8>,
}

impl Host for TestHost {
    fn method(&self) -> String {
        "GET".into()
    }
    fn set_method(&mut self, _: &str) {}
    fn uri(&self) -> String {
        "/".into()
    }
    fn set_uri(&mut self, _: &str) {}
    fn protocol_version(&self) -> String {
        "HTTP/1.1".into()
    }
    fn source_addr(&self) -> String {
        "203.0.113.7:5555".into()
    }
    fn status_code(&self) -> u32 {
        self.status
    }
    fn set_status_code(&mut self, s: u32) {
        self.status = s;
    }
    fn header_names(&self, _: HeaderKind) -> Vec<String> {
        self.req_headers.keys().cloned().collect()
    }
    fn header_values(&self, kind: HeaderKind, name: &str) -> Vec<String> {
        if matches!(kind, HeaderKind::Request) {
            self.req_headers
                .get(&name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default()
        } else {
            vec![]
        }
    }
    fn set_header_value(&mut self, _: HeaderKind, _: &str, _: &str) {}
    fn add_header_value(&mut self, _: HeaderKind, _: &str, _: &str) {}
    fn remove_header(&mut self, _: HeaderKind, _: &str) {}
    fn read_body(&mut self, _: HeaderKind, _: usize) -> Vec<u8> {
        vec![]
    }
    fn write_body(&mut self, kind: HeaderKind, data: &[u8]) {
        if matches!(kind, HeaderKind::Response) {
            self.resp_body = data.to_vec();
        }
    }
    fn config(&self) -> Vec<u8> {
        br#"{"lapi_host":"crowdsec:8080","lapi_key":"test-key","scheme":"http","path":"/"}"#
            .to_vec()
    }
}

fn run(lapi_body: &str) -> (Next, TestHost, Arc<FakeLapi>) {
    let lapi = Arc::new(FakeLapi {
        body: lapi_body.into(),
        seen_url: Mutex::new(String::new()),
        seen_key: Mutex::new(String::new()),
    });
    let plugin = Plugin::from_bytes(guest_wasm(), Limits::default())
        .unwrap()
        .with_fetcher(lapi.clone());
    let mut host = TestHost::default();
    let next = plugin.handle_request(&mut host).unwrap();
    (next, host, lapi)
}

#[test]
fn ip_with_decision_is_blocked() {
    let decision = r#"[{"id":1,"type":"ban","value":"203.0.113.7"}]"#;
    let (next, host, lapi) = run(decision);

    assert_eq!(next, Next::Stop);
    assert_eq!(host.status, 403);
    assert_eq!(host.resp_body, b"blocked by CrowdSec");
    // the guest queried the configured LAPI with the client IP and the key
    assert!(lapi.seen_url.lock().unwrap().contains("ip=203.0.113.7"));
    assert!(lapi.seen_url.lock().unwrap().contains("crowdsec:8080"));
    assert_eq!(*lapi.seen_key.lock().unwrap(), "test-key");
}

#[test]
fn ip_without_decision_is_allowed() {
    let (next, host, _) = run("null");
    assert_eq!(next, Next::Continue(0));
    assert_eq!(host.status, 0);
}
