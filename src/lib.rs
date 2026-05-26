//! CrowdSec bouncer as an http-wasm plugin for Sōzune.
//!
//! On each request it reads the client IP, asks the CrowdSec LAPI whether that
//! IP has an active decision, and short-circuits with 403 if so. This is the
//! "live" mode of the reference Traefik bouncer: one LAPI call per request, no
//! local cache (kept simple for a first cut).
//!
//! Outbound HTTP uses Sōzune's `http_fetch` extension (not part of the
//! http-wasm spec), so this guest only runs on a host that provides it.
//!
//! Configuration (JSON via `get_config`):
//! ```json
//! { "lapi_host": "crowdsec:8080", "lapi_key": "...",
//!   "scheme": "http", "path": "/" }
//! ```

// We target wasm32-unknown-unknown. std compiles there (we just avoid I/O),
// which gives us a working allocator without pulling in a no_std allocator
// crate. The guest only uses String/Vec/format and the http_handler imports.

const REQUEST: i32 = 0;
const RESPONSE: i32 = 1;

#[link(wasm_import_module = "http_handler")]
unsafe extern "C" {
    fn get_config(buf: i32, buf_limit: i32) -> i32;
    fn get_source_addr(buf: i32, buf_limit: i32) -> i32;
    fn get_header_values(kind: i32, name: i32, name_len: i32, buf: i32, buf_limit: i32) -> i64;
    fn set_status_code(status: i32);
    fn write_body(kind: i32, body: i32, body_len: i32);
    fn http_fetch(req_ptr: i32, req_len: i32, resp_ptr: i32, resp_limit: i32) -> i64;
}

// --- small helpers over the host ABI ---

/// Read up to `cap` bytes written by a `get_*(buf, limit) -> len` host function.
fn read_via<F: Fn(i32, i32) -> i32>(cap: usize, f: F) -> Vec<u8> {
    let mut buf = vec![0u8; cap];
    let len = f(buf.as_mut_ptr() as i32, cap as i32);
    let len = if len < 0 { 0 } else { (len as usize).min(cap) };
    buf.truncate(len);
    buf
}

fn config_bytes() -> Vec<u8> {
    read_via(1024, |p, l| unsafe { get_config(p, l) })
}

fn source_addr() -> String {
    let bytes = read_via(64, |p, l| unsafe { get_source_addr(p, l) });
    String::from_utf8(bytes).unwrap_or_default()
}

/// First value of a request header, or empty.
fn request_header(name: &str) -> String {
    let mut buf = vec![0u8; 256];
    let res = unsafe {
        get_header_values(
            REQUEST,
            name.as_ptr() as i32,
            name.len() as i32,
            buf.as_mut_ptr() as i32,
            256,
        )
    };
    let len = (res & 0xffff_ffff) as usize;
    buf.truncate(len.min(256));
    // values are NUL-terminated; take the first
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..end].to_vec()).unwrap_or_default()
}

// --- minimal JSON-ish field extraction (config is admin-controlled) ---

/// Extract a string field `"key": "value"` from a flat JSON object. Avoids a
/// JSON dependency in no_std; the config shape is fixed and trusted.
fn json_str_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let colon = rest.find(':')?;
    let after = &rest[colon + 1..];
    let q1 = after.find('"')? + 1;
    let q2 = after[q1..].find('"')? + q1;
    Some(after[q1..q2].into())
}

// --- client IP resolution ---

/// Resolve the real client IP: prefer the leftmost X-Forwarded-For entry, fall
/// back to the connection source address (stripping the port).
fn client_ip() -> String {
    let xff = request_header("x-forwarded-for");
    if !xff.is_empty() {
        if let Some(first) = xff.split(',').next() {
            return first.trim().into();
        }
    }
    let addr = source_addr();
    // strip ":port" — handles IPv4 "1.2.3.4:5" (IPv6 source addrs are rare here)
    match addr.rsplit_once(':') {
        Some((ip, _)) => ip.into(),
        None => addr,
    }
}

// --- http_fetch wire codec (matches http-wasm-host::fetch::codec) ---

fn put(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

/// Call the LAPI for `ip`; returns the response body bytes, or None on failure.
fn lapi_query(scheme: &str, host: &str, path: &str, key: &str, ip: &str) -> Option<Vec<u8>> {
    let sep = if path.ends_with('/') { "" } else { "/" };
    let url = format!("{scheme}://{host}{path}{sep}v1/decisions?type=ban&ip={ip}");

    let mut req = Vec::new();
    put(&mut req, b"GET");
    put(&mut req, url.as_bytes());
    // one header: X-Api-Key
    req.extend_from_slice(&1u32.to_le_bytes());
    put(&mut req, b"X-Api-Key");
    put(&mut req, key.as_bytes());
    put(&mut req, b""); // empty body

    let mut resp = vec![0u8; 4096];
    let packed = unsafe {
        http_fetch(
            req.as_ptr() as i32,
            req.len() as i32,
            resp.as_mut_ptr() as i32,
            resp.len() as i32,
        )
    };
    let ok = (packed >> 32) as u32;
    if ok == 0 {
        return None;
    }
    let len = (packed & 0xffff_ffff) as usize;
    resp.truncate(len.min(4096));

    // response = status(u32) + header_count(u32) + headers + body(len-prefixed).
    // We only need the body to tell "no decision" (null/[]) from "banned".
    decode_response_body(&resp)
}

fn take_u32(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    if end > buf.len() {
        return None;
    }
    let v = u32::from_le_bytes(buf[*pos..end].try_into().ok()?);
    *pos = end;
    Some(v)
}

fn take_bytes(buf: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = take_u32(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let out = buf[*pos..end].to_vec();
    *pos = end;
    Some(out)
}

fn decode_response_body(buf: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0;
    let _status = take_u32(buf, &mut pos)?;
    let count = take_u32(buf, &mut pos)?;
    for _ in 0..count {
        let _ = take_bytes(buf, &mut pos)?; // name
        let _ = take_bytes(buf, &mut pos)?; // value
    }
    take_bytes(buf, &mut pos)
}

/// CrowdSec returns `null` (or an empty array) when an IP has no active
/// decision. Anything else means there is at least one decision → block.
fn body_indicates_ban(body: &[u8]) -> bool {
    let s = core::str::from_utf8(body).unwrap_or("").trim();
    !(s.is_empty() || s == "null" || s == "[]")
}

#[unsafe(no_mangle)]
pub extern "C" fn handle_request() -> i64 {
    let cfg = config_bytes();
    let cfg = core::str::from_utf8(&cfg).unwrap_or("");

    let host = match json_str_field(cfg, "lapi_host") {
        Some(h) => h,
        None => return 1, // misconfigured: fail open (allow)
    };
    let key = json_str_field(cfg, "lapi_key").unwrap_or_default();
    let scheme = json_str_field(cfg, "scheme").unwrap_or_else(|| "http".into());
    let path = json_str_field(cfg, "path").unwrap_or_else(|| "/".into());

    let ip = client_ip();
    if ip.is_empty() {
        return 1; // no IP to check: allow
    }

    match lapi_query(&scheme, &host, &path, &key, &ip) {
        Some(body) if body_indicates_ban(&body) => {
            unsafe {
                set_status_code(403);
                let msg = b"blocked by CrowdSec";
                write_body(RESPONSE, msg.as_ptr() as i32, msg.len() as i32);
            }
            0 // stop
        }
        // No decision, or LAPI unreachable: fail open and allow the request.
        _ => 1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn handle_response(_req_ctx: i32, _is_error: i32) {}
