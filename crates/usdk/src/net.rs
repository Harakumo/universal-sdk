//! Downloads: one shared HTTP agent that keeps connections open and retries hiccups.
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};

pub struct Net {
    agent: ureq::Agent,
    pub bytes: AtomicU64,
}

impl Net {
    pub fn new() -> Net {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(30))
            .timeout_read(Duration::from_secs(120))
            .user_agent(concat!("usdk/", env!("CARGO_PKG_VERSION")))
            .max_idle_connections_per_host(32)
            .build();
        Net {
            agent,
            bytes: AtomicU64::new(0),
        }
    }

    /// GET a URL and return the body, retrying network errors and server errors.
    pub fn get(&self, url: &str) -> Result<Vec<u8>> {
        self.fetch(url, None, None)
    }

    /// GET with an Accept header (PyPI's JSON simple API needs one).
    pub fn get_accept(&self, url: &str, accept: &str) -> Result<Vec<u8>> {
        self.fetch(url, Some(accept), None)
    }

    /// POST a JSON body and parse the JSON answer (OSV's batch API).
    pub fn post_json(&self, url: &str, body: &serde_json::Value) -> Result<serde_json::Value> {
        let text = serde_json::to_string(body)?;
        Ok(serde_json::from_slice(&self.fetch(
            url,
            None,
            Some(&text),
        )?)?)
    }

    fn fetch(&self, url: &str, accept: Option<&str>, body: Option<&str>) -> Result<Vec<u8>> {
        let verb = if body.is_some() { "POST" } else { "GET" };
        let mut last_error = String::new();
        for attempt in 0..4u64 {
            let mut request = if body.is_some() {
                self.agent.post(url)
            } else {
                self.agent.get(url)
            };
            if let Some(accept) = accept {
                request = request.set("Accept", accept);
            }
            let result = match body {
                Some(text) => request
                    .set("Content-Type", "application/json")
                    .send_string(text),
                None => request.call(),
            };
            match result {
                Ok(resp) => {
                    let mut data = Vec::new();
                    resp.into_reader()
                        .take(4_000_000_000)
                        .read_to_end(&mut data)
                        .with_context(|| format!("reading {url}"))?;
                    self.bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    return Ok(data);
                }
                Err(ureq::Error::Status(code, _)) if code < 500 => {
                    bail!("{verb} {url} failed with HTTP {code}")
                }
                Err(e) => {
                    last_error = e.to_string();
                    std::thread::sleep(Duration::from_millis(300 * (attempt + 1)));
                }
            }
        }
        bail!("{verb} {url} failed after 4 attempts: {last_error}")
    }
}
