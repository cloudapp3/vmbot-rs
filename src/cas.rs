//! Combot Anti-Spam (CAS) async lookup client with bounded TTL cache and fail-open behavior.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use serde::Deserialize;

const DEFAULT_CAS_TIMEOUT: Duration = Duration::from_millis(2500);
const DEFAULT_POSITIVE_TTL: Duration = Duration::from_secs(3600);
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_CACHE_ENTRIES: usize = 8192;
const MAX_CAS_BODY_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy)]
struct CacheEntry {
    banned: bool,
    expires_at: Instant,
}

#[derive(Deserialize)]
struct CasResponse {
    ok: bool,
}

/// Async CAS client (`https://api.cas.chat/check?user_id=<id>`).
/// Network or upstream errors return `Err`, and callers fail open so group chat never stalls.
pub struct CasClient {
    base_url: String,
    http: reqwest::Client,
    cache: RwLock<HashMap<i64, CacheEntry>>,
}

impl CasClient {
    pub fn new(base_url: &str) -> Self {
        let trimmed = base_url.trim().trim_end_matches('/');
        let normalized = if trimmed.is_empty() {
            "https://api.cas.chat".to_owned()
        } else {
            trimmed.to_owned()
        };
        let http = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CAS_TIMEOUT)
            .timeout(DEFAULT_CAS_TIMEOUT)
            .user_agent("vmbot-rs/0.1 (+https://github.com/cloudapp3/vmbot-rs)")
            .build()
            .expect("valid CAS reqwest client");
        Self {
            base_url: normalized,
            http,
            cache: RwLock::new(HashMap::new()),
        }
    }

    pub async fn is_banned(&self, user_id: i64) -> Result<bool, String> {
        if user_id <= 0 {
            return Ok(false);
        }
        let now = Instant::now();
        if let Ok(guard) = self.cache.read()
            && let Some(entry) = guard.get(&user_id)
            && now < entry.expires_at
        {
            return Ok(entry.banned);
        }

        let url = format!("{}/check?user_id={user_id}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("cas request failed: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("cas unexpected HTTP status {}", resp.status()));
        }

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("cas read body failed: {e}"))?;
        if bytes.len() > MAX_CAS_BODY_BYTES {
            return Err("cas response exceeded 32 KiB limit".to_owned());
        }

        let parsed: CasResponse =
            serde_json::from_slice(&bytes).map_err(|e| format!("cas decode JSON failed: {e}"))?;

        let ttl = if parsed.ok {
            DEFAULT_POSITIVE_TTL
        } else {
            DEFAULT_NEGATIVE_TTL
        };

        if let Ok(mut guard) = self.cache.write() {
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.retain(|_, v| now < v.expires_at);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(
                user_id,
                CacheEntry {
                    banned: parsed.ok,
                    expires_at: now + ttl,
                },
            );
        }

        Ok(parsed.ok)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn caches_positive_and_negative_verdicts_and_fails_open_on_http_500() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let n = hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let len = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..len]);
                let (status, body) = if req.contains("user_id=666") {
                    ("200 OK", r#"{"ok":true,"result":{"offenses":3}}"#)
                } else if req.contains("user_id=777") {
                    (
                        "200 OK",
                        r#"{"ok":false,"description":"Record not found."}"#,
                    )
                } else {
                    let _ = n;
                    ("502 Bad Gateway", r#"upstream error"#)
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            }
        });

        let client = CasClient::new(&format!("http://{addr}"));
        assert!(client.is_banned(666).await.unwrap());
        // Second lookup must hit in-memory TTL cache without opening a new socket.
        assert!(client.is_banned(666).await.unwrap());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        assert!(!client.is_banned(777).await.unwrap());
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Upstream 502 surfaces Err so caller fails open without caching bad state.
        assert!(client.is_banned(888).await.is_err());
    }
}
