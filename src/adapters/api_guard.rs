use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_TRACKED_CLIENTS: usize = 16_384;
const STALE_BUCKET_AGE: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardRejection {
    Unauthorized,
    RateLimited,
}

#[derive(Clone, Default)]
pub struct ApiGuardConfig {
    pub bearer_token: Option<String>,
    pub rate_limit_rps: u32,
    pub rate_limit_burst: u32,
}

impl fmt::Debug for ApiGuardConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiGuardConfig")
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("rate_limit_rps", &self.rate_limit_rps)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .finish()
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Edge security guard providing constant-time BLAKE3 Bearer token verification
/// and bounded per-IP token-bucket rate limiting for both REST and gRPC listeners.
pub struct ApiGuard {
    expected_token_hash: Option<[u8; 32]>,
    rate_limit_rps: u32,
    rate_limit_burst: u32,
    buckets: Mutex<HashMap<IpAddr, TokenBucket>>,
}

impl fmt::Debug for ApiGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiGuard")
            .field(
                "expected_token_hash",
                &self.expected_token_hash.map(|_| "[REDACTED]"),
            )
            .field("rate_limit_rps", &self.rate_limit_rps)
            .field("rate_limit_burst", &self.rate_limit_burst)
            .finish()
    }
}

impl ApiGuard {
    pub fn from_config(cfg: &ApiGuardConfig) -> Option<Arc<Self>> {
        let token = cfg
            .bearer_token
            .as_deref()
            .filter(|t| !t.is_empty());
        if token.is_none() && cfg.rate_limit_rps == 0 {
            return None;
        }
        Some(Arc::new(Self::new(
            token,
            cfg.rate_limit_rps,
            cfg.rate_limit_burst,
        )))
    }

    pub fn new(bearer_token: Option<&str>, rate_limit_rps: u32, rate_limit_burst: u32) -> Self {
        let expected_token_hash = bearer_token
            .filter(|t| !t.is_empty())
            .map(|t| *blake3::hash(t.as_bytes()).as_bytes());
        let effective_burst = if rate_limit_rps == 0 {
            0
        } else {
            rate_limit_burst.max(rate_limit_rps).max(1)
        };
        Self {
            expected_token_hash,
            rate_limit_rps,
            rate_limit_burst: effective_burst,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Constant-time comparison over fixed 32-byte BLAKE3 digests prevents token length and prefix timing leaks.
    pub fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(expected) = self.expected_token_hash else {
            return true;
        };
        let Some(raw) = auth_header else {
            return false;
        };
        let trimmed = raw.trim();
        let Some(scheme) = trimmed.get(..7) else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer ") {
            return false;
        }
        let provided = trimmed[7..].trim();
        if provided.is_empty() {
            return false;
        }

        let actual = *blake3::hash(provided.as_bytes()).as_bytes();
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    pub fn check_rate_limit(&self, client_ip: IpAddr) -> bool {
        if self.rate_limit_rps == 0 {
            return true;
        }

        let now = Instant::now();
        let rate = f64::from(self.rate_limit_rps);
        let burst = f64::from(self.rate_limit_burst.max(1));

        let mut guard = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if guard.len() >= MAX_TRACKED_CLIENTS && !guard.contains_key(&client_ip) {
            guard.retain(|_, b| now.saturating_duration_since(b.last_refill) < STALE_BUCKET_AGE);
            if guard.len() >= MAX_TRACKED_CLIENTS {
                guard.clear();
            }
        }

        let bucket = guard.entry(client_ip).or_insert_with(|| TokenBucket {
            tokens: burst,
            last_refill: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    pub fn check_request(
        &self,
        client_ip: IpAddr,
        auth_header: Option<&str>,
        require_auth: bool,
    ) -> Result<(), GuardRejection> {
        if require_auth && !self.verify_bearer(auth_header) {
            return Err(GuardRejection::Unauthorized);
        }
        if !self.check_rate_limit(client_ip) {
            return Err(GuardRejection::RateLimited);
        }
        Ok(())
    }
}
