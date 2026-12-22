use crate::adapters::push::{PushError, PushProvider};
use crate::config::ApnsCredentials;
use crate::domain::device::PushToken;
use async_trait::async_trait;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

/// APNs production base URL.
const APNS_PRODUCTION_URL: &str = "https://api.push.apple.com";

/// APNs sandbox base URL.
const APNS_SANDBOX_URL: &str = "https://api.sandbox.push.apple.com";

/// How long to reuse a signed ES256 provider JWT (45 minutes; Apple accepts up to 60 minutes).
const TOKEN_TTL_SECS: u64 = 45 * 60;

/// Seconds since the UNIX epoch.
fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// JWT claims required by APNs token-based authentication.
#[derive(Debug, Serialize)]
struct ApnsClaims<'a> {
    iss: &'a str,
    iat: u64,
}

/// A cached APNs ES256 provider JWT with its issue time.
#[derive(Clone)]
struct CachedJwt {
    token: String,
    issued_at: u64,
}

impl std::fmt::Debug for CachedJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedJwt").field("issued_at", &self.issued_at).finish_non_exhaustive()
    }
}

impl CachedJwt {
    const fn is_stale(&self, now: u64) -> bool {
        now.saturating_sub(self.issued_at) >= TOKEN_TTL_SECS
    }
}

/// Error body returned by APNs on non-200 responses.
#[derive(Debug, Deserialize)]
struct ApnsErrorResponse {
    reason: Option<String>,
}

/// APNs notification payload.
#[derive(Debug, Serialize)]
struct ApnsPayload {
    aps: ApnsAps,
}

#[derive(Debug, Serialize)]
struct ApnsAps {
    alert: ApnsAlert,
    #[serde(rename = "mutable-content")]
    mutable_content: u8,
    sound: &'static str,
}

#[derive(Debug, Serialize)]
struct ApnsAlert {
    title: &'static str,
    body: &'static str,
}

const DEFAULT_PAYLOAD: ApnsPayload = ApnsPayload {
    aps: ApnsAps { alert: ApnsAlert { title: "Obscura", body: "New message" }, mutable_content: 1, sound: "default" },
};

/// Direct Apple Push Notification service (APNs) HTTP/2 push provider.
///
/// Signs ES256 provider JWTs using an Apple `.p8` EC private key, caches them
/// for 45 minutes, and delivers alert notifications with `mutable-content: 1`.
pub struct ApnsPushProvider {
    key_id: String,
    team_id: String,
    bundle_id: String,
    encoding_key: EncodingKey,
    http: reqwest::Client,
    token_cache: Arc<RwLock<Option<CachedJwt>>>,
    ttl_secs: u64,
    base_url: String,
}

impl std::fmt::Debug for ApnsPushProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApnsPushProvider")
            .field("key_id", &self.key_id)
            .field("team_id", &self.team_id)
            .field("bundle_id", &self.bundle_id)
            .field("ttl_secs", &self.ttl_secs)
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl ApnsPushProvider {
    /// Creates a new `ApnsPushProvider` by reading the `.p8` EC private key PEM from `key_file`.
    ///
    /// # Errors
    /// Returns an error if the key file cannot be read or parsed as an EC PEM private key.
    pub fn new(credentials: ApnsCredentials<'_>, sandbox: bool, ttl_secs: u64) -> Result<Self, anyhow::Error> {
        let ApnsCredentials { key_id, team_id, key_file, bundle_id } = credentials;

        let key_pem = std::fs::read_to_string(key_file)
            .map_err(|e| anyhow::anyhow!("Failed to read APNs key file '{key_file}': {e}"))?;

        let encoding_key = EncodingKey::from_ec_pem(key_pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to parse EC private key from APNs key file: {e}"))?;

        let base_url = if sandbox { APNS_SANDBOX_URL } else { APNS_PRODUCTION_URL }.to_string();

        Ok(Self {
            key_id: key_id.to_string(),
            team_id: team_id.to_string(),
            bundle_id: bundle_id.to_string(),
            encoding_key,
            http: reqwest::Client::new(),
            token_cache: Arc::new(RwLock::new(None)),
            ttl_secs,
            base_url,
        })
    }

    /// Returns a valid ES256 provider JWT, signing and caching a fresh one if needed.
    async fn get_provider_jwt(&self, now: u64) -> Result<String, PushError> {
        // Fast path: read lock
        {
            let cache = self.token_cache.read().await;
            if let Some(ref cached) = *cache
                && !cached.is_stale(now)
            {
                return Ok(cached.token.clone());
            }
        }

        // Slow path: write lock to refresh
        let mut cache = self.token_cache.write().await;

        // Double-check after acquiring write lock
        if let Some(ref cached) = *cache
            && !cached.is_stale(now)
        {
            return Ok(cached.token.clone());
        }

        let token = self.sign_jwt(now)?;
        *cache = Some(CachedJwt { token: token.clone(), issued_at: now });
        drop(cache);
        Ok(token)
    }

    fn sign_jwt(&self, now: u64) -> Result<String, PushError> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let claims = ApnsClaims { iss: &self.team_id, iat: now };
        jsonwebtoken::encode(&header, &claims, &self.encoding_key)
            .map_err(|e| PushError::Other(anyhow::anyhow!("Failed to sign APNs provider JWT: {e}")))
    }

    async fn invalidate_cached_jwt(&self, failed_jwt: &str) {
        let mut cache = self.token_cache.write().await;
        if cache.as_ref().is_some_and(|c| c.token == failed_jwt) {
            *cache = None;
        }
    }

    /// Sends a push notification to a single APNs device token.
    #[tracing::instrument(level = "debug", skip(self, device_token), err)]
    async fn send_apns_message(&self, device_token: &str) -> Result<(), PushError> {
        let now = now_secs();
        let jwt = self.get_provider_jwt(now).await?;
        let url = format!("{}/3/device/{device_token}", self.base_url);
        let expiration = now.saturating_add(self.ttl_secs).to_string();

        let resp = self
            .http
            .post(&url)
            .header("authorization", format!("bearer {jwt}"))
            .header("apns-topic", &self.bundle_id)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-collapse-id", "obscura_check")
            .header("apns-expiration", expiration)
            .json(&DEFAULT_PAYLOAD)
            .send()
            .await
            .map_err(|e| PushError::Other(anyhow::anyhow!("APNs request failed: {}", e.without_url())))?;

        let status = resp.status();
        if status == reqwest::StatusCode::OK {
            return Ok(());
        }

        let body = resp.text().await.unwrap_or_default();
        let reason = serde_json::from_str::<ApnsErrorResponse>(&body).ok().and_then(|r| r.reason);

        if status == reqwest::StatusCode::FORBIDDEN && reason.as_deref() == Some("ExpiredProviderToken") {
            self.invalidate_cached_jwt(&jwt).await;
        }

        Err(classify_error(status, reason.as_deref(), &body))
    }
}

fn classify_error(status: reqwest::StatusCode, reason: Option<&str>, body: &str) -> PushError {
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return PushError::QuotaExceeded;
    }

    if status == reqwest::StatusCode::GONE {
        return PushError::Unregistered;
    }

    if status == reqwest::StatusCode::BAD_REQUEST
        && matches!(reason, Some("BadDeviceToken" | "DeviceTokenNotForTopic" | "Unregistered"))
    {
        return PushError::Unregistered;
    }

    PushError::Other(anyhow::anyhow!("APNs request failed with HTTP {status}: {body}"))
}

#[async_trait]
impl PushProvider for ApnsPushProvider {
    #[tracing::instrument(level = "debug", skip(self, target), err)]
    async fn send_push(&self, target: &PushToken) -> Result<(), PushError> {
        self.send_apns_message(target.as_str()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::device::PushPlatform;
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::Path;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use jsonwebtoken::{DecodingKey, Validation};
    use std::io::Write;
    use tempfile::NamedTempFile;
    use tokio::sync::Mutex;

    // Test-only P-256 EC private key (PKCS#8 PEM). NOT a real credential.
    const TEST_EC_PRIVATE_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg38BDQriFjlE7oZZ4\n\
VFZh13q3N8TDAuLVddhn/txZsjehRANCAATQxw5blxbxyItMgRXU34M1Dj17EhyL\n\
Eg3dTQh05uzClvsQ2cNNnSr9jyZlBEtriRThN0mwMQvDD7JG3dcKyQ2K\n\
-----END PRIVATE KEY-----\n";

    // Matching test-only P-256 EC public key (SPKI PEM).
    const TEST_EC_PUBLIC_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0McOW5cW8ciLTIEV1N+DNQ49exIc\n\
ixIN3U0IdObswpb7ENnDTZ0q/Y8mZQRLa4kU4TdJsDELww+yRt3XCskNig==\n\
-----END PUBLIC KEY-----\n";

    #[derive(Debug, Deserialize)]
    struct DecodedClaims {
        iss: String,
        iat: u64,
    }

    fn apns_token() -> PushToken {
        PushToken::parse(PushPlatform::Apns, &"ab".repeat(32)).unwrap()
    }

    fn mock_provider(base_url: &str) -> ApnsPushProvider {
        ApnsPushProvider {
            key_id: "KEY1234567".to_string(),
            team_id: "TEAM123456".to_string(),
            bundle_id: "com.obscura.ios".to_string(),
            encoding_key: EncodingKey::from_ec_pem(TEST_EC_PRIVATE_PEM.as_bytes()).expect("Valid test EC key"),
            http: reqwest::Client::new(),
            token_cache: Arc::new(RwLock::new(None)),
            ttl_secs: 604_800,
            base_url: base_url.to_string(),
        }
    }

    async fn start_mock_apns(status: StatusCode, body: &'static str) -> String {
        let app = Router::new().route("/3/device/{device_token}", post(move || async move { (status, body) }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, app).into_future());
        format!("http://{addr}")
    }

    // ── Debug redaction tests ────────────────────────────────────────────

    #[test]
    fn debug_redacts_secrets() {
        let provider = mock_provider("https://api.push.apple.com");
        let debug = format!("{provider:?}");
        assert!(debug.contains("KEY1234567"));
        assert!(debug.contains("com.obscura.ios"));
        assert!(!debug.contains("BEGIN PRIVATE KEY"));

        let cached = CachedJwt { token: "super-secret-jwt".to_string(), issued_at: 12345 };
        let cached_debug = format!("{cached:?}");
        assert!(cached_debug.contains("issued_at"));
        assert!(!cached_debug.contains("super-secret-jwt"));
    }

    // ── JWT signing & caching tests ──────────────────────────────────────

    #[tokio::test]
    async fn jwt_signing_and_caching() {
        let provider = mock_provider("http://unused");

        let jwt1 = provider.get_provider_jwt(1_000).await.unwrap();
        let jwt2 = provider.get_provider_jwt(1_000 + TOKEN_TTL_SECS - 1).await.unwrap();
        assert_eq!(jwt1, jwt2, "JWT should be reused while within 45-minute cache window");

        // Verify header, signature, and claims against the matching EC public key
        let header = jsonwebtoken::decode_header(&jwt1).unwrap();
        assert_eq!(header.alg, Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some("KEY1234567"));

        let mut validation = Validation::new(Algorithm::ES256);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        let decoded = jsonwebtoken::decode::<DecodedClaims>(
            &jwt1,
            &DecodingKey::from_ec_pem(TEST_EC_PUBLIC_PEM.as_bytes()).unwrap(),
            &validation,
        )
        .unwrap();
        assert_eq!(decoded.claims.iss, "TEAM123456");
        assert_eq!(decoded.claims.iat, 1_000);

        // Once 45 minutes have elapsed, a new JWT should be signed
        let jwt3 = provider.get_provider_jwt(1_000 + TOKEN_TTL_SECS).await.unwrap();
        assert_ne!(jwt1, jwt3, "Stale JWT should be refreshed");
    }

    // ── Request format (headers & body) test ─────────────────────────────

    #[tokio::test]
    async fn send_push_sends_expected_headers_path_and_body() {
        #[derive(Default)]
        struct Captured {
            token_path: String,
            headers: HeaderMap,
            body: Vec<u8>,
        }

        let captured = Arc::new(Mutex::new(Captured::default()));
        let captured_clone = Arc::clone(&captured);

        let app = Router::new().route(
            "/3/device/{device_token}",
            post(move |Path(device_token): Path<String>, headers: HeaderMap, body: Bytes| {
                let captured = Arc::clone(&captured_clone);
                async move {
                    let mut guard = captured.lock().await;
                    guard.token_path = device_token;
                    guard.headers = headers;
                    guard.body = body.to_vec();
                    StatusCode::OK
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, app).into_future());

        let provider = mock_provider(&format!("http://{addr}"));
        let token = apns_token();
        provider.send_push(&token).await.unwrap();

        let guard = captured.lock().await;
        assert_eq!(guard.token_path, token.as_str());

        let auth = guard.headers.get("authorization").unwrap().to_str().unwrap();
        assert!(auth.starts_with("bearer "), "authorization header should start with 'bearer '");
        assert_eq!(guard.headers.get("apns-topic").unwrap(), "com.obscura.ios");
        assert_eq!(guard.headers.get("apns-push-type").unwrap(), "alert");
        assert_eq!(guard.headers.get("apns-priority").unwrap(), "10");
        assert_eq!(guard.headers.get("apns-collapse-id").unwrap(), "obscura_check");

        let expiration: u64 = guard.headers.get("apns-expiration").unwrap().to_str().unwrap().parse().unwrap();
        assert!(expiration > now_secs(), "apns-expiration should be in the future");

        let json: serde_json::Value = serde_json::from_slice(&guard.body).unwrap();
        drop(guard);
        assert_eq!(
            json,
            serde_json::json!({
                "aps": {
                    "alert": { "title": "Obscura", "body": "New message" },
                    "mutable-content": 1,
                    "sound": "default"
                }
            })
        );
    }

    // ── Response mapping tests ───────────────────────────────────────────

    #[tokio::test]
    async fn send_push_200_returns_ok() {
        let url = start_mock_apns(StatusCode::OK, "").await;
        let provider = mock_provider(&url);
        assert!(provider.send_push(&apns_token()).await.is_ok());
    }

    #[tokio::test]
    async fn send_push_410_returns_unregistered() {
        let url = start_mock_apns(StatusCode::GONE, r#"{"reason":"Unregistered","timestamp":123456}"#).await;
        let provider = mock_provider(&url);
        assert!(matches!(provider.send_push(&apns_token()).await, Err(PushError::Unregistered)));
    }

    #[tokio::test]
    async fn send_push_400_token_errors_return_unregistered() {
        for reason in ["BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered"] {
            let body: &'static str = Box::leak(format!(r#"{{"reason":"{reason}"}}"#).into_boxed_str());
            let url = start_mock_apns(StatusCode::BAD_REQUEST, body).await;
            let provider = mock_provider(&url);
            assert!(
                matches!(provider.send_push(&apns_token()).await, Err(PushError::Unregistered)),
                "Expected Unregistered for 400 {reason}"
            );
        }
    }

    #[tokio::test]
    async fn send_push_400_other_reason_returns_other() {
        let url = start_mock_apns(StatusCode::BAD_REQUEST, r#"{"reason":"PayloadTooLarge"}"#).await;
        let provider = mock_provider(&url);
        assert!(matches!(provider.send_push(&apns_token()).await, Err(PushError::Other(_))));
    }

    #[tokio::test]
    async fn send_push_429_returns_quota_exceeded() {
        let url = start_mock_apns(StatusCode::TOO_MANY_REQUESTS, r#"{"reason":"TooManyRequests"}"#).await;
        let provider = mock_provider(&url);
        assert!(matches!(provider.send_push(&apns_token()).await, Err(PushError::QuotaExceeded)));
    }

    #[tokio::test]
    async fn send_push_403_expired_provider_token_invalidates_cache() {
        let url = start_mock_apns(StatusCode::FORBIDDEN, r#"{"reason":"ExpiredProviderToken"}"#).await;
        let provider = mock_provider(&url);

        // Pre-populate cache
        {
            let mut cache = provider.token_cache.write().await;
            *cache = Some(CachedJwt { token: "cached_jwt".to_string(), issued_at: now_secs() });
        }

        let res = provider.send_push(&apns_token()).await;
        assert!(matches!(res, Err(PushError::Other(_))));
        assert!(provider.token_cache.read().await.is_none(), "Cache must be invalidated on ExpiredProviderToken");
    }

    // ── Constructor tests ────────────────────────────────────────────────

    #[test]
    fn new_nonexistent_file_returns_error() {
        let creds = ApnsCredentials {
            key_id: "KEY1234567",
            team_id: "TEAM123456",
            key_file: "/nonexistent/AuthKey.p8",
            bundle_id: "com.obscura.ios",
        };
        let err = ApnsPushProvider::new(creds, false, 60).unwrap_err();
        assert!(err.to_string().contains("Failed to read APNs key file"));
    }

    #[test]
    fn new_invalid_pem_returns_error() {
        let mut file = NamedTempFile::new().unwrap();
        write!(file, "not a pem key").unwrap();
        let path = file.path().to_string_lossy();
        let creds = ApnsCredentials {
            key_id: "KEY1234567",
            team_id: "TEAM123456",
            key_file: &path,
            bundle_id: "com.obscura.ios",
        };
        let err = ApnsPushProvider::new(creds, false, 60).unwrap_err();
        assert!(err.to_string().contains("EC private key"));
    }

    #[test]
    fn new_valid_credentials_selects_sandbox_or_production() {
        let mut file = NamedTempFile::new().unwrap();
        write!(file, "{TEST_EC_PRIVATE_PEM}").unwrap();
        let path = file.path().to_string_lossy();
        let creds = ApnsCredentials {
            key_id: "KEY1234567",
            team_id: "TEAM123456",
            key_file: &path,
            bundle_id: "com.obscura.ios",
        };

        let prod = ApnsPushProvider::new(creds, false, 604_800).unwrap();
        assert_eq!(prod.base_url, APNS_PRODUCTION_URL);

        let sandbox = ApnsPushProvider::new(creds, true, 604_800).unwrap();
        assert_eq!(sandbox.base_url, APNS_SANDBOX_URL);
    }
}
