use crate::adapters::push::apns::ApnsPushProvider;
use crate::adapters::push::fcm::FcmPushProvider;
use crate::domain::device::{PushPlatform, PushToken};
use async_trait::async_trait;
use thiserror::Error;

pub mod apns;
pub mod fcm;

#[derive(Error, Debug)]
pub enum PushError {
    #[error("Token is no longer registered")]
    Unregistered,
    #[error("Rate limit exceeded")]
    QuotaExceeded,
    #[error("External service error: {0}")]
    Other(#[from] anyhow::Error),
}

#[async_trait]
pub trait PushProvider: Send + Sync + std::fmt::Debug {
    /// Sends a push notification to a specific device target.
    ///
    /// # Errors
    /// Returns `PushError::Unregistered` if the token is invalid and should be deleted.
    async fn send_push(&self, target: &PushToken) -> Result<(), PushError>;
}

/// Routes push notifications to the typed provider matching the target's platform.
/// Unconfigured platforms log a warning and succeed without sending.
#[derive(Debug)]
pub struct RoutingPushProvider {
    fcm: Option<FcmPushProvider>,
    apns: Option<ApnsPushProvider>,
}

impl RoutingPushProvider {
    #[must_use]
    pub const fn new(fcm: Option<FcmPushProvider>, apns: Option<ApnsPushProvider>) -> Self {
        Self { fcm, apns }
    }
}

#[async_trait]
impl PushProvider for RoutingPushProvider {
    async fn send_push(&self, target: &PushToken) -> Result<(), PushError> {
        match target {
            PushToken::Fcm(token) => {
                if let Some(provider) = &self.fcm {
                    provider.send_fcm(token).await
                } else {
                    tracing::warn!(
                        platform = PushPlatform::Fcm.as_str(),
                        "Push notification not sent: provider is not configured"
                    );
                    Ok(())
                }
            }
            PushToken::Apns(token) => {
                if let Some(provider) = &self.apns {
                    provider.send_apns(token).await
                } else {
                    tracing::warn!(
                        platform = PushPlatform::Apns.as_str(),
                        "Push notification not sent: provider is not configured"
                    );
                    Ok(())
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn start_counting_server(path: &'static str) -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let app = Router::new().route(
            path,
            post(move || {
                let calls = Arc::clone(&calls_clone);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(axum::serve(listener, app).into_future());
        (format!("http://{addr}"), calls)
    }

    #[tokio::test]
    async fn routing_provider_dispatches_by_platform() {
        let (fcm_url, fcm_calls) = start_counting_server("/v1/projects/{project_id}/messages:send").await;
        let (apns_url, apns_calls) = start_counting_server("/3/device/{device_token}").await;

        let router = RoutingPushProvider::new(
            Some(fcm::tests::mock_provider(&fcm_url)),
            Some(apns::tests::mock_provider(&apns_url)),
        );

        let fcm_token = PushToken::parse(PushPlatform::Fcm, "fcm-token-123").unwrap();
        let apns_token = PushToken::parse(PushPlatform::Apns, &"ab".repeat(32)).unwrap();

        router.send_push(&fcm_token).await.unwrap();
        assert_eq!(fcm_calls.load(Ordering::SeqCst), 1);
        assert_eq!(apns_calls.load(Ordering::SeqCst), 0);

        router.send_push(&apns_token).await.unwrap();
        assert_eq!(fcm_calls.load(Ordering::SeqCst), 1);
        assert_eq!(apns_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn routing_provider_unconfigured_platforms_return_ok() {
        let router = RoutingPushProvider::new(None, None);
        let fcm_token = PushToken::parse(PushPlatform::Fcm, "fcm-token-123").unwrap();
        let apns_token = PushToken::parse(PushPlatform::Apns, &"ab".repeat(32)).unwrap();

        assert!(router.send_push(&fcm_token).await.is_ok());
        assert!(router.send_push(&apns_token).await.is_ok());
    }
}
