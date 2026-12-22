use crate::domain::device::{PushPlatform, PushToken};
use async_trait::async_trait;
use std::sync::Arc;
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

/// A no-op push provider that logs instead of sending real notifications.
/// Used when credentials for a push platform are not configured.
#[derive(Debug)]
pub struct LoggingPushProvider;

#[async_trait]
impl PushProvider for LoggingPushProvider {
    async fn send_push(&self, target: &PushToken) -> Result<(), PushError> {
        tracing::warn!(platform = target.platform().as_str(), "Push notification not sent: provider is not configured");
        Ok(())
    }
}

/// Routes push notifications to the provider matching the target's platform.
#[derive(Debug)]
pub struct RoutingPushProvider {
    fcm: Arc<dyn PushProvider>,
    apns: Arc<dyn PushProvider>,
}

impl RoutingPushProvider {
    #[must_use]
    pub fn new(fcm: Arc<dyn PushProvider>, apns: Arc<dyn PushProvider>) -> Self {
        Self { fcm, apns }
    }
}

#[async_trait]
impl PushProvider for RoutingPushProvider {
    async fn send_push(&self, target: &PushToken) -> Result<(), PushError> {
        match target.platform() {
            PushPlatform::Fcm => self.fcm.send_push(target).await,
            PushPlatform::Apns => self.apns.send_push(target).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct CountingProvider {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl PushProvider for CountingProvider {
        async fn send_push(&self, _target: &PushToken) -> Result<(), PushError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn routing_provider_dispatches_by_platform() {
        let fcm = Arc::new(CountingProvider::default());
        let apns = Arc::new(CountingProvider::default());
        let router = RoutingPushProvider::new(
            Arc::clone(&fcm) as Arc<dyn PushProvider>,
            Arc::clone(&apns) as Arc<dyn PushProvider>,
        );

        let fcm_token = PushToken::parse(PushPlatform::Fcm, "fcm-token-123").unwrap();
        let apns_token = PushToken::parse(PushPlatform::Apns, &"ab".repeat(32)).unwrap();

        router.send_push(&fcm_token).await.unwrap();
        assert_eq!(fcm.calls.load(Ordering::SeqCst), 1);
        assert_eq!(apns.calls.load(Ordering::SeqCst), 0);

        router.send_push(&apns_token).await.unwrap();
        assert_eq!(fcm.calls.load(Ordering::SeqCst), 1);
        assert_eq!(apns.calls.load(Ordering::SeqCst), 1);
    }
}
