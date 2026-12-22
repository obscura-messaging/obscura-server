use crate::api::AppState;
use crate::api::schemas::messaging::parse_send_request;
use crate::domain::auth::Caller;
use crate::domain::notification::PushFallback;
use crate::error::{AppError, Result};
use crate::proto::obscura::v1 as proto;
use axum::{body::Bytes, extract::State, http::HeaderMap, response::IntoResponse};
use prost::Message;
use uuid::Uuid;

const fn push_fallback_for_request(silent: bool) -> PushFallback {
    if silent { PushFallback::Suppress } else { PushFallback::Schedule }
}

/// Sends a batch of encrypted messages.
///
/// # Errors
/// Returns `AppError::BadRequest` if the request protobuf is malformed or missing the idempotency key.
/// Returns `AppError::PayloadTooLarge` if the batch size exceeds the limit.
pub(crate) async fn send_messages(
    auth: Caller,
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::BadRequest("Missing idempotency-key header".to_string()))
        .and_then(|s| Uuid::parse_str(s).map_err(|e| AppError::BadRequest(format!("Invalid idempotency-key: {e}"))))?;

    let request = proto::SendMessageRequest::decode(body)
        .map_err(|e| AppError::BadRequest(format!("Invalid SendMessageRequest protobuf: {e}")))?;

    let push_fallback = push_fallback_for_request(request.silent);
    let batch_limit = state.config.messaging.send_batch_limit.get();
    let recipients = parse_send_request(auth.device_id(), batch_limit, request)?;

    let outcome = state.message_service.send(&auth, idempotency_key, recipients, push_fallback).await?;

    Ok(proto::SendMessageResponse::from(outcome).encode_to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_push_fallback_for_request() {
        assert_eq!(push_fallback_for_request(false), PushFallback::Schedule);
        assert_eq!(push_fallback_for_request(true), PushFallback::Suppress);
    }
}
