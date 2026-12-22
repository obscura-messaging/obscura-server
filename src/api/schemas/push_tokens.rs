use crate::domain::device::{PushPlatform, PushToken};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct RegisterPushTokenRequest {
    pub token: String,
    pub platform: PushPlatform,
}

impl TryFrom<RegisterPushTokenRequest> for PushToken {
    type Error = String;

    fn try_from(req: RegisterPushTokenRequest) -> Result<Self, Self::Error> {
        Self::parse(req.platform, &req.token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_token_success() {
        let req = RegisterPushTokenRequest { token: "  valid_fcm_token_123  ".into(), platform: PushPlatform::Fcm };
        let token = PushToken::try_from(req).expect("Valid token");
        assert_eq!(token.platform(), PushPlatform::Fcm);
        assert_eq!(token.as_str(), "valid_fcm_token_123");
    }

    #[test]
    fn test_validate_apns_token_normalizes_hex() {
        let upper = "AABBCCDD".repeat(8);
        let req = RegisterPushTokenRequest { token: format!("  {upper}  "), platform: PushPlatform::Apns };
        let token = PushToken::try_from(req).expect("Valid APNs token");
        assert_eq!(token.platform(), PushPlatform::Apns);
        assert_eq!(token.as_str(), upper.to_ascii_lowercase());
    }

    #[test]
    fn test_validate_token_empty() {
        let req = RegisterPushTokenRequest { token: "   ".into(), platform: PushPlatform::Fcm };
        let res = PushToken::try_from(req);
        assert!(res.is_err());
        assert_eq!(res.expect_err("Token should be empty"), "Token cannot be empty");
    }

    #[test]
    fn test_validate_token_too_long() {
        let req = RegisterPushTokenRequest { token: "A".repeat(4097), platform: PushPlatform::Fcm };
        let res = PushToken::try_from(req);
        assert!(res.is_err());
        assert_eq!(res.expect_err("Token should be too long"), "Token is too long (max 4096 characters)");
    }

    #[test]
    fn test_validate_token_at_max_length() {
        let max = "A".repeat(4096);
        let req = RegisterPushTokenRequest { token: format!("  {max}  "), platform: PushPlatform::Fcm };
        let token = PushToken::try_from(req).expect("a 4096-character token is allowed, measured after trimming");
        assert_eq!(token.as_str(), max);
    }

    #[test]
    fn test_deserialize_requires_valid_platform() {
        assert!(serde_json::from_str::<RegisterPushTokenRequest>(r#"{"token":"abc"}"#).is_err());
        assert!(serde_json::from_str::<RegisterPushTokenRequest>(r#"{"token":"abc","platform":"unknown"}"#).is_err());
        let parsed: RegisterPushTokenRequest =
            serde_json::from_str(r#"{"token":"abc","platform":"apns"}"#).expect("Valid JSON");
        assert_eq!(parsed.platform, PushPlatform::Apns);
    }
}
