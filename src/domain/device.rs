use serde::{Deserialize, Serialize};
use std::str::FromStr;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct Device {
    pub id: Uuid,
    pub user_id: Uuid,
    pub name: Option<String>,
    pub role: DeviceRole,
}

/// Whether a device is its account's primary device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    Primary,
    Linked,
}

impl DeviceRole {
    /// For the database and API, which store and show the role as a flag.
    #[must_use]
    pub const fn from_is_primary(is_primary: bool) -> Self {
        if is_primary { Self::Primary } else { Self::Linked }
    }

    #[must_use]
    pub const fn is_primary(self) -> bool {
        matches!(self, Self::Primary)
    }
}

/// Push notification delivery platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PushPlatform {
    Fcm,
    Apns,
}

impl PushPlatform {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fcm => "fcm",
            Self::Apns => "apns",
        }
    }
}

impl FromStr for PushPlatform {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "fcm" => Ok(Self::Fcm),
            "apns" => Ok(Self::Apns),
            other => Err(format!("Unsupported push platform: {other}")),
        }
    }
}

/// Validated Firebase Cloud Messaging (FCM) device token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FcmToken(String);

impl FcmToken {
    const MAX_LEN: usize = 4096;

    /// Parses and validates an FCM token.
    ///
    /// # Errors
    /// Returns an error if the trimmed token is empty or exceeds 4096 characters.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Token cannot be empty".into());
        }
        if trimmed.len() > Self::MAX_LEN {
            return Err(format!("Token is too long (max {} characters)", Self::MAX_LEN));
        }
        Ok(Self(trimmed.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated Apple Push Notification service (APNs) hex-encoded device token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApnsToken(String);

impl ApnsToken {
    /// Minimum hex length for an APNs device token (32 bytes = 64 hex chars).
    const MIN_HEX_LEN: usize = 64;
    /// Maximum hex length for an APNs device token (100 bytes = 200 hex chars).
    const MAX_HEX_LEN: usize = 200;

    /// Parses, validates, and lowercases an APNs device token.
    ///
    /// # Errors
    /// Returns an error if the trimmed token is empty or is not an even-length
    /// ASCII hex string between 64 and 200 characters.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Token cannot be empty".into());
        }
        if !(Self::MIN_HEX_LEN..=Self::MAX_HEX_LEN).contains(&trimmed.len()) {
            return Err(format!(
                "APNs token must be between {} and {} hex characters",
                Self::MIN_HEX_LEN,
                Self::MAX_HEX_LEN
            ));
        }
        if !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("APNs token must be an even-length hexadecimal string".into());
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated push notification token paired with its delivery platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushToken {
    Fcm(FcmToken),
    Apns(ApnsToken),
}

impl PushToken {
    /// Parses and validates a push token string for the given platform.
    ///
    /// # Errors
    /// Returns an error if the token fails validation for `platform`.
    pub fn parse(platform: PushPlatform, raw: &str) -> Result<Self, String> {
        match platform {
            PushPlatform::Fcm => FcmToken::parse(raw).map(Self::Fcm),
            PushPlatform::Apns => ApnsToken::parse(raw).map(Self::Apns),
        }
    }

    #[must_use]
    pub const fn platform(&self) -> PushPlatform {
        match self {
            Self::Fcm(_) => PushPlatform::Fcm,
            Self::Apns(_) => PushPlatform::Apns,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Fcm(token) => token.as_str(),
            Self::Apns(token) => token.as_str(),
        }
    }
}

/// The largest registration ID libsignal generates: they are 14-bit numbers, and Signal's server rejects any
/// outside `1..=0x3FFF` (`Device.MAX_REGISTRATION_ID`).
pub const MAX_REGISTRATION_ID: i32 = 0x3FFF;

/// Checks that `id` is a registration ID libsignal could have generated.
///
/// # Errors
/// Returns an error if `id` is outside `1..=MAX_REGISTRATION_ID`.
pub fn check_registration_id(id: i32) -> Result<(), String> {
    if (1..=MAX_REGISTRATION_ID).contains(&id) {
        Ok(())
    } else {
        Err(format!("Registration ID must be between 1 and {MAX_REGISTRATION_ID}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_platform_round_trip() {
        assert_eq!(PushPlatform::Fcm.as_str(), "fcm");
        assert_eq!(PushPlatform::Apns.as_str(), "apns");
        assert_eq!("fcm".parse::<PushPlatform>(), Ok(PushPlatform::Fcm));
        assert_eq!("apns".parse::<PushPlatform>(), Ok(PushPlatform::Apns));
        assert!("FCM".parse::<PushPlatform>().is_err());
        assert!("webpush".parse::<PushPlatform>().is_err());
    }

    #[test]
    fn fcm_token_validation() {
        let parsed = PushToken::parse(PushPlatform::Fcm, "  fcm-token-123  ").unwrap();
        assert!(matches!(&parsed, PushToken::Fcm(t) if t.as_str() == "fcm-token-123"));
        assert_eq!(parsed.platform(), PushPlatform::Fcm);
        assert_eq!(parsed.as_str(), "fcm-token-123");

        assert!(FcmToken::parse("   ").is_err());
        assert!(FcmToken::parse(&"a".repeat(4096)).is_ok());
        assert!(FcmToken::parse(&"a".repeat(4097)).is_err());
    }

    #[test]
    fn apns_token_validation_and_normalization() {
        let upper = "0123456789ABCDEF".repeat(4);
        let parsed = PushToken::parse(PushPlatform::Apns, &format!("  {upper}  ")).unwrap();
        assert!(matches!(&parsed, PushToken::Apns(t) if t.as_str() == upper.to_ascii_lowercase()));
        assert_eq!(parsed.platform(), PushPlatform::Apns);
        assert_eq!(parsed.as_str(), upper.to_ascii_lowercase());

        // Max length (200 hex chars) is accepted
        let max_hex = "ab".repeat(100);
        assert!(ApnsToken::parse(&max_hex).is_ok());

        // Empty
        assert!(ApnsToken::parse("   ").is_err());
        // Too short (< 64)
        assert!(ApnsToken::parse(&"ab".repeat(31)).is_err());
        // Too long (> 200)
        assert!(ApnsToken::parse(&"ab".repeat(101)).is_err());
        // Odd length
        assert!(ApnsToken::parse(&format!("{}a", "ab".repeat(32))).is_err());
        // Non-hex characters
        assert!(ApnsToken::parse(&format!("{}zz", "ab".repeat(31))).is_err());
    }
}
