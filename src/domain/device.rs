use serde::{Deserialize, Serialize};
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

impl TryFrom<&str> for PushPlatform {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "fcm" => Ok(Self::Fcm),
            "apns" => Ok(Self::Apns),
            other => Err(format!("Unsupported push platform: {other}")),
        }
    }
}

/// Validated push notification token and platform for a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushToken {
    platform: PushPlatform,
    token: String,
}

impl PushToken {
    /// Minimum hex length for an APNs device token (32 bytes = 64 hex chars).
    const APNS_MIN_HEX_LEN: usize = 64;
    /// Maximum hex length for an APNs device token (100 bytes = 200 hex chars).
    const APNS_MAX_HEX_LEN: usize = 200;

    /// Parses and validates a push token string for the given platform.
    ///
    /// # Errors
    /// Returns an error if the trimmed token is empty, exceeds 4096 bytes, or (for APNs)
    /// is not an even-length ASCII hex string between 64 and 200 characters.
    pub fn parse(platform: PushPlatform, raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Token cannot be empty".into());
        }
        if trimmed.len() > 4096 {
            return Err("Token is too long (max 4096 characters)".into());
        }

        let token = match platform {
            PushPlatform::Fcm => trimmed.to_string(),
            PushPlatform::Apns => {
                if !(Self::APNS_MIN_HEX_LEN..=Self::APNS_MAX_HEX_LEN).contains(&trimmed.len()) {
                    return Err(format!(
                        "APNs token must be between {} and {} hex characters",
                        Self::APNS_MIN_HEX_LEN,
                        Self::APNS_MAX_HEX_LEN
                    ));
                }
                if !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("APNs token must be an even-length hexadecimal string".into());
                }
                trimmed.to_ascii_lowercase()
            }
        };

        Ok(Self { platform, token })
    }

    #[must_use]
    pub const fn platform(&self) -> PushPlatform {
        self.platform
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.token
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
        assert_eq!(PushPlatform::try_from("fcm"), Ok(PushPlatform::Fcm));
        assert_eq!(PushPlatform::try_from("apns"), Ok(PushPlatform::Apns));
        assert!(PushPlatform::try_from("FCM").is_err());
        assert!(PushPlatform::try_from("webpush").is_err());
    }

    #[test]
    fn apns_token_validation_and_normalization() {
        let upper = "0123456789ABCDEF".repeat(4);
        let parsed = PushToken::parse(PushPlatform::Apns, &format!("  {upper}  ")).unwrap();
        assert_eq!(parsed.platform(), PushPlatform::Apns);
        assert_eq!(parsed.as_str(), upper.to_ascii_lowercase());

        // Max length (200 hex chars) is accepted
        let max_hex = "ab".repeat(100);
        assert!(PushToken::parse(PushPlatform::Apns, &max_hex).is_ok());

        // Too short (< 64)
        assert!(PushToken::parse(PushPlatform::Apns, &"ab".repeat(31)).is_err());
        // Too long (> 200)
        assert!(PushToken::parse(PushPlatform::Apns, &"ab".repeat(101)).is_err());
        // Odd length
        assert!(PushToken::parse(PushPlatform::Apns, &format!("{}a", "ab".repeat(32))).is_err());
        // Non-hex characters
        assert!(PushToken::parse(PushPlatform::Apns, &format!("{}zz", "ab".repeat(31))).is_err());
    }
}
