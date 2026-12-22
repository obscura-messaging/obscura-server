use crate::domain::device::{PushPlatform, PushToken};
use crate::error::{AppError, Result};
use sqlx::PgConnection;
use uuid::Uuid;

#[derive(Clone, Debug, Default)]
pub struct PushTokenRepository {}

impl PushTokenRepository {
    #[must_use]
    pub const fn new() -> Self {
        Self {}
    }

    /// Register or update a push token for a device.
    ///
    /// # Errors
    /// Returns a database error if the upsert fails.
    #[tracing::instrument(level = "debug", skip(self, conn, token), err)]
    pub async fn upsert_token(&self, conn: &mut PgConnection, device_id: Uuid, token: &PushToken) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO push_tokens (device_id, token, platform, updated_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (device_id) DO UPDATE
            SET token = $2, platform = $3, updated_at = NOW()
            "#,
        )
        .bind(device_id)
        .bind(token.as_str())
        .bind(token.platform().as_str())
        .execute(conn)
        .await?;
        Ok(())
    }

    /// Finds tokens for a batch of devices.
    /// Returns a list of (`device_id`, token) pairs.
    ///
    /// # Errors
    /// Returns a database error if the query fails, or an internal error if a stored row is corrupt.
    #[tracing::instrument(level = "debug", skip(self, conn), err)]
    pub(crate) async fn find_tokens_for_devices(
        &self,
        conn: &mut PgConnection,
        device_ids: &[Uuid],
    ) -> Result<Vec<(Uuid, PushToken)>> {
        let rows = sqlx::query_as::<_, (Uuid, String, String)>(
            "SELECT device_id, token, platform FROM push_tokens WHERE device_id = ANY($1)",
        )
        .bind(device_ids)
        .fetch_all(conn)
        .await?;

        rows.into_iter()
            .map(|(device_id, raw_token, raw_platform)| {
                let platform = PushPlatform::try_from(raw_platform.as_str()).map_err(|e| {
                    tracing::error!(%device_id, error = %e, "Invalid push platform stored in database");
                    AppError::Internal
                })?;
                let token = PushToken::parse(platform, &raw_token).map_err(|e| {
                    tracing::error!(%device_id, platform = platform.as_str(), error = %e, "Invalid push token stored in database");
                    AppError::Internal
                })?;
                Ok((device_id, token))
            })
            .collect()
    }

    /// Deletes a batch of push tokens matching both `device_id` and `token`.
    ///
    /// # Errors
    /// Returns a database error if the deletion fails.
    #[tracing::instrument(level = "debug", skip(self, conn, entries), err)]
    pub async fn delete_tokens_batch(&self, conn: &mut PgConnection, entries: &[(Uuid, String)]) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let device_ids: Vec<Uuid> = entries.iter().map(|(id, _)| *id).collect();
        let tokens: Vec<&str> = entries.iter().map(|(_, token)| token.as_str()).collect();
        sqlx::query(
            "DELETE FROM push_tokens WHERE (device_id, token) IN (SELECT * FROM UNNEST($1::uuid[], $2::text[]))",
        )
        .bind(&device_ids)
        .bind(&tokens)
        .execute(conn)
        .await?;
        Ok(())
    }
}
