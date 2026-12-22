ALTER TABLE push_tokens
    ADD COLUMN platform TEXT NOT NULL DEFAULT 'fcm' CHECK (platform IN ('fcm', 'apns'));

ALTER TABLE push_tokens
    ALTER COLUMN platform DROP DEFAULT;
