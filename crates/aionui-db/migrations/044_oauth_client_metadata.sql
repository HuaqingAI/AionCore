-- Keep public client registration context with the tokens it belongs to so
-- dynamically registered clients can refresh tokens after a process restart.
-- Existing tokens remain valid legacy records with NULL client metadata.
-- SQLite ADD COLUMN has no IF NOT EXISTS; sqlx tracks this migration once.
ALTER TABLE oauth_tokens ADD COLUMN client_metadata TEXT;
