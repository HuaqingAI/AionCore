//! Black-box integration tests for `IOAuthTokenRepository`.
//!
//! Tests exercise the repository trait interface without knowledge of
//! the underlying SQLite implementation details.

use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

use aionui_db::{
    DbError, IOAuthTokenRepository, SqliteOAuthTokenRepository, UpsertOAuthTokenParams, init_database,
    init_database_memory,
};
use sqlx::migrate::{Migration, Migrator};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

const USER_ID: &str = "system_default_user";
const CLIENT_METADATA: &str = r#"{"client_id":"registered-client","token_endpoint":"https://auth.example.com/token","resource":"https://mcp.example.com"}"#;

async fn repo() -> (Arc<dyn IOAuthTokenRepository>, aionui_db::Database) {
    let db = init_database_memory().await.unwrap();
    let r = Arc::new(SqliteOAuthTokenRepository::new(db.pool().clone()));
    (r as Arc<dyn IOAuthTokenRepository>, db)
}

fn sample_params() -> UpsertOAuthTokenParams<'static> {
    UpsertOAuthTokenParams {
        user_id: USER_ID,
        server_url: "https://mcp.example.com",
        access_token: "enc_access_token_123",
        refresh_token: Some("enc_refresh_token_456"),
        token_type: "bearer",
        client_metadata: Some(CLIENT_METADATA),
        expires_at: Some(1700000000000),
    }
}

// -- OA-1: Unauthenticated server --

#[tokio::test]
async fn get_by_url_nonexistent_returns_none() {
    let (r, _db) = repo().await;
    assert!(r.get_by_url(USER_ID, "https://nope.com").await.unwrap().is_none());
}

// -- OA-2: Insert and retrieve --

#[tokio::test]
async fn upsert_insert_then_get_returns_token() {
    let (r, _db) = repo().await;
    let inserted = r.upsert(sample_params()).await.unwrap();

    assert_eq!(inserted.server_url, "https://mcp.example.com");
    assert_eq!(inserted.access_token, "enc_access_token_123");
    assert_eq!(inserted.refresh_token.as_deref(), Some("enc_refresh_token_456"));
    assert_eq!(inserted.token_type, "bearer");
    assert_eq!(inserted.client_metadata.as_deref(), Some(CLIENT_METADATA));
    assert_eq!(inserted.expires_at, Some(1700000000000));
    assert!(inserted.created_at > 0);

    let found = r.get_by_url(USER_ID, "https://mcp.example.com").await.unwrap().unwrap();
    assert_eq!(found.access_token, "enc_access_token_123");
    assert_eq!(found.client_metadata, inserted.client_metadata);

    let mut legacy_json = serde_json::to_value(&found).unwrap();
    legacy_json.as_object_mut().unwrap().remove("client_metadata");
    let legacy: aionui_db::models::OAuthTokenRow = serde_json::from_value(legacy_json).unwrap();
    assert!(legacy.client_metadata.is_none());
}

// -- Upsert updates existing --

#[tokio::test]
async fn upsert_updates_existing_token() {
    let (r, _db) = repo().await;
    let original = r.upsert(sample_params()).await.unwrap();

    let updated = r
        .upsert(UpsertOAuthTokenParams {
            user_id: USER_ID,
            server_url: "https://mcp.example.com",
            access_token: "new_access_token",
            refresh_token: None,
            token_type: "bearer",
            client_metadata: None,
            expires_at: Some(1800000000000),
        })
        .await
        .unwrap();

    assert_eq!(updated.server_url, original.server_url);
    assert_eq!(updated.access_token, "new_access_token");
    assert!(updated.refresh_token.is_none());
    assert!(updated.client_metadata.is_none());
    assert!(
        r.get_by_url(USER_ID, "https://mcp.example.com")
            .await
            .unwrap()
            .unwrap()
            .client_metadata
            .is_none()
    );
    assert_eq!(updated.expires_at, Some(1800000000000));
    // created_at preserved from original insert
    assert_eq!(updated.created_at, original.created_at);
}

// -- Upsert without optional fields --

#[tokio::test]
async fn upsert_without_refresh_token_or_expires_at() {
    let (r, _db) = repo().await;
    let token = r
        .upsert(UpsertOAuthTokenParams {
            user_id: USER_ID,
            server_url: "https://simple.example.com",
            access_token: "simple_token",
            refresh_token: None,
            token_type: "bearer",
            client_metadata: None,
            expires_at: None,
        })
        .await
        .unwrap();

    assert!(token.refresh_token.is_none());
    assert!(token.expires_at.is_none());
}

// -- OA-6: Delete existing --

#[tokio::test]
async fn delete_existing_token() {
    let (r, _db) = repo().await;
    r.upsert(sample_params()).await.unwrap();

    r.delete(USER_ID, "https://mcp.example.com").await.unwrap();
    assert!(
        r.get_by_url(USER_ID, "https://mcp.example.com")
            .await
            .unwrap()
            .is_none()
    );
}

// -- OA-7: Delete idempotency (returns NotFound for nonexistent) --

#[tokio::test]
async fn delete_nonexistent_returns_not_found() {
    let (r, _db) = repo().await;
    let err = r.delete(USER_ID, "https://nope.com").await.unwrap_err();
    assert!(matches!(err, DbError::NotFound(_)));
}

// -- OA-3: List authenticated URLs --

#[tokio::test]
async fn list_authenticated_urls_empty() {
    let (r, _db) = repo().await;
    let urls = r.list_authenticated_urls(USER_ID).await.unwrap();
    assert!(urls.is_empty());
}

#[tokio::test]
async fn list_authenticated_urls_returns_all() {
    let (r, _db) = repo().await;
    r.upsert(sample_params()).await.unwrap();
    r.upsert(UpsertOAuthTokenParams {
        user_id: USER_ID,
        server_url: "https://other.example.com",
        access_token: "token2",
        refresh_token: None,
        token_type: "bearer",
        client_metadata: None,
        expires_at: None,
    })
    .await
    .unwrap();

    let urls = r.list_authenticated_urls(USER_ID).await.unwrap();
    assert_eq!(urls.len(), 2);
    assert!(urls.contains(&"https://mcp.example.com".to_string()));
    assert!(urls.contains(&"https://other.example.com".to_string()));
}

// -- Delete does not affect other tokens --

#[tokio::test]
async fn delete_one_does_not_affect_others() {
    let (r, _db) = repo().await;
    r.upsert(sample_params()).await.unwrap();
    r.upsert(UpsertOAuthTokenParams {
        user_id: USER_ID,
        server_url: "https://other.example.com",
        access_token: "token2",
        refresh_token: None,
        token_type: "bearer",
        client_metadata: None,
        expires_at: None,
    })
    .await
    .unwrap();

    r.delete(USER_ID, "https://mcp.example.com").await.unwrap();

    let urls = r.list_authenticated_urls(USER_ID).await.unwrap();
    assert_eq!(urls.len(), 1);
    assert_eq!(urls[0], "https://other.example.com");
}

// -- Full lifecycle --

#[tokio::test]
async fn full_oauth_lifecycle() {
    let (r, _db) = repo().await;

    // Initially no tokens
    assert!(r.list_authenticated_urls(USER_ID).await.unwrap().is_empty());
    assert!(
        r.get_by_url(USER_ID, "https://mcp.example.com")
            .await
            .unwrap()
            .is_none()
    );

    // Store token
    let token = r.upsert(sample_params()).await.unwrap();
    assert_eq!(token.access_token, "enc_access_token_123");

    // Verify stored
    let urls = r.list_authenticated_urls(USER_ID).await.unwrap();
    assert_eq!(urls.len(), 1);

    // Update token (refresh)
    let refreshed = r
        .upsert(UpsertOAuthTokenParams {
            user_id: USER_ID,
            server_url: "https://mcp.example.com",
            access_token: "refreshed_token",
            refresh_token: Some("new_refresh"),
            token_type: "bearer",
            client_metadata: Some(CLIENT_METADATA),
            expires_at: Some(1900000000000),
        })
        .await
        .unwrap();
    assert_eq!(refreshed.access_token, "refreshed_token");
    assert_eq!(refreshed.client_metadata.as_deref(), Some(CLIENT_METADATA));
    assert_eq!(refreshed.created_at, token.created_at);

    // Logout (delete)
    r.delete(USER_ID, "https://mcp.example.com").await.unwrap();
    assert!(r.list_authenticated_urls(USER_ID).await.unwrap().is_empty());
}

#[tokio::test]
async fn client_metadata_is_scoped_and_updated_with_its_token() {
    let (r, db) = repo().await;
    sqlx::query(
        "INSERT INTO users (id, user_type, username, password_hash, status, session_generation, created_at, updated_at) \
         VALUES ('other-user', 'local', 'other-user', 'hash', 'active', 0, 1, 1)",
    )
    .execute(db.pool())
    .await
    .unwrap();

    r.upsert(sample_params()).await.unwrap();
    let other_metadata = r#"{"client_id":"other-client","token_endpoint":"https://other.example.com/token","resource":"https://mcp.example.com"}"#;
    r.upsert(UpsertOAuthTokenParams {
        user_id: "other-user",
        access_token: "other-token",
        client_metadata: Some(other_metadata),
        ..sample_params()
    })
    .await
    .unwrap();

    let changed_metadata = r#"{"client_id":"replacement-client","token_endpoint":"https://auth.example.com/token","resource":"https://mcp.example.com"}"#;
    let updated = r
        .upsert(UpsertOAuthTokenParams {
            access_token: "replacement-token",
            client_metadata: Some(changed_metadata),
            ..sample_params()
        })
        .await
        .unwrap();
    assert_eq!(updated.access_token, "replacement-token");
    assert_eq!(updated.client_metadata.as_deref(), Some(changed_metadata));

    let other = r
        .get_by_url("other-user", "https://mcp.example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(other.access_token, "other-token");
    assert_eq!(other.client_metadata.as_deref(), Some(other_metadata));

    r.delete(USER_ID, "https://mcp.example.com").await.unwrap();
    assert_eq!(
        r.get_by_url("other-user", "https://mcp.example.com")
            .await
            .unwrap()
            .unwrap()
            .client_metadata
            .as_deref(),
        Some(other_metadata)
    );
}

#[tokio::test]
async fn legacy_tokens_upgrade_and_client_metadata_survives_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oauth-upgrade.db");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(&path).create_if_missing(true))
        .await
        .unwrap();
    // Match startup's migration connection settings for the historical table rebuilds.
    sqlx::query("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON")
        .execute(&pool)
        .await
        .unwrap();
    let full = Migrator::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"))
        .await
        .unwrap();
    Migrator {
        migrations: Cow::Owned(
            full.iter()
                .filter(|migration| migration.version <= 43)
                .cloned()
                .collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
    .run(&pool)
    .await
    .unwrap();
    sqlx::query("PRAGMA foreign_keys = ON; PRAGMA legacy_alter_table = OFF")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (id, user_type, username, password_hash, status, session_generation, created_at, updated_at) \
         VALUES (?, 'local', 'legacy-user', 'hash', 'active', 0, 1, 1)",
    )
    .bind(USER_ID)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oauth_tokens \
         (user_id, server_url, access_token, refresh_token, token_type, expires_at, created_at, updated_at) \
         VALUES (?, 'https://mcp.example.com', 'legacy-access', 'legacy-refresh', 'bearer', 1900000000000, 7, 8)",
    )
    .bind(USER_ID)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let db = init_database(&path).await.unwrap();
    let r = SqliteOAuthTokenRepository::new(db.pool().clone());
    let legacy = r.get_by_url(USER_ID, "https://mcp.example.com").await.unwrap().unwrap();
    assert_eq!(legacy.access_token, "legacy-access");
    assert_eq!(legacy.refresh_token.as_deref(), Some("legacy-refresh"));
    assert_eq!(legacy.expires_at, Some(1900000000000));
    assert_eq!(legacy.created_at, 7);
    assert_eq!(legacy.updated_at, 8);
    assert!(legacy.client_metadata.is_none());

    let saved = r.upsert(sample_params()).await.unwrap();
    assert_eq!(saved.created_at, 7);
    db.close().await;

    for _ in 0..2 {
        let db = init_database(&path).await.unwrap();
        let r = SqliteOAuthTokenRepository::new(db.pool().clone());
        let restored = r.get_by_url(USER_ID, "https://mcp.example.com").await.unwrap().unwrap();
        assert_eq!(restored.access_token, saved.access_token);
        assert_eq!(restored.refresh_token, saved.refresh_token);
        assert_eq!(restored.client_metadata.as_deref(), Some(CLIENT_METADATA));
        assert_eq!(restored.created_at, 7);
        db.close().await;
    }
}

async fn oauth_migration_fixture(path: &Path, migration_sql: &str) -> sqlx::SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(path).create_if_missing(true))
        .await
        .unwrap();
    sqlx::query("PRAGMA foreign_keys = OFF; PRAGMA legacy_alter_table = ON")
        .execute(&pool)
        .await
        .unwrap();
    let full = Migrator::new(Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations"))
        .await
        .unwrap();
    let mut migrations: Vec<_> = full.iter().cloned().collect();
    let migration = migrations.iter_mut().find(|migration| migration.version == 44).unwrap();
    *migration = Migration::new(
        migration.version,
        migration.description.clone(),
        migration.migration_type,
        Cow::Owned(migration_sql.to_owned()),
        migration.no_tx,
    );
    Migrator {
        migrations: Cow::Owned(migrations),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
    .run(&pool)
    .await
    .unwrap();
    sqlx::query("PRAGMA foreign_keys = ON; PRAGMA legacy_alter_table = OFF")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (id, user_type, username, password_hash, status, session_generation, created_at, updated_at) \
         VALUES (?, 'local', 'migration-user', 'hash', 'active', 0, 1, 1)",
    )
    .bind(USER_ID)
    .execute(&pool)
    .await
    .unwrap();
    SqliteOAuthTokenRepository::new(pool.clone())
        .upsert(sample_params())
        .await
        .unwrap();
    pool
}

#[tokio::test]
async fn oauth_metadata_migration_accepts_released_line_endings_without_losing_tokens() {
    let sql = include_str!("../migrations/044_oauth_client_metadata.sql").replace("\r\n", "\n");
    let embedded = sqlx::migrate!();
    let expected_checksum = &embedded
        .iter()
        .find(|migration| migration.version == 44)
        .unwrap()
        .checksum;

    for migration_sql in [sql.clone(), sql.replace('\n', "\r\n")] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth-line-endings.db");
        let pool = oauth_migration_fixture(&path, &migration_sql).await;
        let saved = SqliteOAuthTokenRepository::new(pool.clone())
            .get_by_url(USER_ID, "https://mcp.example.com")
            .await
            .unwrap()
            .unwrap();
        pool.close().await;

        for _ in 0..2 {
            let db = init_database(&path).await.unwrap();
            let restored = SqliteOAuthTokenRepository::new(db.pool().clone())
                .get_by_url(USER_ID, "https://mcp.example.com")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(restored.access_token, saved.access_token);
            assert_eq!(restored.refresh_token, saved.refresh_token);
            assert_eq!(restored.client_metadata, saved.client_metadata);
            assert_eq!(restored.expires_at, saved.expires_at);
            assert_eq!(restored.created_at, saved.created_at);
            assert_eq!(restored.updated_at, saved.updated_at);
            let checksum: Vec<u8> =
                sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 44 AND success = 1")
                    .fetch_one(db.pool())
                    .await
                    .unwrap();
            assert_eq!(checksum.as_slice(), expected_checksum.as_ref());
            let migration_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE version = 44")
                .fetch_one(db.pool())
                .await
                .unwrap();
            assert_eq!(migration_count, 1);
            db.close().await;
        }
    }
}

#[tokio::test]
async fn oauth_metadata_migration_rejects_unknown_revisions_and_incompatible_schema() {
    let sql = include_str!("../migrations/044_oauth_client_metadata.sql").replace("\r\n", "\n");
    let embedded = sqlx::migrate!();
    let migration = embedded.iter().find(|migration| migration.version == 44).unwrap();
    let alternate_sql = if migration.sql.contains("\r\n") {
        sql.clone()
    } else {
        sql.replace('\n', "\r\n")
    };

    for (name, migration_sql, schema_change) in [
        (
            "unknown revision",
            format!("{alternate_sql}-- unrecognized revision\n"),
            "",
        ),
        (
            "missing column",
            alternate_sql.clone(),
            "ALTER TABLE oauth_tokens RENAME COLUMN client_metadata TO original_client_metadata",
        ),
        (
            "wrong column type",
            alternate_sql.clone(),
            "ALTER TABLE oauth_tokens RENAME COLUMN client_metadata TO original_client_metadata; \
             ALTER TABLE oauth_tokens ADD COLUMN client_metadata INTEGER",
        ),
        (
            "required column",
            alternate_sql.clone(),
            "ALTER TABLE oauth_tokens RENAME COLUMN client_metadata TO original_client_metadata; \
             ALTER TABLE oauth_tokens ADD COLUMN client_metadata TEXT NOT NULL DEFAULT ''",
        ),
        (
            "unexpected default",
            alternate_sql.clone(),
            "ALTER TABLE oauth_tokens RENAME COLUMN client_metadata TO original_client_metadata; \
             ALTER TABLE oauth_tokens ADD COLUMN client_metadata TEXT DEFAULT 'unexpected'",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth-invalid-migration.db");
        let pool = oauth_migration_fixture(&path, &migration_sql).await;
        if !schema_change.is_empty() {
            sqlx::query(schema_change).execute(&pool).await.unwrap();
        }
        let before_checksum: Vec<u8> = sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 44")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;

        let error = init_database(&path).await.unwrap_err();
        assert!(
            matches!(
                error,
                DbError::Migration(sqlx::migrate::MigrateError::VersionMismatch(44))
            ),
            "{name}: {error}"
        );
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap();
        let after_checksum: Vec<u8> = sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 44")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(after_checksum, before_checksum, "{name}");
        let access_token: String = sqlx::query_scalar("SELECT access_token FROM oauth_tokens WHERE user_id = ?")
            .bind(USER_ID)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(access_token, sample_params().access_token, "{name}");
        pool.close().await;
    }
}
