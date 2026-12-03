//! Regression for issue #13 against the unmodified PHP migration and PHP-written rows.

use laravel::{Application, db};
use spatie_permission::{PermissionRegistrar, Subject};

#[laravel::test]
async fn php_rows_without_teams_are_visible_and_writable() -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    let app = Application::configure()
        .for_testing(directory.path())
        .with_env("DB_CONNECTION", "sqlite")
        .with_env(
            "DATABASE_URL",
            format!(
                "sqlite://{}?mode=rwc",
                directory.path().join("app.sqlite").display()
            ),
        )
        .create();
    app.scope(async || {
        db::default_connection()?
            .query(db::sqlx::AssertSqlSafe(include_str!("php/no-teams.sql")))
            .unprepared()
            .await?;
        let registrar = PermissionRegistrar::default();
        let user = registrar.user(Subject::new("User", 1, "web"))?;
        assert!(user.has_role("php writer").await?);
        assert_eq!(user.get_role_names().await?, ["php writer"]);
        assert!(user.has_permission_to("php edit").await?);
        assert!(user.has_direct_permission("php direct").await?);
        let writer = registrar.create_role("rust writer", "web", None).await?;
        let permission = registrar.create_permission("rust direct", "web").await?;
        user.sync_roles([&writer]).await?;
        user.sync_permissions([&permission]).await?;
        assert!(!user.has_role("php writer").await?);
        assert!(user.has_role("rust writer").await?);
        assert!(user.has_direct_permission("rust direct").await?);
        assert!(
            registrar
                .user(Subject::new("User", 1, "api"))?
                .has_role("api writer")
                .await?
        );
        assert_eq!(
            registrar.role(&writer).await?.models("User", None).await?[0].id,
            "1"
        );
        assert_eq!(
            registrar
                .permission(&permission)
                .await?
                .models("User", None)
                .await?[0]
                .id,
            "1"
        );
        Ok(())
    })
    .await
}
