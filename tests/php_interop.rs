//! Run PHP's real package and Rust against the same file, without mocked persistence.

use laravel::{Application, db};
use spatie_permission::{
    PermissionConfig, PermissionModel, PhpPermissionCache, Registrar, Role, RoleModel, Subject,
    TeamRole,
};
use std::{path::Path, process::Command};

fn php(action: &str, database: &Path, teams: bool) {
    let output = Command::new("php")
        .arg("tests/php/interop.php")
        .arg(action)
        .arg(database)
        .arg(if teams { "1" } else { "0" })
        .output()
        .expect("Install PHP with SQLite and run composer install in tests/php");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    print!("{}", String::from_utf8_lossy(&output.stdout));
}

async fn round_trip<R: RoleModel<Key = i64>>(teams: bool, php_schema: bool) -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("app.sqlite");
    std::fs::File::create(&path)?;
    if php_schema {
        php("seed", &path, teams);
    }
    let config = PermissionConfig {
        teams,
        ..Default::default()
    };
    let app = Application::configure()
        .for_testing(directory.path())
        .with_env("DB_CONNECTION", "sqlite")
        .with_env(
            "DATABASE_URL",
            format!("sqlite://{}?mode=rwc", path.display()),
        )
        .with_config({
            let config = config.clone();
            move |sections, _| {
                sections.set(config);
            }
        })
        .create();
    app.scope(async || {
        if !php_schema {
            db::transaction(async |tx| spatie_permission::migrate_for::<R>(tx).await).await?;
            // PHP populates the Rust migration too, so its schema is independently exercised.
            php("seed-existing", &path, teams);
        }
        let registrar = Registrar::<R>::new(config)?;
        let mut subject = Subject::new("User", 1, "web");
        if teams {
            subject = subject.for_team(17);
        }
        let user = registrar.user(subject.clone())?;
        assert!(user.has_role("php writer").await?);
        assert!(user.has_permission_to("php edit").await?);
        assert!(user.has_direct_permission("php direct").await?);
        assert!(
            !registrar
                .user(Subject {
                    model_type: "Other".into(),
                    ..subject.clone()
                })?
                .has_role("php writer")
                .await?
        );
        let team = teams.then_some("17");
        let writer = registrar.create_role("rust writer", "web", team).await?;
        let edit = registrar.create_permission("rust edit", "web").await?;
        let direct = registrar.create_permission("rust direct", "web").await?;
        registrar
            .role(&writer)
            .await?
            .give_permission_to(edit.identifier())
            .await?;
        user.sync_roles([writer.identifier()]).await?;
        user.sync_permissions([direct.identifier()]).await?;
        assert!(user.has_permission_to("rust edit").await?);
        assert!(!user.has_direct_permission("php direct").await?);
        assert_eq!(
            registrar.role(&writer).await?.models("User", team).await?[0].id,
            "1"
        );
        assert_eq!(
            registrar
                .permission(&direct)
                .await?
                .models("User", team)
                .await?[0]
                .id,
            "1"
        );
        let api = registrar.user(Subject {
            guard: "api".into(),
            ..subject
        })?;
        assert!(api.has_role("api writer").await?);
        assert!(!user.has_role("api writer").await?);
        assert!(user.has_role_in_any_guard("api writer").await?);
        assert!(api.has_direct_permission("php direct").await?);
        if teams {
            let global = registrar.create_role("rust global", "web", None).await?;
            assert!(global.team_id().is_none());
            user.assign_role(global.identifier()).await?;
            assert!(
                user.for_team(29)?
                    .has_direct_permission("php direct")
                    .await?
            );
            assert!(!user.for_team(29)?.has_role("rust writer").await?);
            assert!(
                registrar
                    .user(Subject::new("User", 1, "web"))?
                    .assign_role(global.identifier())
                    .await
                    .is_err()
            );
        }
        Ok::<_, laravel::Error>(())
    })
    .await?;
    php("verify", &path, teams);
    Ok(())
}

#[laravel::test]
#[ignore = "Requires PHP SQLite and composer install --working-dir=tests/php"]
async fn php_and_rust_share_both_migrations_with_and_without_teams() -> laravel::Result<()> {
    for php_schema in [true, false] {
        round_trip::<Role>(false, php_schema).await?;
        round_trip::<TeamRole>(true, php_schema).await?;
    }
    Ok(())
}

#[laravel::test]
#[ignore = "Requires PHP SQLite and composer install --working-dir=tests/php"]
async fn rust_grant_changes_forget_the_php_permission_cache() -> laravel::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("app.sqlite");
    std::fs::File::create(&path)?;
    php("seed", &path, false);
    php("warm-cache", &path, false);
    let app = Application::configure()
        .for_testing(directory.path())
        .with_env("DB_CONNECTION", "sqlite")
        .with_env(
            "DATABASE_URL",
            format!("sqlite://{}?mode=rwc", path.display()),
        )
        .with_env("CACHE_PREFIX", "rust_app_cache_")
        .create();
    app.scope(async || {
        let registrar = Registrar::<Role>::new(PermissionConfig::default())?.with_php_cache(
            PhpPermissionCache::new()
                .store("database")
                .prefix("php_app_cache_"),
        );
        let cached = registrar.create_permission("rust cached", "web").await?;
        let writer = registrar.find_role("php writer", "web", None).await?;
        registrar
            .role(&writer)
            .await?
            .give_permission_to(cached.identifier())
            .await
    })
    .await?;
    php("verify-cache", &path, false);
    Ok(())
}

#[laravel::test]
async fn php_team_rows_use_null_global_roles_and_guardless_pivots() -> laravel::Result<()> {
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
            .query(db::AssertSqlSafe(include_str!("php/teams.sql")))
            .unprepared()
            .await?;
        let registrar = Registrar::<TeamRole>::new(PermissionConfig {
            teams: true,
            ..Default::default()
        })?;
        let user = registrar.user(Subject::new("User", 1, "web").for_team(17))?;
        assert!(user.has_role("php writer").await?);
        assert!(user.has_role("global").await?);
        assert!(user.has_permission_to("php edit").await?);
        assert!(!user.for_team(29)?.has_role("global").await?);
        let global = registrar.find_role("global", "web", Some("17")).await?;
        assert!(global.team_id.is_none());
        let local = registrar.create_role("global", "web", Some("17")).await?;
        assert_eq!(
            registrar.find_role("global", "web", Some("17")).await?.id,
            local.id
        );
        assert_eq!(
            registrar.find_role("global", "web", Some("29")).await?.id,
            global.id
        );
        user.sync_roles([&global]).await?;
        user.sync_permissions(Vec::<&str>::new()).await?;
        assert!(
            user.for_team(29)?
                .has_direct_permission("php direct")
                .await?
        );
        assert!(
            registrar
                .user(Subject::new("User", 1, "api").for_team(17))?
                .has_role("api writer")
                .await?
        );
        assert!(
            TeamRole::query()
                .filter(TeamRole::id.eq(global.id))
                .exists()
                .await?
        );
        Ok(())
    })
    .await
}
