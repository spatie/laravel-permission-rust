//! Provider configuration, assignment events, teams and custom wildcard behavior.

use laravel::{
    Application, cache,
    config::cache::StoreConfig,
    db, event,
    model::{create, model},
    testing::MakesConsoleRequests,
};
use spatie_permission::{
    AssignmentChanged, PermissionAttached, PermissionConfig, PermissionDetached, Registrar,
    RoleAttached, RoleDetached, Subject, TeamRole as Role, Wildcard, WildcardPermission,
};
use std::sync::Arc;

type PermissionRegistrar = Registrar<Role>;

#[model(table = "accounts")]
#[derive(laravel::auth::Authenticatable)]
struct Account {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: laravel::hash::PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<laravel::auth::RememberToken>,
    pub super_admin: bool,
}

fn application() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DB_CONNECTION", "sqlite")
        // An absolute, drive-free path survives SQLx's URL round-trip on Windows.
        // Private caches keep this named in-memory database isolated per test pool.
        .with_env(
            "DATABASE_URL",
            "sqlite:////permission-tests/memory?mode=memory&cache=private",
        )
        .with_env("PERMISSION_EVENTS", "true")
        .with_env("PERMISSION_TEAMS", "true")
        .with_env("PERMISSION_CACHE_STORE", "permissions")
        .with_providers(|providers| {
            providers.add(spatie_permission::service_provider::<Account, Role>());
        })
        .with_config(|config, _| {
            config.cache.add_store("permissions", StoreConfig::Memory);
        })
        .with_migrations(db::migrations!("tests/migrations"))
        .with_migrations(db::migrations!("tests/team_migrations"))
        .refresh_database()
        .create()
}

// PHP: Traits/HasRolesTest.php deleting a user detaches its grants.
#[laravel::test(app = application)]
async fn native_account_deletion_cleans_all_teams_and_rolls_back_with_the_account()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let account = create!(Account {
        email: "delete@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let role = registrar.create_role("writer", "web", None).await?;
    let permission = registrar.create_permission("edit", "web").await?;
    let user = registrar.for_model(&account)?;
    user.for_team(3)?.assign_role(&role).await?;
    user.for_team(8)?.give_permission_to(&permission).await?;
    let other = registrar.user(Subject::new("other", account.id, "web").for_team(3))?;
    other.assign_role(&role).await?;
    let result: laravel::Result<()> = db::transaction(async |_| {
        account.clone().delete().await?;
        assert!(user.for_team(3)?.roles().await?.is_empty());
        Err(laravel::Error::msg("rollback"))
    })
    .await;
    assert!(result.is_err());
    assert!(Account::query().find(account.id).await?.is_some());
    assert!(user.for_team(3)?.has_role(&role).await?);
    assert!(user.for_team(8)?.has_direct_permission(&permission).await?);
    account.clone().delete().await?;
    assert!(user.for_team(3)?.roles().await?.is_empty());
    assert!(user.for_team(8)?.get_direct_permissions().await?.is_empty());
    assert!(other.has_role(&role).await?);
    Ok(())
}

// PHP: Traits/HasRolesTest.php and Traits/HasPermissionsTest.php.
#[laravel::test(app = application)]
async fn unknown_roles_deny_and_direct_checks_do_not_include_inherited_grants()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let user = registrar.user(Subject::new("account", 42, "web").for_team(1))?;
    let role = registrar.create_role("writer", "web", None).await?;
    for name in ["edit-articles", "edit-news", "edit-blog"] {
        registrar.create_permission(name, "web").await?;
    }
    registrar
        .role(&role)
        .await?
        .give_permission_to("edit-blog")
        .await?;
    user.assign_role(&role).await?;
    user.give_permissions_to(["edit-articles", "edit-news"])
        .await?;
    assert!(!user.has_role("missing").await?);
    assert!(user.has_any_role(["missing", "writer"]).await?);
    assert!(!user.has_all_roles(["writer", "missing"]).await?);
    assert!(!user.has_exact_roles(["writer", "missing"]).await?);
    assert_eq!(
        user.get_permission_names().await?,
        ["edit-articles", "edit-news"]
    );
    assert!(
        user.has_all_direct_permissions(["edit-news", "edit-articles"])
            .await?
    );
    assert!(
        !user
            .has_all_direct_permissions(["edit-news", "edit-blog"])
            .await?
    );
    assert!(
        user.has_any_direct_permission(["edit-blog", "edit-news"])
            .await?
    );
    assert!(!user.has_any_direct_permission(["edit-blog"]).await?);
    Ok(())
}

// PHP: Traits/HasAssignedModelsTest.php, repeated for direct permissions.
#[laravel::test(app = application)]
async fn bulk_permission_sync_is_atomic_and_scoped_to_one_team_and_permission()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let edit = registrar.create_permission("edit", "web").await?;
    let publish = registrar.create_permission("publish", "web").await?;
    let assignments = registrar.permission(&edit).await?;
    assignments
        .assign_to_model_ids([17, 29], "account", Some("3"))
        .await?;
    assignments
        .assign_to_model_ids([17], "account", Some("8"))
        .await?;
    registrar
        .permission(&publish)
        .await?
        .assign_to_model_ids([17], "account", Some("3"))
        .await?;
    let desired = Subject::new("account", 29, "web").for_team(3);
    assignments
        .sync_models(std::slice::from_ref(&desired), Some("3"))
        .await?;
    assert_eq!(
        assignments
            .models("account", Some("3"))
            .await?
            .iter()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>(),
        ["29"]
    );
    assert_eq!(assignments.models("account", Some("8")).await?.len(), 1);
    assert_eq!(
        registrar
            .permission(&publish)
            .await?
            .models("account", Some("3"))
            .await?
            .len(),
        1
    );
    let events = event::fake();
    assert!(
        assignments
            .sync_models(
                &[
                    Subject::new("account", 81, "web").for_team(3),
                    Subject::new("account", 99, "api").for_team(3)
                ],
                Some("3")
            )
            .await
            .is_err()
    );
    events.assert_not_dispatched::<PermissionAttached>();
    assert_eq!(assignments.models("account", Some("3")).await?[0].id, "29");
    assignments.remove_from_models(&[desired]).await?;
    assert!(assignments.models("account", Some("3")).await?.is_empty());
    Ok(())
}

#[laravel::test]
async fn application_config_and_container_bindings_override_provider_defaults()
-> laravel::Result<()> {
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("PERMISSION_GUARD", "api")
        .with_env("PERMISSION_CACHE_SECONDS", "17")
        .with_providers(|providers| {
            providers.add(spatie_permission::service_provider::<Account, Role>());
        })
        .with_config(|config, _| {
            let mut permissions = config.section::<PermissionConfig>().clone();
            assert_eq!(permissions.default_guard, "api");
            assert_eq!(permissions.cache_expiration.as_secs(), 17);
            permissions.default_guard = "application".into();
            config.set(permissions);
        })
        .create();
    app.scope(async || {
        assert_eq!(
            laravel::resolve::<PermissionRegistrar>()
                .await?
                .config()
                .default_guard,
            "application"
        );
        Ok::<_, laravel::Error>(())
    })
    .await?;
    app.command("permission:create-role --help")
        .await
        .assert_successful();
    let overridden = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(spatie_permission::service_provider::<Account, Role>());
        })
        .with_services(|services| {
            services.instance(
                PermissionRegistrar::new(PermissionConfig {
                    default_guard: "binding".into(),
                    ..Default::default()
                })
                .unwrap(),
            );
        })
        .create();
    overridden
        .scope(async || {
            assert_eq!(
                laravel::resolve::<PermissionRegistrar>()
                    .await?
                    .config()
                    .default_guard,
                "binding"
            );
            Ok::<_, laravel::Error>(())
        })
        .await?;
    let invalid = laravel::config::Env::from_iter([("PERMISSION_TEAMS", "perhaps")]);
    PermissionConfig::from_env(&invalid);
    assert!(invalid.validate().is_err());
    Ok(())
}

// PHP: Models/RoleTest.php, Models/WildcardRoleTest.php, Traits/HasRolesTest.php.
#[laravel::test(app = application)]
async fn role_checks_and_events_use_the_selected_registrar_and_commit_boundaries()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let role = registrar.create_role("writer", "web", None).await?;
    let edit = registrar.create_permission("edit", "web").await?;
    let publish = registrar.create_permission("publish", "web").await?;
    let events = event::fake();
    role.give_permission_to(&edit).await?;
    role.give_permission_to(&edit).await?;
    events.assert_dispatched_times::<PermissionAttached>(1);
    events.assert_dispatched_where::<PermissionAttached>(|event| {
        event.subject.model_type == "role" && event.ids == [edit.id]
    });
    let assignments = registrar.role(&role).await?;
    assert!(assignments.has_permission_to("edit").await?);
    assert!(assignments.has_any_permission(["publish", "edit"]).await?);
    assert!(!assignments.has_all_permissions(["edit", "publish"]).await?);
    role.sync_permissions(&[publish]).await?;
    assert!(!assignments.has_permission_to("edit").await?);
    events.assert_dispatched_where::<PermissionDetached>(|event| event.ids == [edit.id]);
    let user = registrar.user(Subject::new("account", 17, "web").for_team(1))?;
    user.assign_role(&role).await?;
    user.remove_role(&role).await?;
    events
        .assert_dispatched_times::<RoleAttached>(1)
        .assert_dispatched_times::<RoleDetached>(1);
    let failed: laravel::Result<()> = db::transaction(async |_| {
        role.give_permission_to(&edit).await?;
        Err(laravel::Error::msg("rollback"))
    })
    .await;
    assert!(failed.is_err());
    assert!(!assignments.has_permission_to("edit").await?);
    events.assert_dispatched_times::<PermissionAttached>(2);
    events.assert_dispatched_times::<AssignmentChanged>(4);
    Ok(())
}

#[derive(Debug)]
struct ColonWildcard;
impl Wildcard for ColonWildcard {
    fn validate(&self, name: &str) -> laravel::Result<()> {
        WildcardPermission.validate(&name.replace(':', "."))
    }
    fn implies(&self, assigned: &str, requested: &str) -> laravel::Result<bool> {
        WildcardPermission.implies(&assigned.replace(':', "."), &requested.replace(':', "."))
    }
}

// PHP: Traits/WildcardHasPermissionsTest.php custom interpreter and deep boundaries.
#[laravel::test(app = application)]
async fn custom_wildcards_apply_to_users_and_roles_without_crossing_deep_boundaries()
-> laravel::Result<()> {
    let registrar = PermissionRegistrar::new(PermissionConfig {
        teams: true,
        enable_wildcard_permission: true,
        wildcard: Arc::new(ColonWildcard),
        ..Default::default()
    })?;
    let role = registrar.create_role("writer", "web", None).await?;
    registrar
        .create_permission("posts:edit,view:1,9", "web")
        .await?;
    let assignments = registrar.role(&role).await?;
    assignments
        .give_permission_to("posts:edit,view:1,9")
        .await?;
    let user = registrar.user(Subject::new("account", 1, "web").for_team(1))?;
    user.assign_role(&role).await?;
    for (requested, expected) in [
        ("posts:edit:9", true),
        ("posts:view:1:child", true),
        ("posts:edit:2", false),
        ("posts:delete:1", false),
        ("posts:edit", false),
    ] {
        assert_eq!(
            user.has_permission_to(requested).await?,
            expected,
            "{requested}"
        );
        assert_eq!(
            assignments.has_permission_to(requested).await?,
            expected,
            "{requested}"
        );
    }
    assert!(
        registrar
            .create_permission("posts::view", "web")
            .await
            .is_err()
    );
    assignments.sync_permissions(Vec::<&str>::new()).await?;
    assert!(!user.has_permission_to("posts:edit:9").await?);
    Ok(())
}

#[laravel::test(app = application)]
async fn cache_store_selection_and_reset_do_not_touch_the_default_store() -> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    assert!(registrar.config().teams);
    assert!(registrar.config().events_enabled);
    registrar.create_permission("edit", "web").await?;
    assert_eq!(registrar.cached_permission_names("web").await?, ["edit"]);
    let key = &registrar.config().cache_key;
    assert!(cache::get::<Vec<(String, String)>>(key).await?.is_none());
    assert!(
        cache::store("permissions")?
            .get::<Vec<(String, String)>>(key)
            .await?
            .is_some()
    );
    cache::put(key, "unrelated", std::time::Duration::from_secs(60)).await?;
    registrar.forget_cached_permissions().await?;
    assert!(
        cache::store("permissions")?
            .get::<Vec<(String, String)>>(key)
            .await?
            .is_none()
    );
    assert_eq!(
        cache::get::<String>(key).await?.as_deref(),
        Some("unrelated")
    );
    Ok(())
}

// Use an application-owned model and query scope, not an invented default team model.
#[model(table = "organisations")]
struct Team {
    pub id: i64,
    pub name: String,
    pub active: bool,
}

// PHP: Traits/TeamScopeTest.php (positive/negative scopes, duplicates and teams relation).
#[laravel::test(app = application)]
async fn custom_team_queries_preserve_guard_morph_filters_and_unique_membership()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let first = create!(Account {
        email: "first@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let second = create!(Account {
        email: "second@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let alpha = create!(Team {
        name: "Alpha",
        active: true
    })
    .await?;
    let beta = create!(Team {
        name: "Beta",
        active: false
    })
    .await?;
    let role = registrar.create_role("writer", "web", None).await?;
    let other = registrar.create_role("reviewer", "web", None).await?;
    let user = registrar.for_model(&first)?;
    user.for_team(alpha.id)?
        .assign_roles([&role, &other])
        .await?;
    registrar
        .for_model(&second)?
        .for_team(beta.id)?
        .assign_role(&role)
        .await?;
    registrar
        .user(Subject::new("other", second.id, "web").for_team(alpha.id))?
        .assign_role(&role)
        .await?;
    assert_eq!(
        registrar
            .query_team("web", [alpha.id], false, Account::query())?
            .get()
            .await?
            .len(),
        1
    );
    assert_eq!(
        registrar
            .query_team("web", [alpha.id], true, Account::query())?
            .get()
            .await?[0]
            .id,
        second.id
    );
    assert_eq!(
        user.teams(Team::query().filter(Team::active.eq(true)))?
            .get()
            .await?[0]
            .name,
        "Alpha"
    );
    assert!(
        user.teams(Team::query().filter(Team::active.eq(false)))?
            .get()
            .await?
            .is_empty()
    );
    assert!(
        PermissionRegistrar::default()
            .query_team("web", [alpha.id], false, Account::query())
            .is_err()
    );
    Ok(())
}
