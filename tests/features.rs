//! Provider configuration, assignment events, teams and custom wildcard behavior.

use laravel::{
    Application,
    auth::Authorizable,
    cache,
    config::cache::StoreConfig,
    db, event,
    model::{create, model},
    testing::MakesConsoleRequests,
};
use spatie_permission::{
    AssignmentChanged, HasRoles, PermissionAttached, PermissionConfig, PermissionDetached,
    PermissionTo, Registrar, RoleAttached, RoleDetached, Subject, TeamRole as Role, Wildcard,
    WildcardPermission,
};
use std::{sync::Arc, time::Duration};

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

fn configure() -> laravel::foundation::ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DB_CONNECTION", "sqlite")
        // An absolute, drive-free path survives SQLx's URL round-trip on Windows.
        // Private caches keep this named in-memory database isolated per test pool.
        .with_env(
            "DATABASE_URL",
            "sqlite:////permission-tests/memory?mode=memory&cache=private",
        )
        .with_migrations(spatie_package_tools::migrations!("tests/migrations"))
        .refresh_database()
}

fn team_configuration() -> laravel::foundation::ApplicationBuilder {
    configure()
        .with_env("PERMISSION_EVENTS", "true")
        .with_env("PERMISSION_TEAMS", "true")
        .with_env("PERMISSION_CACHE_STORE", "permissions")
        .with_providers(|providers| {
            providers.add(spatie_permission::service_provider::<Account, Role>());
        })
        .with_config(|config, _| {
            config.cache.add_store("permissions", StoreConfig::Memory);
        })
        .with_migrations(spatie_package_tools::migrations!("tests/team_migrations"))
}

fn application() -> Application {
    team_configuration().create()
}

fn super_admin_application() -> Application {
    team_configuration()
        .with_services(|services| {
            services.instance(
                PermissionRegistrar::new(PermissionConfig {
                    teams: true,
                    ..Default::default()
                })
                .unwrap()
                .before(|subject: Subject| async move {
                    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
                    let super_admin = registrar.user(subject)?.has_role("super-admin").await?;
                    Ok(super_admin.then_some(true))
                }),
            );
        })
        .create()
}

fn php_cache_application() -> Application {
    team_configuration()
        .with_env("PERMISSION_PHP_CACHE_STORE", "php")
        .with_env("PERMISSION_PHP_CACHE_KEY", "php.permissions")
        .with_config(|config, _| {
            config.cache.add_store("php", StoreConfig::Memory);
        })
        .create()
}

fn teamless_application() -> Application {
    configure()
        .with_providers(|providers| {
            providers.add(spatie_permission::service_provider::<
                Account,
                spatie_permission::Role,
            >());
        })
        .create()
}

// PHP: Traits/HasRolesTest.php and Traits/HasPermissionsTest.php call helpers on the model.
#[laravel::test(app = teamless_application)]
async fn account_models_check_and_change_their_own_grants() -> laravel::Result<()> {
    let registrar = laravel::resolve::<spatie_permission::PermissionRegistrar>().await?;
    let account = create!(Account {
        email: "roles@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let writer = registrar.create_role("writer", "web", None).await?;
    let edit = registrar.create_permission("edit", "web").await?;
    registrar.create_permission("publish", "web").await?;
    writer.give_permission_to(&edit).await?;
    account.assign_role(&writer).await?;
    assert!(account.has_role("writer").await?);
    assert!(account.has_any_role(["missing", "writer"]).await?);
    assert!(!account.has_all_roles(["missing", "writer"]).await?);
    assert_eq!(account.get_role_names().await?, ["writer"]);
    assert!(account.has_permission_to("edit").await?);
    assert!(account.check_permission_to(&edit).await?);
    assert!(!account.check_permission_to("missing").await?);
    assert!(account.has_permission_to("missing").await.is_err());
    account.give_permission_to("publish").await?;
    assert!(account.has_direct_permission("publish").await?);
    assert!(!account.has_direct_permission("edit").await?);
    assert!(account.has_all_permissions(["edit", "publish"]).await?);
    assert!(account.has_any_permission(["missing", "edit"]).await?);
    assert_eq!(account.get_permission_names().await?, ["publish"]);
    assert_eq!(account.get_all_permissions().await?.len(), 2);
    account.revoke_permission_to("publish").await?;
    assert!(!account.has_direct_permission("publish").await?);
    account.sync_permissions(["publish"]).await?;
    assert_eq!(account.get_permission_names().await?, ["publish"]);
    account.remove_role("writer").await?;
    assert!(!account.has_role("writer").await?);
    account.sync_roles([&writer]).await?;
    assert!(registrar.for_model(&account)?.has_role(&writer).await?);
    Ok(())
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

#[laravel::test(app = application)]
async fn bulk_assignment_futures_stay_small_for_nested_handlers() -> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let role = registrar.create_role("writer", "web", None).await?;
    let permission = registrar.create_permission("edit", "web").await?;
    let roles = registrar.role(&role).await?;
    let permissions = registrar.permission(&permission).await?;
    let subjects = [Subject::new("account", 17, "web").for_team(3)];
    for (operation, size) in [
        (
            "role assign",
            std::mem::size_of_val(&roles.assign_to_models(&subjects)),
        ),
        (
            "role remove",
            std::mem::size_of_val(&roles.remove_from_models(&subjects)),
        ),
        (
            "role sync",
            std::mem::size_of_val(&roles.sync_models(&subjects, Some("3"))),
        ),
        (
            "permission assign",
            std::mem::size_of_val(&permissions.assign_to_models(&subjects)),
        ),
        (
            "permission remove",
            std::mem::size_of_val(&permissions.remove_from_models(&subjects)),
        ),
        (
            "permission sync",
            std::mem::size_of_val(&permissions.sync_models(&subjects, Some("3"))),
        ),
    ] {
        assert!(
            size <= 4096,
            "{operation} future is {size} bytes, exceeding 4096"
        );
    }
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

// PHP: GateTest.php authorizes permissions through Laravel's gate.
#[laravel::test(app = application)]
async fn permission_abilities_authorize_accounts_through_laravel() -> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let account = create!(Account {
        email: "gate@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let edit = PermissionTo::<Role>::new("edit").team("1");
    assert!(!account.can(edit, ()).await?);
    registrar.create_permission("edit", "web").await?;
    assert!(!account.can(edit, ()).await?);
    assert!(account.authorize(edit, ()).await.is_err());
    registrar
        .for_model(&account)?
        .for_team(1)?
        .give_permission_to("edit")
        .await?;
    assert!(account.can(edit, ()).await?);
    account.authorize(edit, ()).await?;
    assert!(!account.can(edit.team("2"), ()).await?);
    assert!(!account.can(edit.guard("api"), ()).await?);
    Ok(())
}

// PHP: Gate::before grants a super-admin role every ability.
#[laravel::test(app = super_admin_application)]
async fn before_callbacks_run_before_permission_abilities() -> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let account = create!(Account {
        email: "admin@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let edit = PermissionTo::<Role>::new("edit").team("1");
    registrar.create_permission("edit", "web").await?;
    assert!(!account.can(edit, ()).await?);
    let admin = registrar.create_role("super-admin", "web", None).await?;
    let user = registrar.user(Subject::new("account", account.id, "web").for_team(1))?;
    user.assign_role(&admin).await?;
    assert!(account.can(edit, ()).await?);
    assert!(
        account
            .can(PermissionTo::<Role>::new("missing").team("1"), ())
            .await?
    );
    assert!(user.can("missing").await?);
    assert!(!user.check_permission_to("edit").await?);
    assert!(!account.can(edit.team("2"), ()).await?);

    user.give_permission_to("edit").await?;
    let denied = (*registrar).clone().before(|_| async { Ok(Some(false)) });
    let denied_user = denied.user(user.subject().clone())?;
    assert!(denied_user.check_permission_to("edit").await?);
    assert!(!denied_user.can("edit").await?);

    let failing = (*registrar)
        .clone()
        .before(|_| async { Err(laravel::Error::msg("authorization failed")) });
    let error = failing
        .for_model(&account)?
        .for_team(1)?
        .can("edit")
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "authorization failed");
    assert!(
        !laravel::auth::Ability::<Account, (), ()>::check(edit, None, ())
            .await?
            .allowed()
    );
    Ok(())
}

#[cfg(feature = "redis")]
fn php_redis_cache_application() -> Application {
    team_configuration()
        .with_env("CACHE_PREFIX", "rust_app_cache_")
        .with_env("PERMISSION_PHP_CACHE_STORE", "redis")
        .with_env("PERMISSION_PHP_CACHE_KEY", "permission-rust-test.cache")
        .with_env(
            "PERMISSION_PHP_CACHE_PREFIX",
            "php_app_database_php_app_cache_",
        )
        .create()
}

// PHP: RedisStore keys are the Redis connection prefix, then cache.prefix, then the key.
#[cfg(feature = "redis")]
#[laravel::test(app = php_redis_cache_application)]
#[ignore = "Requires Redis at REDIS_URL"]
async fn php_cache_prefix_forgets_the_exact_php_redis_key() -> laravel::Result<()> {
    use laravel::redis::Commands as _;
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let rust = cache::store("redis")?;
    let mut redis = laravel::redis::connection("cache")?;
    let php_key = "php_app_database_php_app_cache_permission-rust-test.cache";
    redis.set(php_key, "stale").await?;
    rust.put(
        "permission-rust-test.cache",
        "rust",
        Duration::from_secs(60),
    )
    .await?;
    registrar.create_role("writer", "web", None).await?;
    let php_key_exists = redis.exists(php_key).await?;
    let rust_key_exists = rust.forget("permission-rust-test.cache").await?;
    assert!(!php_key_exists);
    assert!(rust_key_exists);
    Ok(())
}

// PHP: RefreshesPermissionCache and role permission changes forget PHP's permission cache.
#[laravel::test(app = php_cache_application)]
async fn php_permission_cache_is_forgotten_after_role_and_permission_changes_commit()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let php = cache::store("php")?;
    let ttl = Duration::from_secs(60);
    php.put("php.permissions", "stale", ttl).await?;
    let role = registrar.create_role("writer", "web", None).await?;
    assert!(php.get::<String>("php.permissions").await?.is_none());
    php.put("php.permissions", "stale", ttl).await?;
    let edit = registrar.create_permission("edit", "web").await?;
    assert!(php.get::<String>("php.permissions").await?.is_none());
    php.put("php.permissions", "stale", ttl).await?;
    registrar
        .user(Subject::new("account", 42, "web").for_team(1))?
        .assign_role(&role)
        .await?;
    assert!(php.get::<String>("php.permissions").await?.is_some());
    role.give_permission_to(&edit).await?;
    assert!(php.get::<String>("php.permissions").await?.is_none());
    php.put("php.permissions", "stale", ttl).await?;
    let failed: laravel::Result<()> = db::transaction(async |_| {
        role.revoke_permission_to(&edit).await?;
        assert!(php.get::<String>("php.permissions").await?.is_some());
        Err(laravel::Error::msg("rollback"))
    })
    .await;
    assert!(failed.is_err());
    assert!(php.get::<String>("php.permissions").await?.is_some());
    registrar.delete_role(&role).await?;
    assert!(php.get::<String>("php.permissions").await?.is_none());
    php.put("php.permissions", "stale", ttl).await?;
    registrar.delete_permission(&edit).await?;
    assert!(php.get::<String>("php.permissions").await?.is_none());
    Ok(())
}

// PHP: Traits/HasRolesTest.php checks a role name without a guard in every guard.
#[laravel::test(app = application)]
async fn role_names_can_be_checked_in_every_guard() -> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let api = registrar.create_role("admin", "api", None).await?;
    registrar.create_role("editor", "web", Some("1")).await?;
    let user = registrar.user(Subject::new("account", 42, "web").for_team(1))?;
    registrar
        .user(Subject::new("account", 42, "api").for_team(1))?
        .assign_role(&api)
        .await?;
    assert!(!user.has_role("admin").await?);
    assert!(user.has_role_in_any_guard("admin").await?);
    assert!(!user.has_role_in_any_guard("editor").await?);
    assert!(!user.has_role_in_any_guard("missing").await?);
    assert!(!user.for_team(2)?.has_role_in_any_guard("admin").await?);
    assert!(
        !registrar
            .user(Subject::new("other", 42, "web").for_team(1))?
            .has_role_in_any_guard("admin")
            .await?
    );
    Ok(())
}

// PHP: Models/RoleTest.php grants and revokes by permission name or ID.
#[laravel::test(app = application)]
async fn role_helpers_accept_permission_names_and_ids() -> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let role = registrar.create_role("writer", "web", None).await?;
    let edit = registrar.create_permission("edit", "web").await?;
    let publish = registrar.create_permission("publish", "web").await?;
    role.give_permission_to("edit").await?;
    role.give_permission_to(publish.id).await?;
    let assignments = registrar.role(&role).await?;
    assert!(assignments.has_all_permissions(["edit", "publish"]).await?);
    role.revoke_permission_to("edit").await?;
    role.revoke_permission_to(publish.id).await?;
    assert!(!assignments.has_any_permission([&edit, &publish]).await?);
    assert!(role.give_permission_to("missing").await.is_err());
    let permissions = [&edit, &publish];
    for permission in &permissions {
        role.give_permission_to(permission).await?;
    }
    assert!(assignments.has_all_permissions(["edit", "publish"]).await?);
    for permission in &permissions {
        role.revoke_permission_to(permission).await?;
    }
    assert!(assignments.permissions().await?.is_empty());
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

#[laravel::test(app = application)]
async fn role_name_checks_match_assigned_namesakes_without_expanding_scopes_or_exact_checks()
-> laravel::Result<()> {
    let registrar = laravel::resolve::<PermissionRegistrar>().await?;
    let global_admin = registrar.create_role("admin", "web", None).await?;
    let team_admin = registrar.create_role("admin", "web", Some("1")).await?;
    let other_team_admin = registrar.create_role("admin", "web", Some("2")).await?;
    let api_admin = registrar.create_role("admin", "api", None).await?;
    let first = create!(Account {
        email: "global-admin@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let second = create!(Account {
        email: "team-admin@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;
    let third = create!(Account {
        email: "other@example.test",
        password: "secret",
        super_admin: false
    })
    .await?;

    let first_user = registrar.user(Subject::for_model(&first, "web").for_team(1))?;
    let second_user = registrar.user(Subject::for_model(&second, "web").for_team(1))?;
    let third_user = registrar.user(Subject::for_model(&third, "web").for_team(1))?;
    first_user.assign_role(&global_admin).await?;
    second_user.assign_role(&team_admin).await?;
    registrar
        .for_model(&third)?
        .for_team(2)?
        .assign_role(&other_team_admin)
        .await?;
    registrar
        .user(Subject::for_model(&third, "api").for_team(1))?
        .assign_role(&api_admin)
        .await?;

    assert!(first_user.has_role("admin").await?);
    assert!(first_user.has_any_role(["missing", "admin"]).await?);
    assert!(first_user.has_all_roles(["admin"]).await?);
    assert!(first_user.has_exact_roles(["admin"]).await?);
    assert!(first_user.has_role(&global_admin).await?);
    assert!(first_user.has_role(global_admin.id).await?);
    assert!(!first_user.has_role(&team_admin).await?);
    assert!(!first_user.has_role(team_admin.id).await?);
    assert!(first_user.has_exact_roles([&global_admin]).await?);
    assert!(!first_user.has_exact_roles([&team_admin]).await?);

    assert!(second_user.has_role("admin").await?);
    assert!(second_user.has_exact_roles(["admin"]).await?);
    assert!(second_user.has_role(&team_admin).await?);
    assert!(!second_user.has_role(&global_admin).await?);
    assert!(!third_user.has_role("admin").await?);
    assert!(!third_user.has_any_role(["admin"]).await?);
    assert!(!third_user.has_all_roles(["admin"]).await?);
    assert!(!first_user.for_team(2)?.has_role("admin").await?);

    let scope = spatie_permission::Scope {
        guard: "web",
        team: Some("1"),
    };
    let with_admin: Vec<i64> = registrar
        .query_role(
            &scope,
            &[spatie_permission::Identifier::from("admin")],
            false,
            Account::query().order_by(Account::id),
        )
        .await?
        .get()
        .await?
        .into_iter()
        .map(|account| account.id)
        .collect();
    assert_eq!(with_admin, [second.id]);

    let without_admin: Vec<i64> = registrar
        .query_role(
            &scope,
            &[spatie_permission::Identifier::from("admin")],
            true,
            Account::query().order_by(Account::id),
        )
        .await?
        .get()
        .await?
        .into_iter()
        .map(|account| account.id)
        .collect();
    assert_eq!(without_admin, [first.id, third.id]);

    let with_global_only: Vec<i64> = registrar
        .query_role(
            &scope,
            &[spatie_permission::Identifier::from(&global_admin)],
            false,
            Account::query().order_by(Account::id),
        )
        .await?
        .get()
        .await?
        .into_iter()
        .map(|account| account.id)
        .collect();
    assert_eq!(with_global_only, [first.id]);

    first_user.assign_role(&team_admin).await?;
    assert!(!first_user.has_exact_roles(["admin"]).await?);
    assert!(!first_user.has_exact_roles([&global_admin]).await?);
    assert!(
        first_user
            .has_exact_roles([&global_admin, &team_admin])
            .await?
    );
    assert!(
        registrar
            .query_role(
                &scope,
                &[spatie_permission::Identifier::from("missing")],
                false,
                Account::query(),
            )
            .await
            .is_err()
    );

    Ok(())
}
