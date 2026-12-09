//! Public model extension points exercised with UUID and ULID keys.

use laravel::{
    Application,
    auth::{Auth, Authenticatable, Authenticate, RememberToken},
    db::{self, Builder, schema::Blueprint},
    hash::{Password, PasswordHash},
    http::Json,
    model::{self, BelongsToMany, Column, ManyToMany, Model, create, model},
    testing::prelude::*,
    time::Timestamp,
};
use serde::Deserialize;
use spatie_permission::{
    GrantModel, Identifier, MiddlewareKind, PermissionKey, PermissionMiddleware, PermissionModel,
    Registrar, RoleModel, Scope,
};

#[derive(Deserialize, laravel::validation::Validate)]
struct Credentials {
    email: String,
    password: Password,
}

fn migrations() -> db::Migrations {
    spatie_package_tools::migrations!("tests/custom_migrations")
}

macro_rules! custom_models {
    ($module:ident, $key:ty, $roles:literal, $permissions:literal, $join:literal, $model_roles:literal, $model_permissions:literal, $accounts:literal) => {
        mod $module {
            use super::*;
            type Key = $key;

            #[model(table = $roles)]
            pub struct Role {
                #[key]
                pub key: Key,
                pub title: String,
                pub namespace: String,
                pub tenant: Option<String>,
                pub label: String,
                pub created_at: Timestamp,
                pub updated_at: Timestamp,
                #[belongs_to_many(table = $join, foreign_join_key = "role_ref", related_join_key = "permission_ref")]
                pub permissions: BelongsToMany<Permission>,
            }

            #[model(table = $permissions)]
            pub struct Permission {
                #[key]
                pub key: Key,
                pub title: String,
                pub namespace: String,
                pub enabled: bool,
                #[belongs_to_many(table = $join, foreign_join_key = "permission_ref", related_join_key = "role_ref")]
                pub roles: BelongsToMany<Role>,
            }

            impl GrantModel for Role {
                const NAME: Column<Self, String> = Self::title;
                const GUARD: Column<Self, String> = Self::namespace;
                fn query() -> Builder<Self> { Self::query() }
                fn additional_columns(table: &mut Blueprint) {
                    table.string("label");
                    table.timestamps();
                }
            }

            impl RoleModel for Role {
                type Permission = Permission;
                type ModelKey = Key;
                type TeamKey = String;
                const TEAM: Option<&'static str> = Some("tenant");
                const MODEL_ROLES: &'static str = $model_roles;
                const ROLE_PERMISSIONS: &'static str = $join;
                const ROLE_PIVOT_KEY: &'static str = "role_ref";
                const PERMISSION_PIVOT_KEY: &'static str = "permission_ref";
                const MODEL_MORPH_KEY: &'static str = "account_ref";
                const TEAM_FOREIGN_KEY: &'static str = "team_ref";
                fn team_id(&self) -> Option<String> { self.tenant.clone() }
                async fn create_role(name: &str, guard: &str, team: Option<&str>) -> laravel::Result<Self> {
                    create!(Role { title: name, namespace: guard, tenant: team, label: "Custom role" }).await
                }
                fn permission_relation(&self) -> ManyToMany<Self, Permission> { self.permissions() }
            }

            impl GrantModel for Permission {
                const NAME: Column<Self, String> = Self::title;
                const GUARD: Column<Self, String> = Self::namespace;
                fn query() -> Builder<Self> { Self::query().filter(Self::enabled.eq(true)) }
                fn additional_columns(table: &mut Blueprint) { table.boolean("enabled"); }
            }

            impl PermissionModel for Permission {
                const MODEL_PERMISSIONS: &'static str = $model_permissions;
                async fn create_permission(name: &str, guard: &str) -> laravel::Result<Self> {
                    create!(Permission { title: name, namespace: guard, enabled: true }).await
                }
            }

            #[model(table = $accounts)]
            #[derive(Authenticatable)]
            pub struct Account {
                pub id: Key,
                pub email: String,
                #[serde(skip)] pub password: PasswordHash,
                #[serde(skip)] pub remember_token: Option<RememberToken>,
            }

            async fn login(auth: Auth<Account>, Json(credentials): Json<Credentials>) -> laravel::Result<&'static str> {
                auth.attempt(&credentials.email, &credentials.password).await?;
                Ok("Logged in")
            }

            pub async fn migrate(tx: &mut db::Transaction<'_>) -> laravel::Result<()> {
                spatie_permission::migrate_for::<Role>(tx).await?;
                tx.schema().create($accounts, |table| {
                    Key::column(table, "id", true);
                    table.string("email").unique();
                    table.string("password");
                    table.remember_token();
                }).await
            }

            #[laravel::test]
            async fn custom_string_teams_preserve_uuid_or_ulid_subjects_and_guard_isolation() -> laravel::Result<()> {
                let directory = tempfile::tempdir()?;
                let config = spatie_permission::PermissionConfig { teams: true, ..Default::default() };
                let app = Application::configure().for_testing(directory.path())
                    .with_env("DB_CONNECTION", "sqlite")
                    .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", directory.path().join("app.sqlite").display()))
                    .with_config({ let config = config.clone(); move |sections, _| { sections.set(config); } })
                    .with_migrations(migrations()).create();
                app.command("migrate --no-interaction").await.assert_successful();
                app.scope(async || {
                    let registrar = Registrar::<Role>::new(config)?;
                    let account = create!(Account { email: "teams@example.test", password: "correct-password" }).await?;
                    let role = registrar.create_role("writer", "web", Some("alpha")).await?;
                    let global = registrar.create_role("global", "web", None).await?;
                    let edit = registrar.create_permission("edit", "web").await?;
                    registrar.role(&role).await?.give_permission_to(edit.identifier()).await?;
                    let user = registrar.user(spatie_permission::Subject::for_model(&account, "web").for_team("alpha"))?;
                    user.assign_role(role.identifier()).await?;
                    user.assign_role(global.identifier()).await?;
                    user.give_permission_to(edit.identifier()).await?;
                    assert!(user.has_permission_to("edit").await?);
                    assert!(!user.for_team("beta")?.has_role("global").await?);
                    assert!(registrar.create_role("global", "web", None).await.is_err());
                    let scope = Scope { guard: "web", team: Some("alpha") };
                    let loaded = registrar.models_with_relations(&scope, Account::query()).await?;
                    assert_eq!(loaded[0].roles.len(), 2);
                    assert_eq!(loaded[0].permissions[0].key, edit.key);
                    assert_eq!(registrar.role(&role).await?.models(Account::META.morph, Some("alpha")).await?[0].id, account.id.to_string());
                    let api = registrar.create_role("api writer", "api", Some("alpha")).await?;
                    registrar.user(spatie_permission::Subject::for_model(&account, "api").for_team("alpha"))?.assign_role(api.identifier()).await?;
                    user.sync_roles([global.identifier()]).await?;
                    assert!(registrar.user(spatie_permission::Subject::for_model(&account, "api").for_team("alpha"))?.has_role("api writer").await?);
                    assert!(!user.has_role("writer").await?);
                    Ok(())
                }).await
            }

            #[laravel::test]
            async fn native_custom_models_keys_commands_scopes_and_authenticated_requests() -> laravel::Result<()> {
                let directory = tempfile::tempdir()?;
                let app = Application::configure().for_testing(directory.path())
                    .with_env("DB_CONNECTION", "sqlite")
                    .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", directory.path().join("app.sqlite").display()))
                    .with_providers(|providers| { providers.add(spatie_permission::service_provider::<Account, Role>()); })
                    .with_migrations(migrations())
                    .with_auth(|auth, _| { auth.session::<model::Users<Account>>(); })
                    .with_routing(|routing, _| { routing.web(|route| {
                        route.post("/login", login);
                        route.get("/protected", || async { "Allowed" }).middleware(Authenticate).middleware(
                            PermissionMiddleware::<Account, Role>::new(Registrar::default(), MiddlewareKind::Permission, ["edit"])
                        );
                    }); }).create();
                app.command("migrate --no-interaction").await.assert_successful();
                let id = app.scope(async || {
                    Ok::<_, laravel::Error>(create!(Account { email: "custom@example.test", password: "correct-password" }).await?.id)
                }).await?;
                let session = app.post("/login").json(serde_json::json!({"email":"custom@example.test", "password":"correct-password"})).await;
                session.assert_ok();
                app.get("/protected").with_cookies_from(&session).await.assert_forbidden();
                app.command("permission:create-role writer web edit").await.assert_successful();
                app.command(&format!("permission:assign-role writer {id}")).await.assert_successful();
                app.command("permission:show").await.assert_successful().assert_output_contains("writer").assert_output_contains("edit");
                app.get("/protected").with_cookies_from(&session).await.assert_ok();
                app.scope(async || {
                    let registrar = Registrar::<Role>::default();
                    let role = registrar.find_role("writer", "web", None).await?;
                    let edit = registrar.find_permission("edit", "web").await?;
                    assert_eq!(role.label, "Custom role");
                    assert_eq!(edit.roles().query().get().await?[0].key, role.key);
                    assert_eq!(registrar.find_permission(Identifier::Id(edit.key), "web").await?.title, "edit");
                    let scope = Scope { guard: "web", team: None };
                    let accounts = registrar.query_permission(&scope, &["edit".into()], false, Account::query()).await?.get().await?;
                    assert_eq!(accounts.iter().map(|account| account.id).collect::<Vec<_>>(), [id]);
                    let loaded = registrar.models_with_relations(&scope, Account::query()).await?;
                    assert_eq!(loaded[0].roles[0].key, role.key);
                    assert!(loaded[0].permissions.is_empty());
                    let disabled = create!(Permission { title: "disabled", namespace: "web", enabled: false }).await?;
                    role.permissions().attach(&disabled).await?;
                    registrar.role(&role).await?.give_permission_to(edit.identifier()).await?;
                    assert_eq!(role.permissions().query().get().await?.len(), 2);
                    let account = Account::query().find_or_fail(id).await?;
                    assert!(!registrar.for_model(&account)?.check_permission_to("disabled").await?);
                    assert_eq!(registrar.for_model(&account)?.get_all_permissions().await?.len(), 1);
                    let wildcard = Registrar::<Role>::new(spatie_permission::PermissionConfig {
                        enable_wildcard_permission: true,
                        ..Default::default()
                    })?;
                    assert!(wildcard.role(&role).await?.has_permission_to("edit").await?);
                    assert!(!wildcard.role(&role).await?.has_permission_to("disabled").await?);
                    registrar.role(&role).await?.sync_permissions(Vec::<Identifier<Key>>::new()).await?;
                    Ok::<_, laravel::Error>(())
                }).await?;
                app.get("/protected").with_cookies_from(&session).await.assert_forbidden();
                app.scope(async || {
                    let registrar = Registrar::<Role>::default();
                    let account = Account::query().find_or_fail(id).await?;
                    let edit = registrar.find_permission("edit", "web").await?;
                    let assignments = registrar.permission(&edit).await?;
                    assignments.assign_to_model_ids([id], Account::META.morph, None).await?;
                    assert_eq!(assignments.models(Account::META.morph, None).await?[0].id, id.to_string());
                    assert!(registrar.for_model(&account)?.has_direct_permission(edit.identifier()).await?);
                    registrar.delete_permission(&edit).await?;
                    assert!(!registrar.for_model(&account)?.check_permission_to("edit").await?);
                    app.assert_database_empty($model_permissions).await;
                    account.delete().await?;
                    app.assert_database_empty($model_roles).await;
                    Ok::<_, laravel::Error>(())
                }).await
            }
        }
    };
}

custom_models!(
    uuid_models,
    laravel::str::Uuid,
    "uuid_roles",
    "uuid_permissions",
    "uuid_role_permissions",
    "uuid_model_roles",
    "uuid_model_permissions",
    "uuid_accounts"
);
custom_models!(
    ulid_models,
    laravel::str::Ulid,
    "ulid_roles",
    "ulid_permissions",
    "ulid_role_permissions",
    "ulid_model_roles",
    "ulid_model_permissions",
    "ulid_accounts"
);
