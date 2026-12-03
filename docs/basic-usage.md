---
title: Roles and permissions
weight: 3
---

# Roles and permissions

The example below uses teams. For a teams-disabled application, use `PermissionRegistrar`
instead of `Registrar<TeamRole>`, leave `teams` false and omit the team arguments.

```rust
use spatie_permission::{Identifier, PermissionConfig, Registrar, Subject, TeamRole};

# fn main() -> laravel::Result<()> {
# tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
# let directory = tempfile::tempdir()?;
# let app = laravel::Application::configure().for_testing(directory.path())
#     .with_env("DB_CONNECTION", "sqlite")
#     .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", directory.path().join("app.sqlite").display()))
#     .with_config(|sections, _| { sections.set(PermissionConfig { teams: true, ..Default::default() }); })
#     .create();
# app.scope(async || {
# laravel::db::transaction(async |tx| spatie_permission::migrate(tx).await).await?;
let registrar = Registrar::<TeamRole>::new(PermissionConfig { teams: true, ..Default::default() })?;
let edit = registrar.create_permission("edit articles", "web").await?;
let writer = registrar.create_role("writer", "web", Some("17")).await?;
registrar.role(&writer).await?.give_permission_to(&edit).await?;

let user = registrar.user(Subject::new("account", 42, "web").for_team(17))?;
user.assign_role(&writer).await?;
user.give_permission_to(&edit).await?;
assert!(user.has_role("writer").await?);
assert!(user.has_permission_to(&edit).await?);
assert!(user.has_all_permissions(["edit articles"]).await?);
assert_eq!(user.get_all_permissions().await?.len(), 1);

user.revoke_permission_to(&edit).await?;
assert!(user.has_permission_to(&edit).await?); // Still inherited from writer.
registrar.role(&writer).await?.revoke_permission_to(&edit).await?;
assert!(!user.has_permission_to(&edit).await?);
user.sync_roles(Vec::<Identifier>::new()).await?;
# Ok::<_, laravel::Error>(())
# }).await
# })
# }
```

- Role/Permission arguments are reloaded. Integers are IDs; strings, including `"123"`, are names.
- An unknown permission errors in `has_permission_to`; `check_permission_to` returns false only
  for that missing-permission case. It does not swallow database errors.
- Sync resolves every input before changing assignments and runs in a native transaction/savepoint.
- Empty any-checks return false, empty all-checks return true, and exact-role checks compare
  distinct role identities without depending on input order.

Unknown role names return false from role predicates. Assignment still requires an existing role.
`get_permission_names`, `has_any_direct_permission` and `has_all_direct_permissions` inspect direct
grants only; they never include inherited permissions. `registrar.role(&writer).await?` also has
`has_permission_to`, `has_any_permission` and `has_all_permissions`, including wildcard checks.
Convenience methods on the supplied `Role` resolve the application's configured registrar;
use `registrar.role` when working with an explicit registrar or custom model set.

Guards partition permissions and roles. `guard_name` is not a session-guard selector. Subject
guard and persisted model guard must agree. The guard comes from the role or permission row,
never from a pivot column. Syncing a subject's grants preserves other guards' assignments.

## Teams

Enable `PermissionConfig::teams` before migrating or using `for_team`. Install
`service_provider::<Account, TeamRole>()`, resolve `Registrar<TeamRole>` and use
`PermissionMiddleware<Account, TeamRole>` consistently. The teams-disabled `Role` model has no
team field because PHP does not create that column when teams are off.

`create_role(name, guard, None)` creates a global role with a NULL `team_id`.
Team-specific roles are visible only in their team, and assignments of global roles are still
scoped to the user's current team. Select a non-empty team before assigning roles or direct
permissions, including global roles; PHP's team pivot key is non-nullable. When both share a
name, lookup prefers the team-specific role. An explicit empty team ID is invalid.
The application must validate team membership before constructing the context.
Switch contexts with `user.for_team(29)?`. Queries read current rows, so there is no Rust
relation cache to clear. Team and morph filters also apply to sync, bulk operations and user scopes.

## Wildcard permissions

Set `enable_wildcard_permission: true` to use grants such as `articles.*.create,edit`. They match
`articles.17.edit` but not `articles.17.delete`. Prefix grants imply descendants. Requested names
need not have a separate row in wildcard mode. Empty dot/comma parts are invalid.
Custom interpreters implement `Wildcard` and are selected with `PermissionConfig::wildcard`.

Use native model relations for inverse role-permission queries and eager loading, for example
`writer.permissions().query().get().await?` or `permission.roles().query().get().await?`. Native
relation writes are lower-level operations; use the package helpers when guard validation is
needed. Application transactions can combine account changes and package calls using
`laravel::db::transaction(async |_| { ... })`.
