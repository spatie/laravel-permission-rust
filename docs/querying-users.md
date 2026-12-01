---
title: Querying users and bulk assignment
weight: 5
---

# Querying users and bulk assignment

Scopes accept a real Laravel `Builder<Account>` and return a builder. Existing filters,
ordering, limits and pagination stay on that builder. Morph identity comes from the account
model's metadata, while the scope supplies the guard and team.

```rust
use laravel::model::model;
use spatie_permission::{PermissionRegistrar, Scope, Subject};
# #[model(table = "accounts")] pub struct Account { pub id: i64, pub email: String }

# fn main() -> laravel::Result<()> {
# tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
# let directory = tempfile::tempdir()?;
# let app = laravel::Application::configure().for_testing(directory.path())
#     .with_env("DB_CONNECTION", "sqlite")
#     .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", directory.path().join("app.sqlite").display()))
#     .create();
# app.scope(async || {
# laravel::db::transaction(async |tx| {
#     spatie_permission::migrate(tx).await?;
#     tx.schema().create("accounts", |table| { table.id(); table.string("email"); }).await
# }).await?;
let registrar = PermissionRegistrar::default();
let scope = Scope { guard: "web", team: None };
# let account = laravel::model::create!(Account { email: "writer@example.test" }).await?;
# let writer = registrar.create_role("writer", "web", None).await?;
# let edit = registrar.create_permission("edit articles", "web").await?;
# registrar.role(&writer).await?.give_permission_to(&edit).await?;
# registrar.user(Subject::new("account", account.id, "web"))?.assign_role(&writer).await?;

let writers = registrar.query_role(
    &scope, &["writer".into()], false, Account::query(),
).await?.order_by(Account::email).limit(20).get().await?;
# assert_eq!(writers.len(), 1);
# assert_eq!(writers[0].id, account.id);

let editors = registrar.query_permission(
    &scope, &["edit articles".into()], false, Account::query(),
).await?.filter(Account::email.ends_with("@example.test")).get().await?;
# assert_eq!(editors.len(), 1);
# assert_eq!(editors[0].id, account.id);

let without_roles = registrar.query_without_roles(&scope, Account::query())?.get().await?;
let loaded = registrar.models_with_relations(&scope, Account::query()).await?;
# assert!(without_roles.is_empty());
# assert_eq!(loaded[0].roles[0].id, writer.id);
# Ok::<_, laravel::Error>(())
# }).await
# })
# }
```

Bulk assignments accept model IDs without loading each account:

```rust
use spatie_permission::{PermissionRegistrar, Subject};

# fn main() -> laravel::Result<()> {
# tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
# let directory = tempfile::tempdir()?;
# let app = laravel::Application::configure().for_testing(directory.path())
#     .with_env("DB_CONNECTION", "sqlite")
#     .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", directory.path().join("app.sqlite").display()))
#     .create();
# app.scope(async || {
# laravel::db::transaction(async |tx| spatie_permission::migrate(tx).await).await?;
# let registrar = PermissionRegistrar::default();
# registrar.create_role("writer", "web", None).await?;
let writer = registrar.find_role("writer", "web", None).await?;
let assignments = registrar.role(&writer).await?;
assignments.assign_to_model_ids([42, 81], "account", None).await?;
let desired = Subject::new("account", 81, "web");
assignments.sync_models(std::slice::from_ref(&desired), None).await?;
assert_eq!(assignments.models("account", None).await?.len(), 1);
assignments.remove_from_models(&[desired]).await?;
# Ok::<_, laravel::Error>(())
# }).await
# })
# }
```

`query_role` and `query_permission` match any supplied role or permission. Set `without` to
`true` to exclude those matches. An empty input matches nobody, or everybody when excluding.
Unknown names return an error. Permission scopes include both direct and role-inherited grants;
they match persisted permission identities, not arbitrary wildcard ability strings.

`models_with_relations` batch loads roles and direct permissions for the selected models.
It returns each model with `roles` and `permissions` lists, using five queries regardless of
the number of selected users. Role and permission model query filters still apply. Native
role-permission relations remain available for further eager loading.

Bulk assignment methods accept trusted `Subject` values or explicit model IDs and a morph
alias. These are administrative APIs; they do not authenticate an ID or check user existence.
For interactive command-line assignment, use the [console command](commands.md), which loads
the configured account model. Never pass unchecked HTTP input into bulk assignment.

`assign_to_models`, `remove_from_models` and `sync_models` run in real transactions and emit
the same optional assignment events as individual user helpers. `sync_models(subjects, team)`
replaces this role's users across morph types in the selected team only. Every desired subject
must have that team and the role's guard. Other roles and teams are untouched; an empty list
clears only the selected team. Validation or database failures roll back the entire operation.

Direct permissions have the same bulk API through `registrar.permission(&permission).await?`:
`assign_to_model_ids`, `assign_to_models`, `remove_from_models`, `sync_models` and `models`.
Sync replaces only that permission's direct assignments in the selected team. Inherited grants
and other permissions are untouched.

## Querying teams

With teams enabled, `registrar.query_team("web", [17, 29], false, Account::query())?` finds
accounts with any role in either team. Set `without` to `true` to exclude them. Multiple roles
in a team do not duplicate accounts; direct permissions alone do not imply team membership.

For a user's team records, pass your own native team-model builder to `user.teams(Team::query())?`
and call `.get().await?`. Package code uses the model's real key; your builder retains filters,
ordering and scopes. There is no package-owned default team model.
