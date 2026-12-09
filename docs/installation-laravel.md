---
title: Install and connect the application
weight: 2
---

# Install and connect the application

Install version 0.1.5 from crates.io.
Rust 1.99+ is required by the framework.

```toml
[dependencies]
spatie-laravel-permission = "0.1.5"
laravel = { package = "laravel-rust", version = ">=0.3.0, <1.0", default-features = false, features = ["database-sqlite"] }
```

The package enables only Laravel's backend-neutral `database` feature. Select
`database-sqlite`, `database-mysql` or `database-postgres` on your application's Laravel
dependency. Enable `inertia` or `minijinja` there only when your application needs them.
When upgrading from 0.1.0 to 0.1.1, explicitly select your database driver and any UI features you
previously received transitively. Authentication and model customization are unchanged.
This patch release changes default features; review these selections before updating.

Your account model must implement Laravel's `Model` and `Authenticatable`. Use the framework
derive and real provider. This is the same setup the integration tests use:

```rust
use laravel::{Application, auth::{Authenticatable, RememberToken}, hash::PasswordHash, model::{self, model}};
use spatie_permission::{PermissionConfig, Role, service_provider};

#[model(table = "accounts")]
#[derive(Authenticatable)]
pub struct Account {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
}

# let directory = tempfile::tempdir().unwrap();
let app = Application::configure()
#     .for_testing(directory.path())
    .with_providers(|providers| { providers.add(service_provider::<Account, Role>()); })
    .with_auth(|auth, _| { auth.session::<model::Users<Account>>(); })
    .create();
# assert!(!app.config().section::<PermissionConfig>().teams);
```

Create your `accounts` table in its own registered migration, with an ID, unique email,
password and remember token. Configure the SQLite connection with `DB_CONNECTION=sqlite` and
`DATABASE_URL=sqlite://app.sqlite?mode=rwc`. Real web routes need `APP_KEY` for encrypted cookies.
The framework's `.for_testing(...)` generates a test key; it is not a production key.

The package does not own the application or open a parallel database connection. Every query
uses Laravel's current application context and its ambient transaction. Outside HTTP, use
`app.scope(async || { ... })`. Register the permission migration once; it is not run by the
registrar's constructor.

In a new application, register a migration file in your application's migrations directory:

```rust,no_run
pub async fn up(tx: &mut laravel::db::Transaction<'_>) -> laravel::Result<()> {
    spatie_permission::migrate(tx).await
}
```

Include that directory with Laravel's `db::migrations!` and `.with_migrations(...)`, then run
`migrate`. `migrate` selects the teams-enabled schema from `PermissionConfig`. Use
`migrate_for::<AppRole>` for application-owned models instead.

## Using an existing PHP database

Do not run the create-tables migration again. Reuse PHP's roles, permissions and three pivot
tables. Configure the same guards, table names, ID types and account morph name/map as PHP.
The model traits support the same table/column customization; see [custom models](models-and-ids.md).

With PHP teams disabled, use `service_provider::<Account, Role>()` and `PermissionRegistrar`.
With teams enabled, set `PermissionConfig::teams = true` and use `TeamRole` in the provider,
`Registrar<TeamRole>` and middleware. Both packages use NULL for global roles and a required
team ID on assignment pivots. There is no `guard_name` on pivots. Rust does not translate model
class names automatically or read PHP's serialized permission cache. See [teams](basic-usage.md#teams)
and [cache](cache-and-events.md) before running mixed PHP/Rust workers.

## Upgrading from Rust 0.1.4

Version 0.1.5 requires Laravel Rust 0.3 and package-tools 0.1.8. Replace `AnyTransaction` with `laravel::db::Transaction` in migration wrappers. Programmatic connections use Laravel's `config::database` options rather than SQLx options. Permission checks and the stored schema are unchanged.

## Upgrading from Rust 0.1.0 or 0.1.1

This patch intentionally replaces the old Rust-only schema and changes `RoleModel`.
Existing PHP installations already have the target schema and need no conversion.
For a database created by the old Rust migration, back it up and stop grant writes while an
application migration makes these changes, preserving grant IDs and pivot rows:

- Remove pivot `guard_name` columns and their old unique indexes. Guards now come from the
  referenced role/permission. Verify that old pivot guards agree with those rows first.
- With teams disabled, remove `team_id` from roles and both model pivots. Before collapsing
  identities, resolve any duplicates left by old guard/team columns. Add the PHP composite
  primary keys and the unique role `(name, guard_name)` index.
- With teams enabled, convert empty role team IDs to NULL and use nullable integer team IDs
  for the built-in `TeamRole`. Keep pivot team IDs non-null; explicitly assign any old empty
  pivot team IDs to a real team. Retain distinct assignments per team and use PHP's composite
  primary keys including that team. Keep custom string/UUID teams via a custom model instead.
- Use integer `model_id` for the built-in models, or select a custom `RoleModel::ModelKey`
  matching your account IDs. Add nullable `created_at`/`updated_at` columns to roles and
  permissions when using the built-in models. Keep their foreign keys and cascade deletes.

Use a database-specific alter/rebuild migration, not the fresh-create helper. The target schema
is in [schema.rs](https://github.com/spatie/laravel-permission-rust/blob/main/src/schema.rs).
Update custom `RoleModel` implementations with `ModelKey`, `TeamKey`, optional `TEAM`,
`team_id()` and the optional team factory argument. See the [model example](models-and-ids.md).

The default models use integer role and permission keys. For application-owned models, UUIDs,
ULIDs, custom columns or timestamps, see [custom models and IDs](models-and-ids.md). Use the same
model selection for the registrar, migration, commands and middleware.

## Configuration

The provider reads `PermissionConfig` through Laravel's `Env` parser. Invalid booleans or
durations fail application startup. Application `.with_config` callbacks run after provider
defaults; application `.with_services` bindings may replace `Registrar<Role>` entirely.

- `PERMISSION_GUARD`: default namespace, `web`.
- `PERMISSION_TEAMS`: enable team contexts, `false`.
- `PERMISSION_WILDCARD`: enable wildcard checks, `false`.
- `PERMISSION_EVENTS`: dispatch assignment events, `false`.
- `PERMISSION_DISPLAY_PERMISSION` and `PERMISSION_DISPLAY_ROLE`: include required names in
  middleware denials, both `false` to avoid disclosing application abilities.
- `PERMISSION_CACHE_KEY`: permission-name catalog key, `spatie.permission.names`.
- `PERMISSION_CACHE_SECONDS`: catalog TTL in seconds, `86400`.
- `PERMISSION_CACHE_STORE`: named Laravel cache store, unset or `default` uses the application default.
- `PERMISSION_PHP_CACHE_STORE`: forget PHP's permission cache in this store after grant changes, unset
  to disable. `PERMISSION_PHP_CACHE_KEY`: PHP's cache key, `spatie.permission.cache`.
  `PERMISSION_PHP_CACHE_PREFIX`: PHP's full key prefix, unset to use Rust's `CACHE_PREFIX`. See [cache](cache-and-events.md).

Select models with provider generics and native model traits, not runtime class-name strings.
Set `PermissionConfig::wildcard` to an `Arc<dyn Wildcard>` for custom interpretation.
The provider does not create a user model, register authentication, run migrations or install
middleware implicitly. Use one selected registrar type consistently throughout the application.
