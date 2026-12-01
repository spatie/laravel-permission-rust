---
title: Install and connect the application
weight: 2
---

# Install and connect the application

Use the Git dependency and migration in the [README](https://github.com/spatie/laravel-permission-rust/blob/main/README.md).
Rust 1.99+ is required by the framework. The crate is not published to crates.io.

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
    .with_config(|config, _| {
        let mut permissions = config.section::<PermissionConfig>().clone();
        permissions.teams = true;
        config.set(permissions);
    })
    .with_auth(|auth, _| { auth.session::<model::Users<Account>>(); })
    .create();
# assert!(app.config().section::<PermissionConfig>().teams);
```

Create your `accounts` table in its own registered migration, with an ID, unique email,
password and remember token. Configure the SQLite connection with `DB_CONNECTION=sqlite` and
`DATABASE_URL=sqlite://app.sqlite?mode=rwc`. Real web routes need `APP_KEY` for encrypted cookies.
The framework's `.for_testing(...)` generates a test key; it is not a production key.

The package does not own the application or open a parallel database connection. Every query
uses Laravel's current application context and its ambient transaction. Outside HTTP, use
`app.scope(async || { ... })`. Register the permission migration once; it is not run by the
registrar's constructor.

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

Select models with provider generics and native model traits, not runtime class-name strings.
Set `PermissionConfig::wildcard` to an `Arc<dyn Wildcard>` for custom interpretation.
The provider does not create a user model, register authentication, run migrations or install
middleware implicitly. Use one selected registrar type consistently throughout the application.
