# Associate users with roles and permissions

Manage roles and permissions in your database. Assign permissions directly or through roles, with guard namespaces, team scopes, middleware and policies.

```rust
use spatie_permission::{PermissionRegistrar, Subject};

# fn main() -> laravel::Result<()> {
# tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
# let directory = tempfile::tempdir()?;
# let app = laravel::Application::configure().for_testing(directory.path())
#     .with_env("DB_CONNECTION", "sqlite")
#     .with_env("DATABASE_URL", format!("sqlite://{}?mode=rwc", directory.path().join("app.sqlite").display()))
#     .with_services(|services| { services.instance(PermissionRegistrar::default()); })
#     .create();
# app.scope(async || {
# laravel::db::transaction(async |tx| spatie_permission::migrate(tx).await).await?;
let registrar = laravel::resolve::<PermissionRegistrar>().await?;
let writer = registrar.create_role("writer", "web", None).await?;
let edit = registrar.create_permission("edit articles", "web").await?;
writer.give_permission_to(&edit).await?;

let user = registrar.user(Subject::new("account", 42, "web"))?;
user.assign_role(&writer).await?;
assert!(user.has_permission_to("edit articles").await?);
# Ok::<_, laravel::Error>(())
# }).await
# })
# }
```

In a request, derive the subject from your authenticated model. A `Subject` does not authenticate a user.

## Support us

[<img src="https://spatie.be/github-ad-image/laravel-permission-rust.jpg" width="419px" />](https://spatie.be/github-ad-click/laravel-permission-rust)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Documentation

All documentation is available [on our documentation site](https://spatie.be/docs/laravel-permission-rust/v1/introduction).

You can install the package with Cargo:

```sh
cargo add spatie-laravel-permission
```

## Sharing a database with PHP

The tables match [spatie/laravel-permission](https://github.com/spatie/laravel-permission)'s PHP
schema. Rust reads PHP grants and PHP reads Rust grants, including guard namespaces and teams.
Existing PHP tables do not need to be recreated. Match the account's stored morph name and ID,
table/column overrides, guards and teams configuration on both sides.

With teams disabled, use `Role` and `PermissionRegistrar`. With teams enabled, use `TeamRole`
and `Registrar<TeamRole>` throughout the provider, middleware and commands. Global roles have
a NULL team ID; each user assignment belongs to the selected team. See
[installation](docs/installation-laravel.md), [teams](docs/basic-usage.md#teams) and
[custom models](docs/models-and-ids.md).

Keep the PHP and Rust cache keys separate. Rust reads authorization from the database, but
PHP workers must reset PHP's permission cache and loaded relations after external changes.
Apps upgrading from Rust 0.1.0/0.1.1 need the [schema upgrade steps](docs/installation-laravel.md#upgrading-from-rust-010-or-011).

## Testing

```sh
cargo test --locked --all-targets --all-features
cargo test --locked --doc --all-features
```

The [interoperability tests](docs/testing.md#php-interoperability) also run the real PHP
package against the same database, in both directions and with both schema creators.

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details.

## Security vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](https://github.com/spatie/laravel-permission-rust/graphs/contributors)

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
