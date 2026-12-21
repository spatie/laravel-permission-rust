# Changelog

## 0.1.8 - 2026-12-21

- Match assigned global roles by name even when a team-specific role shares the name, including any/all checks and role middleware. Thanks to Keith Gulbro (@keithgulbro).
- Preserve single-role scope resolution and reject a single-role exact check when both namesakes are assigned.

## 0.1.7 - Unreleased

- Require Package Tools >=0.1.10, <1.0 and use `PermissionConfig` as the package identity to keep nested package providers distinct. The public return type remains `impl ServiceProvider`.
- Retain Laravel Rust >=0.3.0, <1.0 support and test 0.3, 0.4 and the latest release with the new Package Tools API.

## 0.1.6 - 2026-12-16

- Keep bulk role and permission assignment transactions off the caller's stack on Laravel Rust 0.4. Thanks to Mohamed Elkmeshi (@MElkmeshi).
- Test Laravel Rust 0.4 explicitly alongside 0.3 and the latest release.

## 0.1.5

- Support Laravel Rust 0.3's concrete transaction and safe SQL types. Thanks to Mohamed Elkmeshi (@MElkmeshi) for the migration.
- Require Laravel Rust 0.3 and package-tools 0.1.8 for native migrations.
- Refresh locked dependencies to remove yanked versions.

## 0.1.4

- Add `PhpPermissionCache::prefix` (`PERMISSION_PHP_CACHE_PREFIX`) to forget PHP's permission cache when PHP's cache prefix differs from Rust's `CACHE_PREFIX`. Database stores are supported, and Redis stores with the new `redis` feature.

## 0.1.3

- Add `PermissionTo`/`permission_to`, a Laravel ability for `can` and `authorize` backed by permissions, and `User::can`.
- Add `Registrar::before`, a callback that runs before abilities and permission middleware, like PHP's `Gate::before`.
- Add an opt-in `PhpPermissionCache` (`PERMISSION_PHP_CACHE_STORE`) to forget PHP's `spatie.permission.cache` after Rust role and permission changes commit.
- Add `User::has_role_in_any_guard`, matching PHP's `hasRole($name)` without a guard.
- Add a `HasRoles` extension trait for role and permission helpers on authenticatable models, using the application's `PermissionRegistrar`.
- Accept permission names and IDs in `Role::give_permission_to` and `Role::revoke_permission_to`, as `RoleAssignments` does.
- Preserve role helper calls with borrowed permission collections (`&&Permission`).

## 0.1.2

- Read and write PHP laravel-permission's schema, including guardless pivots, optional team columns and NULL global roles. Existing PHP tables can be shared without conversion.
- Preserve guard, team and morph boundaries during assignments, sync, scopes and bulk operations. Use typed account/team keys with overridable native models.
- Add `TeamRole` for teams-enabled installations. The default `Role` has no team field. Custom `RoleModel` implementations now specify account/team key types and optional team metadata.
- Verify PHP-to-Rust and Rust-to-PHP grants and revocations using the real PHP package against both migrations, with and without teams. Run the round trips in Linux CI.
- Document shared-database setup, separate cache formats and the breaking schema/API upgrade from Rust 0.1.0/0.1.1.

## 0.1.1

- Leave database drivers, Inertia and MiniJinja to the consuming application. Applications upgrading from 0.1.0 must explicitly enable their Laravel database driver and any UI features they use, despite the patch version.
- Check driver-neutral, PostgreSQL-only and MySQL-only consuming applications in CI, without test-only SQLite leaking into their dependency graphs.
- Link Cargo documentation to the guides on spatie.be.

## Unreleased

- Document the public API and enforce documentation, `Debug` and selected pedantic ownership lints.
- Replace `Error::Invalid(String)` with `EmptyField`, `ExpectedRole`, `ExpectedPermission`,
  `TeamDoesNotMatch` and `UserDoesNotExist`. Domain errors remain downcastable from Laravel errors.
- Use explicit internal assignment modes and group role convenience operations with role assignments.
- Execute database examples in README/guides and discover guide doctests recursively.
- Avoid repeated membership queries and identifier clones during exact-role checks.
- Keep nested role-sync futures off limited caller stacks.
- Update the package-tools dependency to its polished revision.
- Rename the Cargo package to `spatie-laravel-permission`, keeping the `spatie_permission` import.
- Add a package-tools service provider, environment-backed config, named cache stores and
  application overrides.
- Add role permission checks, direct-permission predicates, custom wildcard interpretation,
  team queries and bulk direct-permission assignments.
- Make pivot column names configurable through model traits and emit typed attachment/detachment
  events from user and role helpers after commit.
- Return false for unknown roles and keep configured registrar options in role convenience methods.
- Clean account grants through native deletion events, including all teams and transaction rollback.
- Replace the bundled framework stand-in with `laravel-rust` 0.1.0. Requires Rust 1.99+.
- Use real async models, many-to-many relations, migrations, application transactions,
  session authentication, typed policies and route middleware.
- Replace stand-in tests with file-backed SQLite and authenticated HTTP integration tests.
- Register native console commands and provide composable model query scopes and bulk assignment.
- Support application-owned models with integer, UUID, ULID or string keys and native relations.

## 0.1.0

Initial private implementation with roles, permissions, guards, teams, wildcard permissions,
caching, middleware and commands.
