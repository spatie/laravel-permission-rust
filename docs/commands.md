---
title: Console commands
weight: 6
---

# Console commands

Install `service_provider::<Account, Role>()`, as shown in
[installation](installation-laravel.md). It registers all five commands and the registrar.
`Account` is your real authenticatable model. The
assignment command looks it up in its native model table before writing a grant.

Run commands through your Laravel application's executable:

```sh
cargo run -- permission:create-permission "edit articles" web
cargo run -- permission:create-role writer web "edit articles|publish articles"
cargo run -- permission:assign-role writer 42 web
cargo run -- permission:show web
cargo run -- permission:cache-reset
```

Omit the guard argument to use `PermissionConfig::default_guard`. Create commands are
idempotent. `permission:create-role` creates missing pipe-separated permissions and attaches
them through the role's native relation. The role and permission writes share one database
transaction. Invalid input rolls them all back.

`permission:create-role` and `permission:assign-role` accept `--team-id=17` when teams are
enabled. An assignment is scoped to that team; creating a team role does not assign it globally.
The account model is selected at registration, not by a caller-supplied morph name. Missing
accounts fail without creating a role or assignment.

`permission:show [GUARD]` prints a native console table with guard, team, role and permission
columns. It includes roles without permissions and permissions without roles. Omitting the
guard lists all namespaces. `permission:cache-reset` clears the administrative permission-name
catalog; authorization checks always read live grants.

All commands use Laravel's command runner, argument validation, help and exit codes. Use
`permission:create-role --help`, for example, to inspect its arguments. For application-owned
role models, install `service_provider::<Account, AppRole>()`. For manual registration,
`register_commands::<Account, AppRole>` remains available; bind the matching `Registrar<AppRole>`.

Enable teams in configuration before migrating a new application. The package migration
already includes team columns; no separate team-upgrade command is needed.
