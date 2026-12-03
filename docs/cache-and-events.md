---
title: Cache and events
weight: 8
---

# Cache and events

Authorization queries the real database on each check. Native ORM revocation or rename takes
effect on the next check, even if a registrar or session has been kept alive. There are no
cached user authorization decisions.

`cached_permission_names(guard).await?` is an administrative listing stored in Laravel's selected
cache store. Configure `cache_store`, `cache_key` and `cache_expiration` on `PermissionConfig`.
`None` or `Some("default")` uses Laravel's default store; a name selects `cache::store(name)`.
An unknown store errors rather than silently falling back. The cache key must
be unique per database/application when the store is shared. Creating/deleting a permission
through the registrar resets the listing after the surrounding transaction commits. Direct
ORM/SQL edits require `forget_cached_permissions().await?` or waiting for TTL. Inside a transaction,
the listing can remain stale until commit. Cache misses are stored only after commit, so rolled-back
names cannot populate the shared cache. Do not use that listing to make authorization decisions.
Cache backend errors propagate. A post-commit reset failure does not undo committed database writes.

When PHP and Rust share a database/cache store, keep Rust's `spatie.permission.names` distinct
from PHP's `spatie.permission.cache`. They contain different payload formats. A Rust write
does not invalidate PHP's cache or loaded Eloquent relations. Reset PHP's permission cache
(`php artisan permission:cache-reset`) and clear/reload its loaded role/permission relations
after external grant changes, especially in long-running workers. Rust authorization itself
reads current database rows and does not depend on this catalog.

Set `events_enabled: true` to dispatch events through Laravel's real event dispatcher:

- `RoleAttached` and `RoleDetached` for user role changes.
- `PermissionAttached` and `PermissionDetached` for direct user grants and role permissions.
- `AssignmentChanged` for a combined delta, retaining the existing API.

The four specific events contain `subject` and typed `ids`. For a role's permission changes,
the subject uses the selected role model's morph alias and key. Generic event keys follow the
selected model, including UUIDs and ULIDs.

Register a typed listener with `.with_events(|events, _| { events.listen(listener); })`.
`AssignmentChanged` contains `subject`, `relation` (`role_id` or `permission_id`), `attached` and `detached`. Repeating
an assignment emits no change. Native transaction rollback discards listeners; successful outer
commit runs them. Listener failures after commit do not roll back the grant.

These events cover package user, role-permission and bulk assignment helpers. Direct SQL,
native relation attach/detach and cascade deletes do not emit them. Model creation/update/deletion use
Laravel's native ORM lifecycle events.

The provider registers an at-dispatch listener for native `Deleted<Account>` events. It removes
the selected account model's assignments before dispatch returns, inside the deletion transaction.
For other subject types, query deletes, or muted model events, call
`registrar.delete_model_assignments(morph, key).await?` in the same transaction or native model hook.
Polymorphic pivots cannot reference every application table with a database foreign key.
Role/Permission deletion cascades through real foreign keys.
