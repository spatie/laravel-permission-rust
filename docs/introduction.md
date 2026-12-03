---
title: Introduction
weight: 1
---

# Introduction

This package stores roles and permissions using Laravel's native models and database,
with the same schema as PHP's spatie/laravel-permission. PHP and Rust can share grant rows.
A permission names an ability such as `edit articles`. A role groups permissions so you can
assign them together. Users can also receive permissions directly.

Start with [installation](installation-laravel.md), then [assign and check permissions](basic-usage.md).
The [authorization guide](authorization.md) connects these checks to authenticated routes and
typed policies. [Console commands](commands.md), [user queries and bulk assignment](querying-users.md),
and [custom models and IDs](models-and-ids.md) cover administrative and application-specific usage.

Authorization reads persisted grants on each check. See [cache and events](cache-and-events.md)
for transaction behavior and [integration tests](testing.md) for the tested database and HTTP setup.

The package uses `laravel-rust` >=0.1.0, <1.0 and Rust 1.99+. Install
[`spatie-laravel-permission` 0.1.2 from crates.io](https://crates.io/crates/spatie-laravel-permission).
Only SQLite is currently tested.
