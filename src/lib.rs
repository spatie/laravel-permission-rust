//! Roles and permissions backed by Laravel's models, database, cache, and authentication.
//!
//! All database operations run in the current Laravel application context. See the README
//! for migration registration and authenticated route middleware.
//!
//! Package errors retain their type inside [`laravel::Error`]. Database, cache and listener
//! failures propagate unchanged; after-commit failures cannot undo committed grants.
//!
//! ```
//! use spatie_permission::{Error, PermissionConfig, PermissionRegistrar};
//!
//! let error = PermissionRegistrar::new(PermissionConfig {
//!     default_guard: String::new(),
//!     ..Default::default()
//! }).unwrap_err();
//! assert!(matches!(error.downcast_ref::<Error>(), Some(Error::EmptyField("default guard"))));
//! ```
mod assignments;
mod commands;
mod config;
mod error;
mod events;
mod middleware;
mod models;
mod permission_assignments;
mod provider;
mod registrar;
mod schema;
mod scopes;
mod user;
mod wildcard;

pub use assignments::RoleAssignments;
pub use commands::register_commands;
pub use config::PermissionConfig;
pub use error::Error;
pub use events::{
    AssignmentChanged, PermissionAttached, PermissionDetached, RoleAttached, RoleDetached,
};
pub use laravel::Result;
pub use middleware::{MiddlewareKind, PermissionMiddleware};
pub use models::{
    GrantModel, Identifier, Permission, PermissionKey, PermissionModel, Role, RoleModel, Subject,
    TeamRole,
};
pub use permission_assignments::PermissionAssignments;
pub use provider::service_provider;
pub use registrar::{PermissionRegistrar, Registrar};
pub use schema::{migrate, migrate_for};
pub use scopes::{ModelRelations, Scope};
pub use user::User;
pub use wildcard::{Wildcard, WildcardPermission};

#[cfg(doctest)]
mod documentation {
    #[doc = include_str!("../README.md")]
    mod readme {}
    include!(concat!(env!("OUT_DIR"), "/documentation.rs"));
}
