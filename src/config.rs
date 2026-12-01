use crate::{Wildcard, WildcardPermission};
use laravel::config::Env;
use std::{sync::Arc, time::Duration};

/// Typed application configuration. Model selection belongs to `Registrar<R>`.
#[derive(Debug, Clone)]
pub struct PermissionConfig {
    /// Namespace used by `Registrar::for_model` and commands without a guard argument.
    pub default_guard: String,
    /// Enable team-scoped authorization contexts. Disabled by default.
    pub teams: bool,
    /// Interpret permission names using the configured wildcard matcher.
    pub enable_wildcard_permission: bool,
    /// Dispatch assignment deltas after the surrounding transaction commits.
    pub events_enabled: bool,
    /// Reveal required permission names in middleware denials. Disabled by default.
    pub display_permission_in_exception: bool,
    /// Reveal required role names in middleware denials. Disabled by default.
    pub display_role_in_exception: bool,
    /// Namespace this key per application/database when sharing a cache store.
    pub cache_key: String,
    /// Catalog lifetime, one day by default. Authorization decisions are never cached.
    pub cache_expiration: Duration,
    /// `None` selects the application's default Laravel cache store.
    pub cache_store: Option<String>,
    /// Override wildcard interpretation without replacing authorization or persistence.
    pub wildcard: Arc<dyn Wildcard>,
}

impl Default for PermissionConfig {
    fn default() -> Self {
        Self {
            default_guard: "web".into(),
            teams: false,
            enable_wildcard_permission: false,
            events_enabled: false,
            display_permission_in_exception: false,
            display_role_in_exception: false,
            cache_key: "spatie.permission.names".into(),
            cache_expiration: Duration::from_secs(86400),
            cache_store: None,
            wildcard: Arc::new(WildcardPermission),
        }
    }
}

impl PermissionConfig {
    /// Read through Laravel's environment parser, including startup validation.
    pub fn from_env(env: &Env) -> Self {
        let defaults = Self::default();
        Self {
            default_guard: env
                .get("PERMISSION_GUARD")
                .unwrap_or(defaults.default_guard),
            teams: env.get("PERMISSION_TEAMS").unwrap_or(defaults.teams),
            enable_wildcard_permission: env
                .get("PERMISSION_WILDCARD")
                .unwrap_or(defaults.enable_wildcard_permission),
            events_enabled: env
                .get("PERMISSION_EVENTS")
                .unwrap_or(defaults.events_enabled),
            display_permission_in_exception: env
                .get("PERMISSION_DISPLAY_PERMISSION")
                .unwrap_or(defaults.display_permission_in_exception),
            display_role_in_exception: env
                .get("PERMISSION_DISPLAY_ROLE")
                .unwrap_or(defaults.display_role_in_exception),
            cache_key: env
                .get("PERMISSION_CACHE_KEY")
                .unwrap_or(defaults.cache_key),
            cache_expiration: Duration::from_secs(
                env.get("PERMISSION_CACHE_SECONDS")
                    .unwrap_or(defaults.cache_expiration.as_secs()),
            ),
            cache_store: env.get("PERMISSION_CACHE_STORE"),
            wildcard: defaults.wildcard,
        }
    }
}
