use crate::{
    Error, GrantModel, Identifier, PermissionConfig, PermissionKey, PermissionModel,
    PhpPermissionCache, Result, Role, RoleModel, Subject, User,
};
use laravel::{auth::Authenticatable, cache, config::cache::StoreConfig, db, model::Model};
use std::{fmt, future::Future, marker::PhantomData, pin::Pin, sync::Arc};

type BeforeFuture = Pin<Box<dyn Future<Output = Result<Option<bool>>> + Send>>;

#[derive(Clone)]
pub(crate) struct Before(pub(crate) Arc<dyn Fn(Subject) -> BeforeFuture + Send + Sync>);

impl fmt::Debug for Before {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Before")
    }
}

/// Uses Laravel's current application connection, including its ambient transactions.
#[derive(Debug, Clone)]
pub struct Registrar<R: RoleModel> {
    pub(crate) config: PermissionConfig,
    pub(crate) before: Option<Before>,
    php_cache: Option<PhpPermissionCache>,
    model: PhantomData<fn() -> R>,
}

/// Registrar using the supplied integer-keyed role and permission models.
pub type PermissionRegistrar = Registrar<Role>;

impl<R: RoleModel> Default for Registrar<R> {
    fn default() -> Self {
        Self {
            config: PermissionConfig::default(),
            before: None,
            php_cache: None,
            model: PhantomData,
        }
    }
}

impl<R: RoleModel> Registrar<R> {
    /// Validate configuration without opening a connection or running migrations.
    pub fn new(config: PermissionConfig) -> Result<Self> {
        non_empty(&config.default_guard, "default guard")?;
        non_empty(&config.cache_key, "cache key")?;
        if config.teams && R::TEAM.is_none() {
            return Err(laravel::Error::msg(
                "Teams require TeamRole or a custom RoleModel with a team column.",
            ));
        }
        Ok(Self {
            config,
            before: None,
            php_cache: None,
            model: PhantomData,
        })
    }

    /// Run a callback before `User::can`, `PermissionTo` and permission middleware checks,
    /// like PHP's `Gate::before`. `Some(true)` allows, `Some(false)` denies and `None`
    /// checks the subject's grants. Other permission and role predicates never call it.
    #[must_use]
    pub fn before<F, Fut>(mut self, before: F) -> Self
    where
        F: Fn(Subject) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<bool>>> + Send + 'static,
    {
        self.before = Some(Before(Arc::new(move |subject| Box::pin(before(subject)))));
        self
    }

    /// Also forget PHP laravel-permission's cache after role and permission changes commit.
    /// Use this when a PHP application reads the same tables through a shared cache store.
    #[must_use]
    pub fn with_php_cache(mut self, cache: PhpPermissionCache) -> Self {
        self.php_cache = Some(cache);
        self
    }

    /// Read the immutable configuration shared by this registrar's contexts.
    pub fn config(&self) -> &PermissionConfig {
        &self.config
    }

    /// Validate a trusted subject. This does not authenticate it or check user existence.
    pub fn user(&self, subject: Subject) -> Result<User<'_, R>> {
        non_empty(&subject.model_type, "model type")?;
        non_empty(&subject.id, "model ID")?;
        non_empty(&subject.guard, "guard")?;
        self.team(subject.team_id.as_deref())?;
        Ok(User {
            registrar: self,
            subject,
        })
    }

    /// Use an authenticated model's morph alias and key with the default guard.
    pub fn for_model<M: Model + Authenticatable>(&self, model: &M) -> Result<User<'_, R>>
    where
        M::Id: ToString,
    {
        self.user(Subject::for_model(model, &self.config.default_guard))
    }

    pub(crate) fn team<'a>(&self, team: Option<&'a str>) -> Result<Option<&'a str>> {
        if team.is_some() && !self.config.teams {
            return Err(Error::TeamsNotEnabled.into());
        }
        if team == Some("") {
            return Err(Error::EmptyField("team ID").into());
        }
        Ok(team)
    }

    pub(crate) fn team_assignments(
        &self,
        query: db::Builder,
        team: Option<&str>,
    ) -> Result<db::Builder> {
        self.team(team)?;
        Ok(if self.config.teams {
            match team {
                Some(team) => {
                    query.filter(db::col(R::TEAM_FOREIGN_KEY).eq(R::TeamKey::parse(team)?))
                }
                None => query.filter(db::col(R::TEAM_FOREIGN_KEY).is_null()),
            }
        } else {
            query
        })
    }

    pub(crate) fn visible_roles(&self, guard: &str, team: Option<&str>) -> Result<db::Builder<R>> {
        self.team_roles(R::query().filter(R::GUARD.eq(guard)), team)
    }

    pub(crate) fn team_roles(
        &self,
        query: db::Builder<R>,
        team: Option<&str>,
    ) -> Result<db::Builder<R>> {
        self.team(team)?;
        Ok(if self.config.teams {
            let column = db::col(R::TEAM.expect("validated by Registrar::new"));
            query.filter(match team {
                Some(team) => column.clone().is_null() | column.eq(R::TeamKey::parse(team)?),
                None => column.is_null(),
            })
        } else {
            query
        })
    }

    /// Persist a permission and invalidate the catalog after commit. Duplicates error.
    pub async fn create_permission(&self, name: &str, guard: &str) -> Result<R::Permission> {
        non_empty(name, "name")?;
        non_empty(guard, "guard")?;
        if self.config.enable_wildcard_permission {
            self.config.wildcard.validate(name)?;
        }
        let permission = R::Permission::create_permission(name, guard).await?;
        self.forget_cached_permissions().await?;
        Ok(permission)
    }

    /// Persist a role. `None` creates a global role; duplicates error.
    pub async fn create_role(&self, name: &str, guard: &str, team: Option<&str>) -> Result<R> {
        non_empty(name, "name")?;
        non_empty(guard, "guard")?;
        let team_id = self.team(team)?;
        // SQL unique indexes allow repeated NULLs; PHP rejects duplicate global roles.
        if self.config.teams
            && team_id.is_none()
            && self
                .visible_roles(guard, None)?
                .filter(R::NAME.eq(name))
                .exists()
                .await?
        {
            return Err(laravel::Error::msg(format!(
                "Role `{name}` already exists for guard `{guard}`."
            )));
        }
        let role = R::create_role(name, guard, team_id).await?;
        self.forget_php_cache().await?;
        Ok(role)
    }

    /// Return the existing permission, creating it only when lookup reports absence.
    pub async fn find_or_create_permission(
        &self,
        name: &str,
        guard: &str,
    ) -> Result<R::Permission> {
        match self.find_permission(name, guard).await {
            Err(error)
                if matches!(
                    error.downcast_ref::<Error>(),
                    Some(Error::PermissionDoesNotExist(..))
                ) =>
            {
                self.create_permission(name, guard).await
            }
            result => result,
        }
    }

    /// Return a visible role or create it. Team-specific roles take precedence over global roles.
    pub async fn find_or_create_role(
        &self,
        name: &str,
        guard: &str,
        team: Option<&str>,
    ) -> Result<R> {
        match self.find_role(name, guard, team).await {
            Err(error)
                if matches!(
                    error.downcast_ref::<Error>(),
                    Some(Error::RoleDoesNotExist(..))
                ) =>
            {
                self.create_role(name, guard, team).await
            }
            result => result,
        }
    }

    /// Reload a permission in the selected guard, or return a typed missing/guard error.
    pub async fn find_permission(
        &self,
        identifier: impl Into<Identifier<R::Key>>,
        guard: &str,
    ) -> Result<R::Permission> {
        let identifier = identifier.into();
        let query = R::Permission::query().filter(R::Permission::GUARD.eq(guard));
        let query = match &identifier {
            Identifier::Name(name) => query.filter(R::Permission::NAME.eq(name.clone())),
            Identifier::Id(id) => query.filter(R::Permission::META.key.eq(id.clone())),
            Identifier::Permission { id, guard: given } => {
                guard_matches(given, guard)?;
                query.filter(R::Permission::META.key.eq(id.clone()))
            }
            Identifier::Role { .. } => {
                return Err(Error::ExpectedPermission.into());
            }
        };
        query.first().await?.ok_or_else(|| {
            Error::PermissionDoesNotExist(format!("{identifier:?}"), guard.into()).into()
        })
    }

    /// Reload a visible role, preferring the selected team's role over a global namesake.
    pub async fn find_role(
        &self,
        identifier: impl Into<Identifier<R::Key>>,
        guard: &str,
        team: Option<&str>,
    ) -> Result<R> {
        let identifier = identifier.into();
        let team = self.team(team)?;
        let query = self.visible_roles(guard, team)?;
        let query = match &identifier {
            Identifier::Name(name) => query.filter(R::NAME.eq(name.clone())),
            Identifier::Id(id) => query.filter(R::META.key.eq(id.clone())),
            Identifier::Role { id, guard: given } => {
                guard_matches(given, guard)?;
                query.filter(R::META.key.eq(id.clone()))
            }
            Identifier::Permission { .. } => {
                return Err(Error::ExpectedRole.into());
            }
        };
        // Prefer a team-specific role when a global role shares its name.
        if self.config.teams
            && let Some(team) = team
            && let Some(role) = query
                .clone()
                .filter(
                    db::col(R::TEAM.expect("validated by Registrar::new"))
                        .eq(R::TeamKey::parse(team)?),
                )
                .first()
                .await?
        {
            return Ok(role);
        }
        query
            .first()
            .await?
            .ok_or_else(|| Error::RoleDoesNotExist(format!("{identifier:?}"), guard.into()).into())
    }

    pub(crate) async fn matching_role_keys(
        &self,
        identifier: Identifier<R::Key>,
        guard: &str,
        team: Option<&str>,
    ) -> Result<Vec<R::Key>> {
        if let Identifier::Name(name) = &identifier {
            let keys: Vec<_> = self
                .visible_roles(guard, team)?
                .filter(R::NAME.eq(name.clone()))
                .get()
                .await?
                .into_iter()
                .map(|role| role.grant_key())
                .collect();
            if keys.is_empty() {
                return Err(
                    Error::RoleDoesNotExist(format!("{identifier:?}"), guard.into()).into(),
                );
            }
            return Ok(keys);
        }
        Ok(vec![
            self.find_role(identifier, guard, team).await?.grant_key(),
        ])
    }

    /// Hard-delete a permission, cascade its grants and invalidate the catalog after commit.
    pub async fn delete_permission(&self, permission: &R::Permission) -> Result<()> {
        R::Permission::query()
            .filter(R::Permission::META.key.eq(permission.grant_key()))
            .delete()
            .await?;
        self.forget_cached_permissions().await
    }

    /// Hard-delete a role and cascade its assignments and permission links.
    pub async fn delete_role(&self, role: &R) -> Result<()> {
        R::query()
            .filter(R::META.key.eq(role.grant_key()))
            .delete()
            .await?;
        self.forget_php_cache().await
    }

    /// An administrative listing, never used to authorize a request.
    /// Direct ORM/SQL edits must explicitly reset this listing (or wait for its TTL).
    pub async fn cached_permission_names(&self, guard: &str) -> Result<Vec<String>> {
        let store = cache_store(self.config.cache_store.as_deref())?;
        let catalog: Vec<(String, String)> = match store.get(&self.config.cache_key).await? {
            Some(catalog) => catalog,
            None => {
                let catalog: Vec<_> = R::Permission::query()
                    .order_by(R::Permission::NAME)
                    .get()
                    .await?
                    .into_iter()
                    .map(|permission| {
                        (
                            permission.grant_guard().to_owned(),
                            permission.grant_name().to_owned(),
                        )
                    })
                    .collect();
                let key = self.config.cache_key.clone();
                let ttl = self.config.cache_expiration;
                let committed = catalog.clone();
                db::after_commit(move || async move { store.put(&key, committed, ttl).await })
                    .await?;
                catalog
            }
        };
        Ok(catalog
            .into_iter()
            .filter(|(stored, _)| stored == guard)
            .map(|(_, name)| name)
            .collect())
    }

    /// Clears every catalog listing, including guards that no longer have permissions.
    /// Also forgets PHP's cache when `with_php_cache` is configured.
    pub async fn forget_cached_permissions(&self) -> Result<()> {
        let key = self.config.cache_key.clone();
        let store = cache_store(self.config.cache_store.as_deref())?;
        db::after_commit(move || async move {
            store.forget(&key).await?;
            Ok(())
        })
        .await?;
        self.forget_php_cache().await
    }

    pub(crate) async fn forget_php_cache(&self) -> Result<()> {
        let Some(php_cache) = self.php_cache.clone() else {
            return Ok(());
        };
        let store = cache_store(php_cache.store_name())?;
        db::after_commit(move || async move {
            match php_cache.prefixed_key() {
                Some(key) => forget_unprefixed(store.name(), &key).await,
                None => {
                    store.forget(php_cache.key_name()).await?;
                    Ok(())
                }
            }
        })
        .await
    }

    /// Polymorphic user tables cannot have a database foreign key to arbitrary user models.
    /// Call from the application's real ORM deletion hook, in the same transaction.
    pub async fn delete_model_assignments(&self, model_type: &str, model_id: &str) -> Result<()> {
        db::transaction(async |_| {
            for table in [R::MODEL_ROLES, R::Permission::MODEL_PERMISSIONS] {
                db::table(table)
                    .filter(
                        db::col("model_type").eq(model_type)
                            & db::col(R::MODEL_MORPH_KEY).eq(R::ModelKey::parse(model_id)?),
                    )
                    .delete()
                    .await?;
            }
            Ok(())
        })
        .await
    }
}

fn cache_store(name: Option<&str>) -> Result<cache::Repository> {
    match name {
        None | Some("default") => cache::manager().default_store(),
        Some(name) => cache::store(name),
    }
}

async fn forget_unprefixed(store: &str, key: &str) -> Result<()> {
    match laravel::config().cache.stores.get(store) {
        Some(StoreConfig::Database(database)) => {
            let connection = match &database.connection {
                Some(name) => db::connection(name)?,
                None => db::default_connection()?,
            };
            connection
                .table(database.table.as_str())
                .filter(db::col("key").eq(key))
                .delete()
                .await?;
            Ok(())
        }
        #[cfg(feature = "redis")]
        Some(StoreConfig::Redis(redis)) => {
            use laravel::redis::Commands as _;
            laravel::redis::connection(&redis.connection)?
                .del(key)
                .await?;
            Ok(())
        }
        _ => Err(laravel::Error::msg(format!(
            "Cache store `{store}` cannot forget PHP's prefixed permission cache."
        ))),
    }
}

pub(crate) fn guard_matches(given: &str, expected: &str) -> Result<()> {
    if given != expected {
        return Err(Error::GuardDoesNotMatch {
            given: given.into(),
            expected: expected.into(),
        }
        .into());
    }
    Ok(())
}

fn non_empty(value: &str, field: &'static str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(Error::EmptyField(field).into());
    }
    Ok(())
}
