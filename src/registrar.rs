use crate::{
    Error, GrantModel, Identifier, PermissionConfig, PermissionModel, Result, Role, RoleModel,
    Subject, User,
};
use laravel::{auth::Authenticatable, cache, db, model::Model};
use std::marker::PhantomData;

/// Uses Laravel's current application connection, including its ambient transactions.
#[derive(Debug, Clone)]
pub struct Registrar<R: RoleModel> {
    pub(crate) config: PermissionConfig,
    model: PhantomData<fn() -> R>,
}

/// Registrar using the supplied integer-keyed role and permission models.
pub type PermissionRegistrar = Registrar<Role>;

impl<R: RoleModel> Default for Registrar<R> {
    fn default() -> Self {
        Self {
            config: PermissionConfig::default(),
            model: PhantomData,
        }
    }
}

impl<R: RoleModel> Registrar<R> {
    /// Validate configuration without opening a connection or running migrations.
    pub fn new(config: PermissionConfig) -> Result<Self> {
        non_empty(&config.default_guard, "default guard")?;
        non_empty(&config.cache_key, "cache key")?;
        Ok(Self {
            config,
            model: PhantomData,
        })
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

    pub(crate) fn team<'a>(&self, team: Option<&'a str>) -> Result<&'a str> {
        if team.is_some() && !self.config.teams {
            return Err(Error::TeamsNotEnabled.into());
        }
        if team == Some("") {
            return Err(Error::EmptyField("team ID").into());
        }
        Ok(team.unwrap_or(""))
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
        R::create_role(name, guard, team_id).await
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
        let query = R::query().filter(R::GUARD.eq(guard) & (R::TEAM.eq("") | R::TEAM.eq(team)));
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
        query
            .order_by(R::TEAM.desc())
            .first()
            .await?
            .ok_or_else(|| Error::RoleDoesNotExist(format!("{identifier:?}"), guard.into()).into())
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
        Ok(())
    }

    /// An administrative listing, never used to authorize a request.
    /// Direct ORM/SQL edits must explicitly reset this listing (or wait for its TTL).
    pub async fn cached_permission_names(&self, guard: &str) -> Result<Vec<String>> {
        let store = self.cache_store()?;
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
    pub async fn forget_cached_permissions(&self) -> Result<()> {
        let key = self.config.cache_key.clone();
        let store = self.cache_store()?;
        db::after_commit(move || async move {
            store.forget(&key).await?;
            Ok(())
        })
        .await
    }

    fn cache_store(&self) -> Result<cache::Repository> {
        match self.config.cache_store.as_deref() {
            None | Some("default") => cache::manager().default_store(),
            Some(name) => cache::store(name),
        }
    }

    /// Polymorphic user tables cannot have a database foreign key to arbitrary user models.
    /// Call from the application's real ORM deletion hook, in the same transaction.
    pub async fn delete_model_assignments(&self, model_type: &str, model_id: &str) -> Result<()> {
        db::transaction(async |_| {
            for table in [R::MODEL_ROLES, R::Permission::MODEL_PERMISSIONS] {
                db::table(table)
                    .filter(
                        db::col("model_type").eq(model_type)
                            & db::col(R::MODEL_MORPH_KEY).eq(model_id),
                    )
                    .delete()
                    .await?;
            }
            Ok(())
        })
        .await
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
