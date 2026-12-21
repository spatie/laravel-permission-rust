use crate::assignments::Change;
use crate::{
    GrantModel, Identifier, PermissionKey, PermissionModel, Registrar, Result, Role, RoleModel,
    Subject,
};
use laravel::db::{self, Builder, col};
use laravel::model::Model;
use std::collections::{BTreeMap, BTreeSet};

/// Request-local guard and team context. It owns no connection or cached grants.
#[derive(Debug)]
pub struct User<'a, R: RoleModel = Role> {
    pub(crate) registrar: &'a Registrar<R>,
    pub(crate) subject: Subject,
}

impl<R: RoleModel> User<'_, R> {
    /// Borrow the identity and guard/team context used by every check and mutation.
    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    /// Create another context for a trusted team without changing this context.
    pub fn for_team(&self, team: impl ToString) -> Result<User<'_, R>> {
        self.registrar.user(self.subject.clone().for_team(team))
    }

    pub(crate) fn assignments(&self, table: &str) -> Result<Builder> {
        let foreign = if table == R::MODEL_ROLES {
            R::ROLE_PIVOT_KEY
        } else {
            R::PERMISSION_PIVOT_KEY
        };
        let query = db::table(table).filter(
            col("model_type").eq(self.subject.model_type.clone())
                & col(R::MODEL_MORPH_KEY).eq(R::ModelKey::parse(&self.subject.id)?),
        );
        let query = self
            .registrar
            .team_assignments(query, self.subject.team_id.as_deref())?;
        // Guard namespaces belong to the grant rows, never to PHP's polymorphic pivots.
        Ok(if table == R::MODEL_ROLES {
            query.filter(
                col(foreign).is_in(
                    self.registrar
                        .visible_roles(&self.subject.guard, self.subject.team_id.as_deref())?
                        .select_column(R::META.key),
                ),
            )
        } else {
            query.filter(
                col(foreign).is_in(
                    R::Permission::query()
                        .filter(R::Permission::GUARD.eq(&self.subject.guard))
                        .select_column(R::Permission::META.key),
                ),
            )
        })
    }

    /// Load visible assigned roles in primary-key order.
    pub async fn roles(&self) -> Result<Vec<R>> {
        let ids: Vec<R::Key> = self
            .assignments(R::MODEL_ROLES)?
            .pluck(R::ROLE_PIVOT_KEY)
            .await?;
        self.registrar
            .visible_roles(&self.subject.guard, self.subject.team_id.as_deref())?
            .filter(R::META.key.is_in(ids))
            .order_by(R::META.key)
            .get()
            .await
    }

    /// Query the application's team model through persisted role assignments.
    /// Supplying a native builder preserves custom model scopes and connection selection.
    pub fn teams<T: Model>(&self, query: Builder<T>) -> Result<Builder<T>> {
        if !self.registrar.config.teams {
            return Ok(query.filter(T::META.key.is_in(Vec::<T::Key>::new())));
        }
        let roles = R::query()
            .filter(R::GUARD.eq(self.subject.guard.clone()))
            .select_column(R::META.key);
        let teams = db::table(R::MODEL_ROLES)
            .filter(
                col("model_type").eq(self.subject.model_type.clone())
                    & col(R::MODEL_MORPH_KEY).eq(R::ModelKey::parse(&self.subject.id)?)
                    & col(R::TEAM_FOREIGN_KEY).is_not_null()
                    & col(R::ROLE_PIVOT_KEY).is_in(roles),
            )
            .select([R::TEAM_FOREIGN_KEY]);
        Ok(query.filter(T::META.key.is_in(teams)))
    }

    /// Load direct grants only, in primary-key order.
    pub async fn get_direct_permissions(&self) -> Result<Vec<R::Permission>> {
        let ids: Vec<R::Key> = self
            .assignments(R::Permission::MODEL_PERMISSIONS)?
            .pluck(R::PERMISSION_PIVOT_KEY)
            .await?;
        R::Permission::query()
            .filter(
                R::Permission::META.key.is_in(ids)
                    & R::Permission::GUARD.eq(self.subject.guard.clone()),
            )
            .order_by(R::Permission::META.key)
            .get()
            .await
    }

    /// Load distinct inherited grants only, in primary-key order.
    pub async fn get_permissions_via_roles(&self) -> Result<Vec<R::Permission>> {
        let roles: Vec<_> = self
            .roles()
            .await?
            .into_iter()
            .map(|role| role.grant_key())
            .collect();
        let ids: Vec<R::Key> = db::table(R::ROLE_PERMISSIONS)
            .filter(col(R::ROLE_PIVOT_KEY).is_in(roles))
            .distinct()
            .pluck(R::PERMISSION_PIVOT_KEY)
            .await?;
        R::Permission::query()
            .filter(
                R::Permission::META.key.is_in(ids)
                    & R::Permission::GUARD.eq(self.subject.guard.clone()),
            )
            .order_by(R::Permission::META.key)
            .get()
            .await
    }

    /// Load the union of direct and inherited grants, deduplicated in primary-key order.
    pub async fn get_all_permissions(&self) -> Result<Vec<R::Permission>> {
        let mut permissions = BTreeMap::new();
        for permission in self
            .get_direct_permissions()
            .await?
            .into_iter()
            .chain(self.get_permissions_via_roles().await?)
        {
            permissions.insert(permission.grant_key(), permission);
        }
        Ok(permissions.into_values().collect())
    }

    /// Check role membership. Unknown roles deny; guard and database failures propagate.
    pub async fn has_role(&self, role: impl Into<Identifier<R::Key>>) -> Result<bool> {
        let role = role.into();
        if let Identifier::Name(name) = role {
            let roles = self
                .registrar
                .visible_roles(&self.subject.guard, self.subject.team_id.as_deref())?
                .filter(R::NAME.eq(name))
                .select_column(R::META.key);
            return self
                .assignments(R::MODEL_ROLES)?
                .filter(col(R::ROLE_PIVOT_KEY).is_in(roles))
                .exists()
                .await;
        }
        let role = match self
            .registrar
            .find_role(role, &self.subject.guard, self.subject.team_id.as_deref())
            .await
        {
            Err(error)
                if matches!(
                    error.downcast_ref::<crate::Error>(),
                    Some(crate::Error::RoleDoesNotExist(..))
                ) =>
            {
                return Ok(false);
            }
            result => result?,
        };
        self.assignments(R::MODEL_ROLES)?
            .filter(col(R::ROLE_PIVOT_KEY).eq(role.grant_key()))
            .exists()
            .await
    }

    /// Check a role name in every guard, as PHP's `hasRole($name)` does without a guard.
    /// The subject's model and team context still apply. Unknown names deny.
    pub async fn has_role_in_any_guard(&self, name: &str) -> Result<bool> {
        let team = self.subject.team_id.as_deref();
        let roles = self
            .registrar
            .team_roles(R::query().filter(R::NAME.eq(name)), team)?
            .select_column(R::META.key);
        let assignments = db::table(R::MODEL_ROLES).filter(
            col("model_type").eq(self.subject.model_type.clone())
                & col(R::MODEL_MORPH_KEY).eq(R::ModelKey::parse(&self.subject.id)?)
                & col(R::ROLE_PIVOT_KEY).is_in(roles),
        );
        self.registrar
            .team_assignments(assignments, team)?
            .exists()
            .await
    }

    /// Load assigned role names in primary-key order.
    pub async fn get_role_names(&self) -> Result<Vec<String>> {
        Ok(self
            .roles()
            .await?
            .into_iter()
            .map(|role| role.grant_name().to_owned())
            .collect())
    }

    /// Check any role, returning false for an empty input.
    pub async fn has_any_role(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for role in roles {
            if self.has_role(role).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check every role, returning true for an empty input.
    pub async fn has_all_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for role in roles {
            if !self.has_role(role).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Check that the distinct requested roles equal the assigned roles, ignoring order.
    pub async fn has_exact_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        let assigned_roles = self.roles().await?;
        let assigned: BTreeSet<_> = assigned_roles.iter().map(GrantModel::grant_key).collect();
        let mut desired = BTreeSet::new();
        for role in roles {
            let role = role.into();
            if let Identifier::Name(name) = role {
                let Some(role) = assigned_roles.iter().find(|role| role.grant_name() == name)
                else {
                    return Ok(false);
                };
                desired.insert(role.grant_key());
                continue;
            }
            let role = match self
                .registrar
                .find_role(role, &self.subject.guard, self.subject.team_id.as_deref())
                .await
            {
                Err(error)
                    if matches!(
                        error.downcast_ref::<crate::Error>(),
                        Some(crate::Error::RoleDoesNotExist(..))
                    ) =>
                {
                    return Ok(false);
                }
                result => result?,
            };
            let key = role.grant_key();
            if !assigned.contains(&key) {
                return Ok(false);
            }
            desired.insert(key);
        }
        Ok(assigned == desired)
    }

    /// Check any direct or inherited ability. Unknown names deny; an empty input returns false.
    pub async fn has_any_permission(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for permission in permissions {
            if self.check_permission_to(permission).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check all direct or inherited abilities. Unknown names deny; an empty input returns true.
    pub async fn has_all_permissions(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for permission in permissions {
            if !self.check_permission_to(permission).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Check a direct grant only. Unknown permissions error; wildcards are not expanded.
    pub async fn has_direct_permission(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<bool> {
        let permission = self
            .registrar
            .find_permission(permission, &self.subject.guard)
            .await?;
        self.assignments(R::Permission::MODEL_PERMISSIONS)?
            .filter(col(R::PERMISSION_PIVOT_KEY).eq(permission.grant_key()))
            .exists()
            .await
    }

    /// Names of directly assigned permissions, excluding those inherited through roles.
    pub async fn get_permission_names(&self) -> Result<Vec<String>> {
        Ok(self
            .get_direct_permissions()
            .await?
            .into_iter()
            .map(|permission| permission.grant_name().to_owned())
            .collect())
    }

    /// Check any direct grant. An empty input returns false; unknown permissions error.
    pub async fn has_any_direct_permission(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for permission in permissions {
            if self.has_direct_permission(permission).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check all direct grants. An empty input returns true; unknown permissions error.
    pub async fn has_all_direct_permissions(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for permission in permissions {
            if !self.has_direct_permission(permission).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Check direct or inherited grants, expanding wildcards when enabled.
    /// Unknown exact permissions error; wildcard requests need not have a persisted row.
    pub async fn has_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<bool> {
        let permission = permission.into();
        if self.registrar.config.enable_wildcard_permission {
            let name = match permission {
                Identifier::Name(name) => name,
                identifier => self
                    .registrar
                    .find_permission(identifier, &self.subject.guard)
                    .await?
                    .grant_name()
                    .to_owned(),
            };
            self.registrar.config.wildcard.validate(&name)?;
            for assigned in self.get_all_permissions().await? {
                if self
                    .registrar
                    .config
                    .wildcard
                    .implies(assigned.grant_name(), &name)?
                {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let permission = self
            .registrar
            .find_permission(permission, &self.subject.guard)
            .await?;
        Ok(self
            .get_all_permissions()
            .await?
            .iter()
            .any(|assigned| assigned.grant_key() == permission.grant_key()))
    }

    /// Unknown permissions deny; database failures are never turned into a denial or a grant.
    pub async fn check_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<bool> {
        match self.has_permission_to(permission).await {
            Err(error)
                if matches!(
                    error.downcast_ref::<crate::Error>(),
                    Some(crate::Error::PermissionDoesNotExist(..))
                ) =>
            {
                Ok(false)
            }
            result => result,
        }
    }

    /// Authorize a permission like PHP's `$user->can()`: run the registrar's `before`
    /// callback, then check direct and inherited grants. Unknown permissions deny.
    pub async fn can(&self, permission: impl Into<Identifier<R::Key>>) -> Result<bool> {
        if let Some(before) = &self.registrar.before
            && let Some(allowed) = (before.0)(self.subject.clone()).await?
        {
            return Ok(allowed);
        }
        self.check_permission_to(permission).await
    }

    /// Attach a persisted role idempotently in this guard and team context.
    pub async fn assign_role(&self, role: impl Into<Identifier<R::Key>>) -> Result<()> {
        self.assign_roles([role.into()]).await
    }
    /// Attach roles atomically, retaining existing assignments.
    pub async fn assign_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_roles(roles.into_iter().map(Into::into).collect(), Change::Attach)
            .await
    }
    /// Atomically replace this context's roles. An empty input clears them.
    pub async fn sync_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_roles(roles.into_iter().map(Into::into).collect(), Change::Sync)
            .await
    }
    /// Detach a persisted role, leaving other roles and teams untouched.
    pub async fn remove_role(&self, role: impl Into<Identifier<R::Key>>) -> Result<()> {
        self.change_roles(vec![role.into()], Change::Detach).await
    }
    async fn change_roles(&self, roles: Vec<Identifier<R::Key>>, change: Change) -> Result<()> {
        db::transaction(async |_| {
            let mut ids = Vec::new();
            for role in roles {
                ids.push(
                    self.registrar
                        .find_role(role, &self.subject.guard, self.subject.team_id.as_deref())
                        .await?
                        .grant_key(),
                );
            }
            self.change(R::MODEL_ROLES, R::ROLE_PIVOT_KEY, ids, change)
                .await
        })
        .await
    }

    /// Attach a direct permission idempotently, validating the persisted guard.
    pub async fn give_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.give_permissions_to([permission.into()]).await
    }
    /// Attach direct permissions atomically, retaining existing grants.
    pub async fn give_permissions_to(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_permissions(
            permissions.into_iter().map(Into::into).collect(),
            Change::Attach,
        )
        .await
    }
    /// Atomically replace direct permissions. Role-inherited grants remain untouched.
    pub async fn sync_permissions(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_permissions(
            permissions.into_iter().map(Into::into).collect(),
            Change::Sync,
        )
        .await
    }
    /// Detach a direct grant without changing role-inherited permissions.
    pub async fn revoke_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.change_permissions(vec![permission.into()], Change::Detach)
            .await
    }
    async fn change_permissions(
        &self,
        permissions: Vec<Identifier<R::Key>>,
        change: Change,
    ) -> Result<()> {
        db::transaction(async |_| {
            let mut ids = Vec::new();
            for permission in permissions {
                ids.push(
                    self.registrar
                        .find_permission(permission, &self.subject.guard)
                        .await?
                        .grant_key(),
                );
            }
            self.change(
                R::Permission::MODEL_PERMISSIONS,
                R::PERMISSION_PIVOT_KEY,
                ids,
                change,
            )
            .await
        })
        .await
    }

    async fn change(
        &self,
        table: &str,
        foreign: &'static str,
        ids: Vec<R::Key>,
        change: Change,
    ) -> Result<()> {
        let before: BTreeSet<R::Key> = if self.registrar.config.events_enabled {
            self.assignments(table)?
                .pluck(foreign)
                .await?
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        if change == Change::Sync {
            self.assignments(table)?.delete().await?;
        }
        for id in ids {
            if change == Change::Detach {
                self.assignments(table)?
                    .filter(col(foreign).eq(id))
                    .delete()
                    .await?;
            } else {
                let mut values = db::values! {
                    model_type: self.subject.model_type.clone(),
                }
                .set(R::MODEL_MORPH_KEY, R::ModelKey::parse(&self.subject.id)?)
                .set(foreign, id);
                if self.registrar.config.teams {
                    let team = self.subject.team_id.as_deref().ok_or_else(|| {
                        laravel::Error::msg("Select a team before assigning roles or permissions.")
                    })?;
                    values = values.set(R::TEAM_FOREIGN_KEY, R::TeamKey::parse(team)?);
                }
                db::table(table).insert_or_ignore(values).await?;
            }
        }
        if self.registrar.config.events_enabled {
            let after: BTreeSet<R::Key> = self
                .assignments(table)?
                .pluck(foreign)
                .await?
                .into_iter()
                .collect();
            let attached: Vec<_> = after.difference(&before).cloned().collect();
            let detached: Vec<_> = before.difference(&after).cloned().collect();
            let relation = if foreign == R::ROLE_PIVOT_KEY {
                "role_id"
            } else {
                "permission_id"
            };
            crate::events::changed(self.subject.clone(), relation, attached, detached).await?;
        }
        Ok(())
    }
}
