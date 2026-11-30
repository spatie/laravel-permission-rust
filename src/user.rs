use crate::{
    GrantModel, Identifier, Permission, PermissionModel, PermissionRegistrar, Registrar, Result,
    Role, RoleModel, Subject,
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
    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    pub fn for_team(&self, team: impl ToString) -> Result<User<'_, R>> {
        self.registrar.user(self.subject.clone().for_team(team))
    }

    pub(crate) fn assignments(&self, table: &str) -> Builder {
        db::table(table).filter(
            col("model_type").eq(self.subject.model_type.clone())
                & col(R::MODEL_MORPH_KEY).eq(self.subject.id.clone())
                & col("guard_name").eq(self.subject.guard.clone())
                & col(R::TEAM_FOREIGN_KEY).eq(self.subject.team_id.as_deref().unwrap_or("")),
        )
    }

    pub async fn roles(&self) -> Result<Vec<R>> {
        let ids: Vec<R::Key> = self
            .assignments(R::MODEL_ROLES)
            .pluck(R::ROLE_PIVOT_KEY)
            .await?;
        R::query()
            .filter(
                R::META.key.is_in(ids)
                    & R::GUARD.eq(self.subject.guard.clone())
                    & (R::TEAM.eq("") | R::TEAM.eq(self.subject.team_id.as_deref().unwrap_or(""))),
            )
            .order_by(R::META.key)
            .get()
            .await
    }

    /// Query the application's team model through persisted role assignments.
    /// Supplying a native builder preserves custom model scopes and connection selection.
    pub fn teams<T: Model>(&self, query: Builder<T>) -> Result<Builder<T>> {
        let roles = R::query()
            .filter(R::GUARD.eq(self.subject.guard.clone()))
            .select_column(R::META.key);
        let teams = db::table(R::MODEL_ROLES)
            .filter(
                col("model_type").eq(self.subject.model_type.clone())
                    & col(R::MODEL_MORPH_KEY).eq(self.subject.id.clone())
                    & col("guard_name").eq(self.subject.guard.clone())
                    & col(R::TEAM_FOREIGN_KEY).ne("")
                    & col(R::ROLE_PIVOT_KEY).is_in(roles),
            )
            .select([R::TEAM_FOREIGN_KEY]);
        let query = query.filter(T::META.key.is_in(teams));
        Ok(if self.registrar.config.teams {
            query
        } else {
            query.filter(T::META.key.is_in(Vec::<T::Key>::new()))
        })
    }

    pub async fn get_direct_permissions(&self) -> Result<Vec<R::Permission>> {
        let ids: Vec<R::Key> = self
            .assignments(R::Permission::MODEL_PERMISSIONS)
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

    pub async fn has_role(&self, role: impl Into<Identifier<R::Key>>) -> Result<bool> {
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
        self.assignments(R::MODEL_ROLES)
            .filter(col(R::ROLE_PIVOT_KEY).eq(role.grant_key()))
            .exists()
            .await
    }

    pub async fn get_role_names(&self) -> Result<Vec<String>> {
        Ok(self
            .roles()
            .await?
            .into_iter()
            .map(|role| role.grant_name().to_owned())
            .collect())
    }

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

    pub async fn has_exact_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        let mut desired = BTreeSet::new();
        for role in roles {
            let role = role.into();
            if !self.has_role(role.clone()).await? {
                return Ok(false);
            }
            desired.insert(
                self.registrar
                    .find_role(role, &self.subject.guard, self.subject.team_id.as_deref())
                    .await?
                    .grant_key(),
            );
        }
        Ok(self
            .roles()
            .await?
            .into_iter()
            .map(|role| role.grant_key())
            .collect::<BTreeSet<_>>()
            == desired)
    }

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

    pub async fn has_direct_permission(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<bool> {
        let permission = self
            .registrar
            .find_permission(permission, &self.subject.guard)
            .await?;
        self.assignments(R::Permission::MODEL_PERMISSIONS)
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

    pub async fn assign_role(&self, role: impl Into<Identifier<R::Key>>) -> Result<()> {
        self.assign_roles([role.into()]).await
    }
    pub async fn assign_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_roles(roles.into_iter().map(Into::into).collect(), false, false)
            .await
    }
    pub async fn sync_roles(
        &self,
        roles: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_roles(roles.into_iter().map(Into::into).collect(), true, false)
            .await
    }
    pub async fn remove_role(&self, role: impl Into<Identifier<R::Key>>) -> Result<()> {
        self.change_roles(vec![role.into()], false, true).await
    }
    async fn change_roles(
        &self,
        roles: Vec<Identifier<R::Key>>,
        sync: bool,
        remove: bool,
    ) -> Result<()> {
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
            self.change(R::MODEL_ROLES, R::ROLE_PIVOT_KEY, ids, sync, remove)
                .await
        })
        .await
    }

    pub async fn give_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.give_permissions_to([permission.into()]).await
    }
    pub async fn give_permissions_to(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_permissions(
            permissions.into_iter().map(Into::into).collect(),
            false,
            false,
        )
        .await
    }
    pub async fn sync_permissions(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<()> {
        self.change_permissions(
            permissions.into_iter().map(Into::into).collect(),
            true,
            false,
        )
        .await
    }
    pub async fn revoke_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.change_permissions(vec![permission.into()], false, true)
            .await
    }
    async fn change_permissions(
        &self,
        permissions: Vec<Identifier<R::Key>>,
        sync: bool,
        remove: bool,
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
                sync,
                remove,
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
        sync: bool,
        remove: bool,
    ) -> Result<()> {
        let before: BTreeSet<R::Key> = if self.registrar.config.events_enabled {
            self.assignments(table)
                .pluck(foreign)
                .await?
                .into_iter()
                .collect()
        } else {
            BTreeSet::new()
        };
        if sync {
            self.assignments(table).delete().await?;
        }
        for id in ids {
            if remove {
                self.assignments(table)
                    .filter(col(foreign).eq(id))
                    .delete()
                    .await?;
            } else {
                let values = db::values! {
                    model_type: self.subject.model_type.clone(),
                    guard_name: self.subject.guard.clone(),
                }
                .set(R::MODEL_MORPH_KEY, self.subject.id.clone())
                .set(
                    R::TEAM_FOREIGN_KEY,
                    self.subject.team_id.clone().unwrap_or_default(),
                )
                .set(foreign, id);
                db::table(table).insert_or_ignore(values).await?;
            }
        }
        if self.registrar.config.events_enabled {
            let after: BTreeSet<R::Key> = self
                .assignments(table)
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

impl Role {
    /// Grant through Laravel's actual many-to-many relation, checking both persisted guards.
    pub async fn give_permission_to(&self, permission: &Permission) -> Result<()> {
        laravel::resolve::<PermissionRegistrar>()
            .await?
            .role(self)
            .await?
            .give_permission_to(permission)
            .await
    }

    pub async fn give_permissions_to(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier>>,
    ) -> Result<()> {
        laravel::resolve::<PermissionRegistrar>()
            .await?
            .role(self)
            .await?
            .give_permissions_to(permissions)
            .await
    }

    pub async fn revoke_permission_to(&self, permission: &Permission) -> Result<()> {
        laravel::resolve::<PermissionRegistrar>()
            .await?
            .role(self)
            .await?
            .revoke_permission_to(permission)
            .await
    }

    pub async fn sync_permissions(&self, permissions: &[Permission]) -> Result<()> {
        laravel::resolve::<PermissionRegistrar>()
            .await?
            .role(self)
            .await?
            .sync_permissions(permissions.iter())
            .await
    }
}
