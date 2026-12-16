use crate::{
    Error, GrantModel, Identifier, Permission, Registrar, Result, Role, RoleModel, Subject,
    TeamRole,
};
use laravel::db::{self, col};
use laravel::model::Model;
use std::collections::{BTreeMap, BTreeSet};

/// Operations on a persisted role, using its native permission relation and user pivots.
#[derive(Debug)]
pub struct RoleAssignments<'a, R: RoleModel> {
    registrar: &'a Registrar<R>,
    role: R,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    Attach,
    Detach,
    Sync,
}

#[derive(db::FromRow)]
pub(crate) struct Assignment<K> {
    pub model_type: String,
    pub model_id: K,
}

impl<K: ToString> Assignment<K> {
    pub fn subject(self, guard: &str, team: Option<&str>) -> Subject {
        Subject {
            model_type: self.model_type,
            id: self.model_id.to_string(),
            guard: guard.into(),
            team_id: team.map(str::to_owned),
        }
    }
}

impl<R: RoleModel> Registrar<R> {
    /// Reload a role and return its permission and model-assignment operations.
    pub async fn role(&self, role: &R) -> Result<RoleAssignments<'_, R>> {
        let persisted = R::query()
            .filter(R::META.key.eq(role.grant_key()))
            .first_or_fail()
            .await?;
        crate::registrar::guard_matches(persisted.grant_guard(), role.grant_guard())?;
        Ok(RoleAssignments {
            registrar: self,
            role: persisted,
        })
    }
}

impl<R: RoleModel> RoleAssignments<'_, R> {
    async fn persisted(&self) -> Result<R> {
        Ok(self.registrar.role(&self.role).await?.role)
    }

    /// Load permissions through the role's native relation, rechecking the persisted role.
    pub async fn permissions(&self) -> Result<Vec<R::Permission>> {
        self.persisted()
            .await?
            .permission_relation()
            .query()
            .get()
            .await
    }

    /// Check a persisted permission or wildcard ability. Unknown exact permissions error.
    pub async fn has_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<bool> {
        let role = self.persisted().await?;
        let permission = permission.into();
        if self.registrar.config.enable_wildcard_permission {
            let name = match permission {
                Identifier::Name(name) => name,
                identifier => self
                    .registrar
                    .find_permission(identifier, role.grant_guard())
                    .await?
                    .grant_name()
                    .to_owned(),
            };
            self.registrar.config.wildcard.validate(&name)?;
            let ids = db::table(R::ROLE_PERMISSIONS)
                .filter(col(R::ROLE_PIVOT_KEY).eq(role.grant_key()))
                .select([R::PERMISSION_PIVOT_KEY]);
            let assigned = R::Permission::query()
                .filter(
                    R::Permission::META.key.is_in(ids)
                        & R::Permission::GUARD.eq(role.grant_guard()),
                )
                .get()
                .await?;
            for assigned in assigned {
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
            .find_permission(permission, role.grant_guard())
            .await?;
        Ok(self
            .permissions()
            .await?
            .iter()
            .any(|assigned| assigned.grant_key() == permission.grant_key()))
    }

    /// Check whether any permission is granted. An empty input returns false.
    pub async fn has_any_permission(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for permission in permissions {
            if self.has_permission_to(permission).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Check whether every permission is granted. An empty input returns true.
    pub async fn has_all_permissions(
        &self,
        permissions: impl IntoIterator<Item = impl Into<Identifier<R::Key>>>,
    ) -> Result<bool> {
        for permission in permissions {
            if !self.has_permission_to(permission).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Attach a permission idempotently, validating its persisted guard.
    pub async fn give_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.give_permissions_to([permission.into()]).await
    }

    /// Attach permissions atomically, retaining existing grants.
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

    /// Detach an existing permission without changing other grants.
    pub async fn revoke_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.change_permissions(vec![permission.into()], Change::Detach)
            .await
    }

    /// Atomically replace permissions. An empty input removes all grants.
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

    async fn change_permissions(
        &self,
        permissions: Vec<Identifier<R::Key>>,
        change: Change,
    ) -> Result<()> {
        db::transaction(async |_| {
            let role = self.persisted().await?;
            let existing: BTreeMap<_, _> = self
                .permissions()
                .await?
                .into_iter()
                .map(|permission| (permission.grant_key(), permission))
                .collect();
            let before: BTreeSet<_> = existing.keys().cloned().collect();
            let mut desired = if change == Change::Sync {
                BTreeMap::new()
            } else {
                existing
            };
            for permission in permissions {
                let permission = self
                    .registrar
                    .find_permission(permission, role.grant_guard())
                    .await?;
                let id = permission.grant_key();
                if change == Change::Detach {
                    desired.remove(&id);
                } else {
                    desired.insert(id, permission);
                }
            }
            let after: BTreeSet<_> = desired.keys().cloned().collect();
            role.permission_relation()
                .sync(desired.into_values().collect::<Vec<_>>())
                .await?;
            if self.registrar.config.events_enabled {
                let mut subject = Subject::new(R::META.morph, role.grant_key(), role.grant_guard());
                subject.team_id = role.team_id();
                crate::events::changed(
                    subject,
                    "permission_id",
                    after.difference(&before).cloned().collect(),
                    before.difference(&after).cloned().collect(),
                )
                .await?;
            }
            self.registrar.forget_php_cache().await
        })
        .await
    }

    fn assignments(&self, team: Option<&str>) -> Result<db::Builder> {
        self.registrar.team_assignments(
            db::table(R::MODEL_ROLES).filter(col(R::ROLE_PIVOT_KEY).eq(self.role.grant_key())),
            team,
        )
    }

    /// List assigned subjects of one morph type in the selected team, ordered by model ID.
    pub async fn models(&self, model_type: &str, team: Option<&str>) -> Result<Vec<Subject>> {
        self.persisted().await?;
        let assignments: Vec<Assignment<R::ModelKey>> = self
            .assignments(team)?
            .filter(col("model_type").eq(model_type))
            .select(("model_type", col(R::MODEL_MORPH_KEY).alias("model_id")))
            .order_by(R::MODEL_MORPH_KEY)
            .get()
            .await?;
        Ok(assignments
            .into_iter()
            .map(|row| row.subject(self.role.grant_guard(), team))
            .collect())
    }

    /// Attach this role to trusted model IDs in one team, without checking model existence.
    pub async fn assign_to_model_ids(
        &self,
        ids: impl IntoIterator<Item = impl ToString>,
        model_type: &str,
        team: Option<&str>,
    ) -> Result<()> {
        let subjects: Vec<_> = ids
            .into_iter()
            .map(|id| {
                let mut subject = Subject::new(model_type, id, self.role.grant_guard());
                subject.team_id = team.map(str::to_owned);
                subject
            })
            .collect();
        self.assign_to_models(&subjects).await
    }

    /// Attach this role to trusted subjects atomically. All guards must match.
    pub async fn assign_to_models(&self, subjects: &[Subject]) -> Result<()> {
        Box::pin(db::transaction(async |_| {
            for subject in subjects {
                self.registrar
                    .user(subject.clone())?
                    .assign_role(self.role.identifier())
                    .await?;
            }
            Ok(())
        }))
        .await
    }

    /// Detach this role from the selected subjects atomically, leaving other roles untouched.
    pub async fn remove_from_models(&self, subjects: &[Subject]) -> Result<()> {
        Box::pin(db::transaction(async |_| {
            for subject in subjects {
                self.registrar
                    .user(subject.clone())?
                    .remove_role(self.role.identifier())
                    .await?;
            }
            Ok(())
        }))
        .await
    }

    /// Replace this role's assignments in one team, across all application morph types.
    /// Other roles, guards and teams are untouched. An empty list clears this team only.
    pub async fn sync_models(&self, subjects: &[Subject], team: Option<&str>) -> Result<()> {
        self.registrar.team(team)?;
        for subject in subjects {
            if subject.team_id.as_deref() != team {
                return Err(Error::TeamDoesNotMatch.into());
            }
        }
        Box::pin(db::transaction(async |_| {
            // Keep the nested transaction future off callers' limited stacks.
            Box::pin(self.assign_to_models(subjects)).await?;
            let existing: Vec<Assignment<R::ModelKey>> = self
                .assignments(team)?
                .select(("model_type", col(R::MODEL_MORPH_KEY).alias("model_id")))
                .get()
                .await?;
            for assignment in existing {
                let subject = assignment.subject(self.role.grant_guard(), team);
                if !subjects.iter().any(|desired| {
                    desired.model_type == subject.model_type && desired.id == subject.id
                }) {
                    self.registrar
                        .user(subject)?
                        .remove_role(self.role.identifier())
                        .await?;
                }
            }
            Ok(())
        }))
        .await
    }
}

macro_rules! role_helpers {
    ($role:ty) => {
        impl $role {
            /// Grant a permission model, name or ID, checking both persisted guards.
            pub async fn give_permission_to(
                &self,
                permission: impl Into<Identifier>,
            ) -> Result<()> {
                laravel::resolve::<Registrar<Self>>()
                    .await?
                    .role(self)
                    .await?
                    .give_permission_to(permission)
                    .await
            }

            /// Attach permissions using the application's configured default-model registrar.
            pub async fn give_permissions_to(
                &self,
                permissions: impl IntoIterator<Item = impl Into<Identifier>>,
            ) -> Result<()> {
                laravel::resolve::<Registrar<Self>>()
                    .await?
                    .role(self)
                    .await?
                    .give_permissions_to(permissions)
                    .await
            }

            /// Detach a permission model, name or ID using the configured default-model registrar.
            pub async fn revoke_permission_to(
                &self,
                permission: impl Into<Identifier>,
            ) -> Result<()> {
                laravel::resolve::<Registrar<Self>>()
                    .await?
                    .role(self)
                    .await?
                    .revoke_permission_to(permission)
                    .await
            }

            /// Replace permissions using the application's configured default-model registrar.
            pub async fn sync_permissions(&self, permissions: &[Permission]) -> Result<()> {
                laravel::resolve::<Registrar<Self>>()
                    .await?
                    .role(self)
                    .await?
                    .sync_permissions(permissions.iter())
                    .await
            }
        }
    };
}
role_helpers!(Role);
role_helpers!(TeamRole);
