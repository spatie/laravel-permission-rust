use crate::{Error, GrantModel, Identifier, Registrar, Result, RoleModel, Subject};
use laravel::db::{self, col};
use laravel::model::Model;
use std::collections::{BTreeMap, BTreeSet};

/// Operations on a persisted role, using its native permission relation and user pivots.
#[derive(Debug)]
pub struct RoleAssignments<'a, R: RoleModel> {
    registrar: &'a Registrar<R>,
    role: R,
}

#[derive(db::FromRow)]
pub(crate) struct Assignment {
    pub model_type: String,
    pub model_id: String,
    pub guard_name: String,
    pub team_id: String,
}

impl Assignment {
    pub fn subject(self) -> Subject {
        Subject {
            model_type: self.model_type,
            id: self.model_id,
            guard: self.guard_name,
            team_id: (!self.team_id.is_empty()).then_some(self.team_id),
        }
    }
}

impl<R: RoleModel> Registrar<R> {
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

    pub async fn permissions(&self) -> Result<Vec<R::Permission>> {
        self.persisted()
            .await?
            .permission_relation()
            .query()
            .get()
            .await
    }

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

    pub async fn revoke_permission_to(
        &self,
        permission: impl Into<Identifier<R::Key>>,
    ) -> Result<()> {
        self.change_permissions(vec![permission.into()], false, true)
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

    async fn change_permissions(
        &self,
        permissions: Vec<Identifier<R::Key>>,
        sync: bool,
        remove: bool,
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
            let mut desired = if sync { BTreeMap::new() } else { existing };
            for permission in permissions {
                let permission = self
                    .registrar
                    .find_permission(permission, role.grant_guard())
                    .await?;
                let id = permission.grant_key();
                if remove {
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
                subject.team_id =
                    (!R::TEAM.get(&role).is_empty()).then(|| R::TEAM.get(&role).clone());
                crate::events::changed(
                    subject,
                    "permission_id",
                    after.difference(&before).cloned().collect(),
                    before.difference(&after).cloned().collect(),
                )
                .await?;
            }
            Ok(())
        })
        .await
    }

    fn assignments(&self, team: Option<&str>) -> Result<db::Builder> {
        Ok(db::table(R::MODEL_ROLES).filter(
            col(R::ROLE_PIVOT_KEY).eq(self.role.grant_key())
                & col("guard_name").eq(self.role.grant_guard())
                & col(R::TEAM_FOREIGN_KEY).eq(self.registrar.team(team)?),
        ))
    }

    pub async fn models(&self, model_type: &str, team: Option<&str>) -> Result<Vec<Subject>> {
        self.persisted().await?;
        let assignments: Vec<Assignment> = self
            .assignments(team)?
            .filter(col("model_type").eq(model_type))
            .select((
                "model_type",
                col(R::MODEL_MORPH_KEY).alias("model_id"),
                "guard_name",
                col(R::TEAM_FOREIGN_KEY).alias("team_id"),
            ))
            .order_by(R::MODEL_MORPH_KEY)
            .get()
            .await?;
        Ok(assignments.into_iter().map(Assignment::subject).collect())
    }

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

    pub async fn assign_to_models(&self, subjects: &[Subject]) -> Result<()> {
        db::transaction(async |_| {
            for subject in subjects {
                self.registrar
                    .user(subject.clone())?
                    .assign_role(self.role.identifier())
                    .await?;
            }
            Ok(())
        })
        .await
    }

    pub async fn remove_from_models(&self, subjects: &[Subject]) -> Result<()> {
        db::transaction(async |_| {
            for subject in subjects {
                self.registrar
                    .user(subject.clone())?
                    .remove_role(self.role.identifier())
                    .await?;
            }
            Ok(())
        })
        .await
    }

    /// Replace this role's assignments in one team, across all application morph types.
    /// Other roles, guards and teams are untouched. An empty list clears this team only.
    pub async fn sync_models(&self, subjects: &[Subject], team: Option<&str>) -> Result<()> {
        self.registrar.team(team)?;
        for subject in subjects {
            if subject.team_id.as_deref() != team {
                return Err(
                    Error::Invalid("sync models must belong to the selected team".into()).into(),
                );
            }
        }
        db::transaction(async |_| {
            self.assign_to_models(subjects).await?;
            let existing: Vec<Assignment> = self
                .assignments(team)?
                .select((
                    "model_type",
                    col(R::MODEL_MORPH_KEY).alias("model_id"),
                    "guard_name",
                    col(R::TEAM_FOREIGN_KEY).alias("team_id"),
                ))
                .get()
                .await?;
            for assignment in existing {
                let subject = assignment.subject();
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
        })
        .await
    }
}
