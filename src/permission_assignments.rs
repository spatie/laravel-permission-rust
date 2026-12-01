use crate::assignments::Assignment;
use crate::{GrantModel, PermissionModel, Registrar, Result, RoleModel, Subject};
use laravel::db::{self, col};

/// Direct model assignments of a persisted permission, separate from role inheritance.
#[derive(Debug)]
pub struct PermissionAssignments<'a, R: RoleModel> {
    registrar: &'a Registrar<R>,
    permission: R::Permission,
}

impl<R: RoleModel> Registrar<R> {
    /// Reload a permission and return its direct model-assignment operations.
    pub async fn permission(
        &self,
        permission: &R::Permission,
    ) -> Result<PermissionAssignments<'_, R>> {
        Ok(PermissionAssignments {
            registrar: self,
            permission: self
                .find_permission(permission.identifier(), permission.grant_guard())
                .await?,
        })
    }
}

impl<R: RoleModel> PermissionAssignments<'_, R> {
    /// List directly assigned subjects of one morph type and team, ordered by model ID.
    pub async fn models(&self, model_type: &str, team: Option<&str>) -> Result<Vec<Subject>> {
        self.registrar.permission(&self.permission).await?;
        let assignments: Vec<Assignment> = db::table(R::Permission::MODEL_PERMISSIONS)
            .filter(
                col(R::PERMISSION_PIVOT_KEY).eq(self.permission.grant_key())
                    & col("guard_name").eq(self.permission.grant_guard())
                    & col("model_type").eq(model_type)
                    & col(R::TEAM_FOREIGN_KEY).eq(self.registrar.team(team)?),
            )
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

    /// Grant to trusted model IDs atomically, without checking model existence.
    pub async fn assign_to_model_ids(
        &self,
        ids: impl IntoIterator<Item = impl ToString>,
        model_type: &str,
        team: Option<&str>,
    ) -> Result<()> {
        let subjects: Vec<_> = ids
            .into_iter()
            .map(|id| {
                let mut subject = Subject::new(model_type, id, self.permission.grant_guard());
                subject.team_id = team.map(str::to_owned);
                subject
            })
            .collect();
        self.assign_to_models(&subjects).await
    }

    /// Grant directly to trusted subjects atomically. Every subject guard must match.
    pub async fn assign_to_models(&self, subjects: &[Subject]) -> Result<()> {
        db::transaction(async |_| {
            for subject in subjects {
                self.registrar
                    .user(subject.clone())?
                    .give_permission_to(self.permission.identifier())
                    .await?;
            }
            Ok(())
        })
        .await
    }

    /// Revoke direct grants atomically without changing inherited permissions.
    pub async fn remove_from_models(&self, subjects: &[Subject]) -> Result<()> {
        db::transaction(async |_| {
            for subject in subjects {
                self.registrar
                    .user(subject.clone())?
                    .revoke_permission_to(self.permission.identifier())
                    .await?;
            }
            Ok(())
        })
        .await
    }

    /// Replace direct assignments across all morph types in one team only.
    pub async fn sync_models(&self, subjects: &[Subject], team: Option<&str>) -> Result<()> {
        let team = self.registrar.team(team)?;
        for subject in subjects {
            if subject.team_id.as_deref().unwrap_or("") != team {
                return Err(crate::Error::TeamDoesNotMatch.into());
            }
        }
        db::transaction(async |_| {
            self.registrar.permission(&self.permission).await?;
            self.assign_to_models(subjects).await?;
            let existing: Vec<Assignment> = db::table(R::Permission::MODEL_PERMISSIONS)
                .filter(
                    col(R::PERMISSION_PIVOT_KEY).eq(self.permission.grant_key())
                        & col("guard_name").eq(self.permission.grant_guard())
                        & col(R::TEAM_FOREIGN_KEY).eq(team),
                )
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
                    self.remove_from_models(&[subject]).await?;
                }
            }
            Ok(())
        })
        .await
    }
}
