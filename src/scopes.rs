use crate::{GrantModel, Identifier, PermissionModel, Registrar, Result, Role, RoleModel};
use laravel::{
    db::{self, Builder, col},
    model::Model,
};
use std::collections::{BTreeMap, BTreeSet};

/// Guard and team context for native model queries.
#[derive(Debug, Clone, Copy)]
pub struct Scope<'a> {
    /// Authorization namespace.
    pub guard: &'a str,
    /// Trusted team context, or `None` for the global context.
    pub team: Option<&'a str>,
}

/// A native model with its batch-loaded, context-scoped grants.
#[derive(Debug)]
pub struct ModelRelations<M, R: RoleModel = Role> {
    /// The application model selected by the supplied query.
    pub model: M,
    /// Assigned roles visible in the guard and team context.
    pub roles: Vec<R>,
    /// Direct permissions; inherited permissions remain available through the roles.
    pub permissions: Vec<R::Permission>,
}

#[derive(db::FromRow)]
struct Link<K> {
    model_id: String,
    grant_id: K,
}

impl<R: RoleModel> Registrar<R> {
    /// Filter native application models by role membership in any selected team.
    /// Direct permissions alone do not make a model a member of a team.
    pub fn query_team<M: Model>(
        &self,
        guard: &str,
        teams: impl IntoIterator<Item = impl ToString>,
        without: bool,
        query: Builder<M>,
    ) -> Result<Builder<M>> {
        if !self.config.teams {
            return Err(crate::Error::TeamsNotEnabled.into());
        }
        let teams: Vec<_> = teams.into_iter().map(|id| id.to_string()).collect();
        for team in &teams {
            self.team(Some(team))?;
        }
        let roles = R::query()
            .filter(R::GUARD.eq(guard))
            .select_column(R::META.key);
        let assigned = db::table(R::MODEL_ROLES)
            .filter(
                col("model_type").eq(M::META.morph)
                    & col("guard_name").eq(guard)
                    & col(R::TEAM_FOREIGN_KEY).is_in(teams)
                    & col(R::ROLE_PIVOT_KEY).is_in(roles),
            )
            .select([R::MODEL_MORPH_KEY]);
        let condition = M::META.key.is_in(assigned);
        Ok(query.filter(if without { !condition } else { condition }))
    }

    fn scoped_assignments<M: Model>(&self, scope: &Scope<'_>, table: &str) -> Result<Builder> {
        Ok(db::table(table).filter(
            col("model_type").eq(M::META.morph)
                & col("guard_name").eq(scope.guard)
                & col(R::TEAM_FOREIGN_KEY).eq(self.team(scope.team)?),
        ))
    }

    /// Add a role predicate to a native model builder, preserving filters, order and pagination.
    pub async fn query_role<M: Model>(
        &self,
        scope: &Scope<'_>,
        roles: &[Identifier<R::Key>],
        without: bool,
        query: Builder<M>,
    ) -> Result<Builder<M>> {
        let mut ids = Vec::new();
        for role in roles {
            ids.push(
                self.find_role(role.clone(), scope.guard, scope.team)
                    .await?
                    .grant_key(),
            );
        }
        let assigned = self
            .scoped_assignments::<M>(scope, R::MODEL_ROLES)?
            .filter(col(R::ROLE_PIVOT_KEY).is_in(ids))
            .select([R::MODEL_MORPH_KEY]);
        let condition = M::META.key.is_in(assigned);
        Ok(query.filter(if without { !condition } else { condition }))
    }

    /// Select models without any visible role in the guard and team context.
    pub fn query_without_roles<M: Model>(
        &self,
        scope: &Scope<'_>,
        query: Builder<M>,
    ) -> Result<Builder<M>> {
        let roles = R::query()
            .filter(
                R::GUARD.eq(scope.guard) & (R::TEAM.eq("") | R::TEAM.eq(self.team(scope.team)?)),
            )
            .select_column(R::META.key);
        let assigned = self
            .scoped_assignments::<M>(scope, R::MODEL_ROLES)?
            .filter(col(R::ROLE_PIVOT_KEY).is_in(roles))
            .select([R::MODEL_MORPH_KEY]);
        Ok(query.filter(!M::META.key.is_in(assigned)))
    }

    /// Match direct or role-inherited persisted permissions. Multiple permissions are ORed.
    pub async fn query_permission<M: Model>(
        &self,
        scope: &Scope<'_>,
        permissions: &[Identifier<R::Key>],
        without: bool,
        query: Builder<M>,
    ) -> Result<Builder<M>> {
        let mut ids = Vec::new();
        for permission in permissions {
            ids.push(
                self.find_permission(permission.clone(), scope.guard)
                    .await?
                    .grant_key(),
            );
        }
        let direct = self
            .scoped_assignments::<M>(scope, R::Permission::MODEL_PERMISSIONS)?
            .filter(col(R::PERMISSION_PIVOT_KEY).is_in(ids.clone()))
            .select([R::MODEL_MORPH_KEY]);
        let role_ids = db::table(R::ROLE_PERMISSIONS)
            .filter(col(R::PERMISSION_PIVOT_KEY).is_in(ids))
            .select([R::ROLE_PIVOT_KEY]);
        let roles = R::query()
            .filter(
                R::META.key.is_in(role_ids)
                    & R::GUARD.eq(scope.guard)
                    & (R::TEAM.eq("") | R::TEAM.eq(self.team(scope.team)?)),
            )
            .select_column(R::META.key);
        let inherited = self
            .scoped_assignments::<M>(scope, R::MODEL_ROLES)?
            .filter(col(R::ROLE_PIVOT_KEY).is_in(roles))
            .select([R::MODEL_MORPH_KEY]);
        let condition = M::META.key.is_in(direct) | M::META.key.is_in(inherited);
        Ok(query.filter(if without { !condition } else { condition }))
    }

    /// Batch load direct permissions and roles for the models selected by a native builder.
    pub async fn models_with_relations<M: Model>(
        &self,
        scope: &Scope<'_>,
        query: Builder<M>,
    ) -> Result<Vec<ModelRelations<M, R>>> {
        let models = query.get().await?;
        let ids: Vec<_> = models
            .iter()
            .map(|model| M::META.key.get(model).to_string())
            .collect();
        let mut links = Vec::new();
        for (table, foreign) in [
            (R::MODEL_ROLES, R::ROLE_PIVOT_KEY),
            (R::Permission::MODEL_PERMISSIONS, R::PERMISSION_PIVOT_KEY),
        ] {
            let rows: Vec<Link<R::Key>> = self
                .scoped_assignments::<M>(scope, table)?
                .filter(col(R::MODEL_MORPH_KEY).is_in(ids.clone()))
                .select((
                    col(R::MODEL_MORPH_KEY).alias("model_id"),
                    col(foreign).alias("grant_id"),
                ))
                .get()
                .await?;
            let mut by_model: BTreeMap<String, BTreeSet<R::Key>> = BTreeMap::new();
            for row in rows {
                by_model
                    .entry(row.model_id)
                    .or_default()
                    .insert(row.grant_id);
            }
            links.push(by_model);
        }
        let role_links = &links[0];
        let permission_links = &links[1];
        let role_ids: Vec<_> = role_links.values().flatten().cloned().collect();
        let permission_ids: Vec<_> = permission_links.values().flatten().cloned().collect();
        let roles = R::query()
            .filter(
                R::META.key.is_in(role_ids)
                    & R::GUARD.eq(scope.guard)
                    & (R::TEAM.eq("") | R::TEAM.eq(self.team(scope.team)?)),
            )
            .order_by(R::META.key)
            .get()
            .await?;
        let permissions = R::Permission::query()
            .filter(
                R::Permission::META.key.is_in(permission_ids)
                    & R::Permission::GUARD.eq(scope.guard),
            )
            .order_by(R::Permission::META.key)
            .get()
            .await?;
        Ok(models
            .into_iter()
            .map(|model| {
                let id = M::META.key.get(&model).to_string();
                ModelRelations {
                    roles: roles
                        .iter()
                        .filter(|role| {
                            role_links
                                .get(&id)
                                .is_some_and(|keys| keys.contains(&role.grant_key()))
                        })
                        .cloned()
                        .collect(),
                    permissions: permissions
                        .iter()
                        .filter(|permission| {
                            permission_links
                                .get(&id)
                                .is_some_and(|keys| keys.contains(&permission.grant_key()))
                        })
                        .cloned()
                        .collect(),
                    model,
                }
            })
            .collect())
    }
}
