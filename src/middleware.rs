use crate::{Registrar, Role, RoleModel, Subject};
use laravel::{
    auth::Authenticatable,
    http::{Middleware, Next, Request, Response},
    model::Model,
};
use std::marker::PhantomData;

/// Predicate applied to the authenticated user's grants. Names within a predicate are ORed.
#[derive(Debug, Clone, Copy)]
pub enum MiddlewareKind {
    /// Require any listed role.
    Role,
    /// Require any listed direct or inherited permission.
    Permission,
    /// Require any listed role or permission.
    RoleOrPermission,
}

/// Install after Laravel's `Authenticate` (or `Authenticate::via`). This never authenticates
/// a user from a caller-supplied ID or from a header itself.
#[derive(Debug, Clone)]
#[must_use]
pub struct PermissionMiddleware<U, R: RoleModel = Role> {
    registrar: Registrar<R>,
    names: Vec<String>,
    kind: MiddlewareKind,
    guard: String,
    team: Option<String>,
    user: PhantomData<fn() -> U>,
}

impl<U, R: RoleModel> PermissionMiddleware<U, R> {
    /// Use the registrar's default guard. An empty name list denies every user.
    pub fn new(
        registrar: Registrar<R>,
        kind: MiddlewareKind,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let guard = registrar.config().default_guard.clone();
        Self {
            registrar,
            names: names.into_iter().map(Into::into).collect(),
            kind,
            guard,
            team: None,
            user: PhantomData,
        }
    }

    /// Selects a permission namespace, not a Laravel authentication guard.
    pub fn guard(mut self, guard: impl Into<String>) -> Self {
        self.guard = guard.into();
        self
    }

    /// Use only a team the application has validated for this route.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Accept scalar keys and borrowed strings in fluent calls"
    )]
    pub fn team(mut self, team: impl ToString) -> Self {
        self.team = Some(team.to_string());
        self
    }
}

impl<U: Model + Authenticatable, R: RoleModel> Middleware for PermissionMiddleware<U, R>
where
    U::Id: ToString,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let model = request
            .user::<U>()
            .await?
            .ok_or_else(|| laravel::abort(401))?;
        let mut subject = Subject::for_model(&model, &self.guard);
        subject.team_id = self.team.clone();
        let user = self.registrar.user(subject)?;
        for name in &self.names {
            if matches!(
                self.kind,
                MiddlewareKind::Role | MiddlewareKind::RoleOrPermission
            ) && user.has_role(name.as_str()).await?
            {
                return Ok(next.run(request).await);
            }
            if matches!(
                self.kind,
                MiddlewareKind::Permission | MiddlewareKind::RoleOrPermission
            ) && user.check_permission_to(name.as_str()).await?
            {
                return Ok(next.run(request).await);
            }
        }
        let config = self.registrar.config();
        let display = match self.kind {
            MiddlewareKind::Role => config.display_role_in_exception,
            MiddlewareKind::Permission => config.display_permission_in_exception,
            MiddlewareKind::RoleOrPermission => {
                config.display_role_in_exception && config.display_permission_in_exception
            }
        };
        if display {
            return Err(laravel::abort_with(
                403,
                format!("Required roles or permissions: {}.", self.names.join(", ")),
            ));
        }
        Err(laravel::abort(403))
    }
}
