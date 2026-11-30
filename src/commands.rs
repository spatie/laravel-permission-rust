//! Register the package's real Laravel console commands for an application account and role model.
use crate::{Error, GrantModel, PermissionModel, Registrar, Result, RoleModel, Subject};
use laravel::{
    auth::Authenticatable,
    console::{Command, Commands, Console, clap},
    db::{self, col},
    model::Model,
};
use std::marker::PhantomData;

/// Register the five permission commands. `U` is the real application account model.
/// The package provider calls this automatically and binds the matching `Registrar<R>`.
/// Manual registration must also bind that registrar in `.with_services`.
pub fn register_commands<U: Model + Authenticatable, R: RoleModel>(commands: &mut Commands)
where
    U::Id: ToString,
{
    commands
        .add::<CreatePermission<R>>()
        .add::<CreateRole<R>>()
        .add::<AssignRole<U, R>>()
        .add::<CacheReset<R>>()
        .add::<Show<R>>();
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "permission:create-permission",
    about = "Create a permission if it does not exist"
)]
struct CreatePermission<R> {
    name: String,
    guard: Option<String>,
    #[arg(skip)]
    model: PhantomData<fn() -> R>,
}

impl<R: RoleModel> Command for CreatePermission<R> {
    async fn handle(self, console: &mut Console) -> Result<u8> {
        let registrar = laravel::resolve::<Registrar<R>>().await?;
        let guard = self
            .guard
            .as_deref()
            .unwrap_or(&registrar.config().default_guard);
        let permission = registrar
            .find_or_create_permission(&self.name, guard)
            .await?;
        console.info(format!(
            "Permission `{}` created or already exists.",
            permission.grant_name()
        ));
        Ok(0)
    }
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "permission:create-role",
    about = "Create a role and grant pipe-separated permissions"
)]
struct CreateRole<R> {
    name: String,
    guard: Option<String>,
    permissions: Option<String>,
    #[arg(long)]
    team_id: Option<String>,
    #[arg(skip)]
    model: PhantomData<fn() -> R>,
}

impl<R: RoleModel> Command for CreateRole<R> {
    async fn handle(self, console: &mut Console) -> Result<u8> {
        let registrar = laravel::resolve::<Registrar<R>>().await?;
        let guard = self
            .guard
            .as_deref()
            .unwrap_or(&registrar.config().default_guard);
        db::transaction(async |_| {
            let role = registrar
                .find_or_create_role(&self.name, guard, self.team_id.as_deref())
                .await?;
            if let Some(names) = self.permissions {
                for name in names.split('|') {
                    let permission = registrar
                        .find_or_create_permission(name.trim(), guard)
                        .await?;
                    registrar
                        .role(&role)
                        .await?
                        .give_permission_to(permission.identifier())
                        .await?;
                }
            }
            Ok(())
        })
        .await?;
        console.info(format!("Role `{}` created or updated.", self.name));
        Ok(0)
    }
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "permission:assign-role",
    about = "Assign a role to a persisted application account"
)]
struct AssignRole<U, R> {
    name: String,
    user_id: String,
    guard: Option<String>,
    #[arg(long)]
    team_id: Option<String>,
    #[arg(skip)]
    model: PhantomData<fn() -> (U, R)>,
}

impl<U: Model + Authenticatable, R: RoleModel> Command for AssignRole<U, R>
where
    U::Id: ToString,
{
    async fn handle(self, console: &mut Console) -> Result<u8> {
        let registrar = laravel::resolve::<Registrar<R>>().await?;
        let guard = self
            .guard
            .as_deref()
            .unwrap_or(&registrar.config().default_guard);
        let mut query =
            db::table(U::META.table).filter(col(U::META.key.name()).eq(self.user_id.clone()));
        if let Some(connection) = U::META.connection {
            query = query.connection(connection);
        }
        let account: U = query
            .first()
            .await?
            .ok_or_else(|| Error::Invalid(format!("User with ID {} not found.", self.user_id)))?;
        let mut subject = Subject::for_model(&account, guard);
        subject.team_id = self.team_id;
        db::transaction(async |_| {
            let user = registrar.user(subject)?;
            let role = registrar
                .find_or_create_role(&self.name, guard, user.subject().team_id.as_deref())
                .await?;
            user.assign_role(role.identifier()).await
        })
        .await?;
        console.info(format!(
            "Role `{}` assigned to user ID {}.",
            self.name, self.user_id
        ));
        Ok(0)
    }
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "permission:cache-reset",
    about = "Clear the permission catalog cache"
)]
struct CacheReset<R> {
    #[arg(skip)]
    model: PhantomData<fn() -> R>,
}

impl<R: RoleModel> Command for CacheReset<R> {
    async fn handle(self, console: &mut Console) -> Result<u8> {
        laravel::resolve::<Registrar<R>>()
            .await?
            .forget_cached_permissions()
            .await?;
        console.info("Permission cache flushed.");
        Ok(0)
    }
}

#[derive(Debug, clap::Parser)]
#[command(
    name = "permission:show",
    about = "List roles and their permissions by guard and team"
)]
struct Show<R> {
    guard: Option<String>,
    #[arg(skip)]
    model: PhantomData<fn() -> R>,
}

impl<R: RoleModel> Command for Show<R> {
    async fn handle(self, console: &mut Console) -> Result<u8> {
        let mut role_query = R::query()
            .order_by(R::GUARD)
            .order_by(R::TEAM)
            .order_by(R::NAME);
        let mut permission_query = R::Permission::query()
            .order_by(R::Permission::GUARD)
            .order_by(R::Permission::NAME);
        if let Some(guard) = self.guard {
            role_query = role_query.filter(R::GUARD.eq(guard.clone()));
            permission_query = permission_query.filter(R::Permission::GUARD.eq(guard));
        }
        let permissions = permission_query.get().await?;
        let mut rows = Vec::new();
        for role in role_query.get().await? {
            let assigned = role.permission_relation().query().get().await?;
            if assigned.is_empty() {
                rows.push([
                    role.grant_guard().into(),
                    R::TEAM.get(&role).clone(),
                    role.grant_name().into(),
                    String::new(),
                ]);
            }
            for permission in assigned {
                rows.push([
                    role.grant_guard().into(),
                    R::TEAM.get(&role).clone(),
                    role.grant_name().into(),
                    permission.grant_name().into(),
                ]);
            }
        }
        for permission in permissions {
            if !rows
                .iter()
                .any(|row| row[0] == permission.grant_guard() && row[3] == permission.grant_name())
            {
                rows.push([
                    permission.grant_guard().into(),
                    String::new(),
                    String::new(),
                    permission.grant_name().into(),
                ]);
            }
        }
        if rows.is_empty() {
            console.info("No roles or permissions found.");
        } else {
            console.table(["Guard", "Team", "Role", "Permission"], rows);
        }
        Ok(0)
    }
}
