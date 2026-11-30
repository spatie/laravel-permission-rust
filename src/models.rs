use laravel::{
    auth::Authenticatable,
    db::{
        Builder,
        schema::{Blueprint, ColumnDefinition},
    },
    model::{BelongsToMany, Column, ManyToMany, Model, ModelKey, create, model},
};

/// Native model key types supported by the package's migration builder.
pub trait PermissionKey: ModelKey + Ord {
    fn column<'a>(table: &'a mut Blueprint, name: &str, primary: bool) -> &'a mut ColumnDefinition;
}

impl PermissionKey for i64 {
    fn column<'a>(table: &'a mut Blueprint, name: &str, primary: bool) -> &'a mut ColumnDefinition {
        let column = table.big_integer(name);
        if primary {
            column.auto_increment();
        }
        column
    }
}

macro_rules! text_key {
    ($key:ty, $column:ident) => {
        impl PermissionKey for $key {
            fn column<'a>(
                table: &'a mut Blueprint,
                name: &str,
                primary: bool,
            ) -> &'a mut ColumnDefinition {
                let column = table.$column(name);
                if primary {
                    column.primary();
                }
                column
            }
        }
    };
}
text_key!(laravel::str::Uuid, uuid);
text_key!(laravel::str::Ulid, ulid);
text_key!(String, string);

/// Bind the package to an application's actual Laravel model and typed columns.
pub trait GrantModel: Model<Key: PermissionKey> + std::fmt::Debug {
    const NAME: Column<Self, String>;
    const GUARD: Column<Self, String>;
    fn query() -> Builder<Self>;
    fn additional_columns(_table: &mut Blueprint) {}

    fn grant_key(&self) -> Self::Key {
        Self::META.key.get(self).clone()
    }
    fn grant_name(&self) -> &str {
        Self::NAME.get(self)
    }
    fn grant_guard(&self) -> &str {
        Self::GUARD.get(self)
    }
}

pub trait PermissionModel: GrantModel + laravel::model::IntoKeys<Self> {
    const MODEL_PERMISSIONS: &'static str = "model_has_permissions";
    fn create_permission(
        name: &str,
        guard: &str,
    ) -> impl Future<Output = laravel::Result<Self>> + Send;
    fn identifier(&self) -> Identifier<Self::Key> {
        Identifier::Permission {
            id: self.grant_key(),
            guard: self.grant_guard().into(),
        }
    }
}

pub trait RoleModel: GrantModel {
    type Permission: PermissionModel<Key = Self::Key>;
    const TEAM: Column<Self, String>;
    const MODEL_ROLES: &'static str = "model_has_roles";
    const ROLE_PERMISSIONS: &'static str = "role_has_permissions";
    const ROLE_PIVOT_KEY: &'static str = "role_id";
    const PERMISSION_PIVOT_KEY: &'static str = "permission_id";
    const MODEL_MORPH_KEY: &'static str = "model_id";
    const TEAM_FOREIGN_KEY: &'static str = "team_id";
    fn create_role(
        name: &str,
        guard: &str,
        team: &str,
    ) -> impl Future<Output = laravel::Result<Self>> + Send;
    fn permission_relation(&self) -> ManyToMany<Self, Self::Permission>;
    fn identifier(&self) -> Identifier<Self::Key> {
        Identifier::Role {
            id: self.grant_key(),
            guard: self.grant_guard().into(),
        }
    }
}

/// A persisted permission. Use the real ORM for queries and model lifecycle events.
#[model(table = "permissions")]
pub struct Permission {
    pub id: i64,
    pub name: String,
    pub guard_name: String,
    #[belongs_to_many(
        table = "role_has_permissions",
        foreign_join_key = "permission_id",
        related_join_key = "role_id"
    )]
    pub roles: BelongsToMany<Role>,
}

/// A persisted role; an empty team ID denotes a global role.
#[model(table = "roles")]
pub struct Role {
    pub id: i64,
    pub name: String,
    pub guard_name: String,
    pub team_id: String,
    #[belongs_to_many(
        table = "role_has_permissions",
        foreign_join_key = "role_id",
        related_join_key = "permission_id"
    )]
    pub permissions: BelongsToMany<Permission>,
}

impl GrantModel for Role {
    const NAME: Column<Self, String> = Self::name;
    const GUARD: Column<Self, String> = Self::guard_name;
    fn query() -> Builder<Self> {
        Self::query()
    }
}
impl RoleModel for Role {
    type Permission = Permission;
    const TEAM: Column<Self, String> = Self::team_id;
    async fn create_role(name: &str, guard: &str, team: &str) -> laravel::Result<Self> {
        create!(Role {
            name,
            guard_name: guard,
            team_id: team
        })
        .await
    }
    fn permission_relation(&self) -> ManyToMany<Self, Permission> {
        self.permissions()
    }
}
impl GrantModel for Permission {
    const NAME: Column<Self, String> = Self::name;
    const GUARD: Column<Self, String> = Self::guard_name;
    fn query() -> Builder<Self> {
        Self::query()
    }
}
impl PermissionModel for Permission {
    async fn create_permission(name: &str, guard: &str) -> laravel::Result<Self> {
        create!(Permission {
            name,
            guard_name: guard
        })
        .await
    }
}

/// Strings are names; typed keys use `Id`. Model arguments are reloaded before use.
#[derive(Debug, Clone)]
pub enum Identifier<K = i64> {
    Name(String),
    Id(K),
    Role { id: K, guard: String },
    Permission { id: K, guard: String },
}

impl<K> From<&str> for Identifier<K> {
    fn from(value: &str) -> Self {
        Self::Name(value.into())
    }
}
impl<K> From<String> for Identifier<K> {
    fn from(value: String) -> Self {
        Self::Name(value)
    }
}
impl From<i64> for Identifier {
    fn from(value: i64) -> Self {
        Self::Id(value)
    }
}
impl From<&Role> for Identifier {
    fn from(value: &Role) -> Self {
        value.identifier()
    }
}
impl From<&Permission> for Identifier {
    fn from(value: &Permission) -> Self {
        value.identifier()
    }
}

/// An authorization identity, not evidence of authentication or team membership.
#[derive(Debug, Clone)]
pub struct Subject {
    pub model_type: String,
    pub id: String,
    pub guard: String,
    pub team_id: Option<String>,
}

impl Subject {
    pub fn new(model_type: impl Into<String>, id: impl ToString, guard: impl Into<String>) -> Self {
        Self {
            model_type: model_type.into(),
            id: id.to_string(),
            guard: guard.into(),
            team_id: None,
        }
    }

    /// Uses the ORM's morph alias and the authenticated model's key.
    pub fn for_model<M: Model + Authenticatable>(model: &M, guard: &str) -> Self
    where
        M::Id: ToString,
    {
        Self::new(M::META.morph, model.auth_id(), guard)
    }

    pub fn for_team(mut self, team: impl ToString) -> Self {
        self.team_id = Some(team.to_string());
        self
    }
}
