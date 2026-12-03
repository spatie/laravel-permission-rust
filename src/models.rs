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
    /// Parse a trusted subject key for correctly typed database bindings.
    fn parse(value: &str) -> laravel::Result<Self>;
    /// Add a key column, making it the primary key when requested.
    fn column<'a>(table: &'a mut Blueprint, name: &str, primary: bool) -> &'a mut ColumnDefinition;
}

impl PermissionKey for i64 {
    fn parse(value: &str) -> laravel::Result<Self> {
        Ok(value.parse()?)
    }
    fn column<'a>(table: &'a mut Blueprint, name: &str, primary: bool) -> &'a mut ColumnDefinition {
        let column = table.big_integer(name).unsigned();
        if primary {
            column.auto_increment();
        }
        column
    }
}

macro_rules! text_key {
    ($key:ty, $column:ident) => {
        impl PermissionKey for $key {
            fn parse(value: &str) -> laravel::Result<Self> {
                Ok(value.parse()?)
            }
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
    /// Column containing the grant's unique name within its namespace.
    const NAME: Column<Self, String>;
    /// Column containing the authorization guard namespace.
    const GUARD: Column<Self, String>;
    /// Build a native query, including any application-specific visibility scope.
    fn query() -> Builder<Self>;
    /// Extend the package migration with application-owned fields and timestamps.
    fn additional_columns(_table: &mut Blueprint) {}

    /// Copy the persisted key for a query or assignment.
    fn grant_key(&self) -> Self::Key {
        Self::META.key.get(self).clone()
    }
    /// Borrow the grant's name.
    fn grant_name(&self) -> &str {
        Self::NAME.get(self)
    }
    /// Borrow the grant's authorization namespace.
    fn grant_guard(&self) -> &str {
        Self::GUARD.get(self)
    }
}

/// Native permission model and factory used by a selected role model.
pub trait PermissionModel: GrantModel + laravel::model::IntoKeys<Self> {
    /// Polymorphic pivot table for direct user permissions.
    const MODEL_PERMISSIONS: &'static str = "model_has_permissions";
    /// Persist a permission using the native ORM, supplying any application defaults.
    fn create_permission(
        name: &str,
        guard: &str,
    ) -> impl Future<Output = laravel::Result<Self>> + Send;
    /// Identify this permission and retain its guard for validation when reloaded.
    fn identifier(&self) -> Identifier<Self::Key> {
        Identifier::Permission {
            id: self.grant_key(),
            guard: self.grant_guard().into(),
        }
    }
}

/// Native role model, permission relation and pivot schema.
pub trait RoleModel: GrantModel {
    /// Permission model sharing this role model's key type.
    type Permission: PermissionModel<Key = Self::Key>;
    /// Key stored in polymorphic user pivots, independent of role/permission keys.
    type ModelKey: PermissionKey;
    /// Key stored in team columns, independent of user and role keys.
    type TeamKey: PermissionKey;
    /// Nullable team column, absent on models for installations without teams.
    const TEAM: Option<&'static str> = None;
    /// Polymorphic pivot table for user roles.
    const MODEL_ROLES: &'static str = "model_has_roles";
    /// Pivot table joining roles to permissions.
    const ROLE_PERMISSIONS: &'static str = "role_has_permissions";
    /// Role key column in both pivot tables.
    const ROLE_PIVOT_KEY: &'static str = "role_id";
    /// Permission key column in both pivot tables.
    const PERMISSION_PIVOT_KEY: &'static str = "permission_id";
    /// User model key column in polymorphic pivots.
    const MODEL_MORPH_KEY: &'static str = "model_id";
    /// Team key column in polymorphic pivots.
    const TEAM_FOREIGN_KEY: &'static str = "team_id";
    /// Return the role's team key, or `None` for a global role.
    fn team_id(&self) -> Option<String> {
        None
    }
    /// Persist a role using the native ORM; `None` creates a global role.
    fn create_role(
        name: &str,
        guard: &str,
        team: Option<&str>,
    ) -> impl Future<Output = laravel::Result<Self>> + Send;
    /// Native relation using the same pivot names as the constants above.
    fn permission_relation(&self) -> ManyToMany<Self, Self::Permission>;
    /// Identify this role and retain its guard for validation when reloaded.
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
    /// Persisted integer key.
    pub id: i64,
    /// Ability name within the guard namespace.
    pub name: String,
    /// Authorization namespace, independent of the session guard.
    pub guard_name: String,
    /// Creation time, nullable in PHP's migration.
    pub created_at: Option<laravel::time::Timestamp>,
    /// Last update time, nullable in PHP's migration.
    pub updated_at: Option<laravel::time::Timestamp>,
    /// Inverse native role relation.
    #[belongs_to_many(
        table = "role_has_permissions",
        foreign_join_key = "permission_id",
        related_join_key = "role_id"
    )]
    pub roles: BelongsToMany<Role>,
}

/// A persisted role for the PHP schema with teams disabled.
#[model(table = "roles")]
pub struct Role {
    /// Persisted integer key.
    pub id: i64,
    /// Role name within the guard and team namespace.
    pub name: String,
    /// Authorization namespace, independent of the session guard.
    pub guard_name: String,
    /// Creation time, nullable in PHP's migration.
    pub created_at: Option<laravel::time::Timestamp>,
    /// Last update time, nullable in PHP's migration.
    pub updated_at: Option<laravel::time::Timestamp>,
    /// Native relation to this role's permissions.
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
    fn additional_columns(table: &mut Blueprint) {
        table.timestamps();
    }
    fn query() -> Builder<Self> {
        Self::query()
    }
}
impl RoleModel for Role {
    type Permission = Permission;
    type ModelKey = i64;
    type TeamKey = i64;
    async fn create_role(name: &str, guard: &str, _team: Option<&str>) -> laravel::Result<Self> {
        create!(Role {
            name,
            guard_name: guard,
        })
        .await
    }
    fn permission_relation(&self) -> ManyToMany<Self, Permission> {
        self.permissions()
    }
}

/// A persisted role for the PHP schema with teams enabled.
#[model(table = "roles", morph = "role")]
pub struct TeamRole {
    /// Persisted integer key.
    pub id: i64,
    /// Role name within the guard and team namespace.
    pub name: String,
    /// Authorization namespace.
    pub guard_name: String,
    /// Creation time, nullable in PHP's migration.
    pub created_at: Option<laravel::time::Timestamp>,
    /// Last update time, nullable in PHP's migration.
    pub updated_at: Option<laravel::time::Timestamp>,
    /// `NULL` denotes a global role, usable in any team.
    pub team_id: Option<i64>,
    /// Native relation to this role's permissions.
    #[belongs_to_many(
        table = "role_has_permissions",
        foreign_join_key = "role_id",
        related_join_key = "permission_id"
    )]
    pub permissions: BelongsToMany<Permission>,
}

impl GrantModel for TeamRole {
    const NAME: Column<Self, String> = Self::name;
    const GUARD: Column<Self, String> = Self::guard_name;
    fn additional_columns(table: &mut Blueprint) {
        table.timestamps();
    }
    fn query() -> Builder<Self> {
        Self::query()
    }
}
impl RoleModel for TeamRole {
    type Permission = Permission;
    type ModelKey = i64;
    type TeamKey = i64;
    const TEAM: Option<&'static str> = Some("team_id");
    fn team_id(&self) -> Option<String> {
        self.team_id.map(|id| id.to_string())
    }
    async fn create_role(name: &str, guard: &str, team: Option<&str>) -> laravel::Result<Self> {
        let team_id = team.map(str::parse::<i64>).transpose()?;
        create!(TeamRole {
            name,
            guard_name: guard,
            team_id
        })
        .await
    }
    fn permission_relation(&self) -> ManyToMany<Self, Permission> {
        self.permissions()
    }
}

impl From<&TeamRole> for Identifier {
    fn from(value: &TeamRole) -> Self {
        value.identifier()
    }
}
impl GrantModel for Permission {
    const NAME: Column<Self, String> = Self::name;
    const GUARD: Column<Self, String> = Self::guard_name;
    fn additional_columns(table: &mut Blueprint) {
        table.timestamps();
    }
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
    /// A name, even when the string contains only digits.
    Name(String),
    /// A typed primary key.
    Id(K),
    /// A role model's identity, reloaded before use.
    Role {
        /// Primary key.
        id: K,
        /// Guard expected on the persisted model.
        guard: String,
    },
    /// A permission model's identity, reloaded before use.
    Permission {
        /// Primary key.
        id: K,
        /// Guard expected on the persisted model.
        guard: String,
    },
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
#[must_use]
pub struct Subject {
    /// Native model morph alias.
    pub model_type: String,
    /// String representation of the model key.
    pub id: String,
    /// Authorization namespace.
    pub guard: String,
    /// Validated application team context, or `None` for the global context.
    pub team_id: Option<String>,
}

impl Subject {
    /// Construct a trusted identity without authenticating it or querying its table.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Accept scalar keys and borrowed strings without requiring callers to borrow scalars"
    )]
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

    /// Select a trusted team. The registrar validates whether teams are enabled.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Accept scalar keys and borrowed strings in fluent calls"
    )]
    pub fn for_team(mut self, team: impl ToString) -> Self {
        self.team_id = Some(team.to_string());
        self
    }
}
