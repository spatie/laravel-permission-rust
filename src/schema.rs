use crate::{GrantModel, PermissionKey, PermissionModel, Role, RoleModel, TeamRole};
use laravel::db::AnyTransaction;
use laravel::model::Model;

/// Create the permission tables in a real Laravel migration transaction.
///
/// Call this from a file included by `laravel::db::migrations!`.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if laravel::config()
        .get::<crate::PermissionConfig>()
        .is_some_and(|config| config.teams)
    {
        migrate_for::<TeamRole>(tx).await
    } else {
        migrate_for::<Role>(tx).await
    }
}

/// Create tables for native application models, including their selected keys and columns.
pub async fn migrate_for<R: RoleModel>(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let teams = laravel::config()
        .get::<crate::PermissionConfig>()
        .is_some_and(|config| config.teams);
    if teams && R::TEAM.is_none() {
        return Err(laravel::Error::msg(
            "Teams require a RoleModel with a team column.",
        ));
    }
    tx.schema()
        .create(R::Permission::META.table, |table| {
            R::Key::column(table, R::Permission::META.key.name(), true);
            table.string(R::Permission::NAME.name());
            table.string(R::Permission::GUARD.name());
            table.unique([R::Permission::NAME.name(), R::Permission::GUARD.name()]);
            R::Permission::additional_columns(table);
        })
        .await?;
    tx.schema()
        .create(R::META.table, |table| {
            R::Key::column(table, R::META.key.name(), true);
            table.string(R::NAME.name());
            table.string(R::GUARD.name());
            if let Some(team) = R::TEAM {
                R::TeamKey::column(table, team, false).nullable();
                table.index([team]);
                table.unique([team, R::NAME.name(), R::GUARD.name()]);
            } else {
                table.unique([R::NAME.name(), R::GUARD.name()]);
            }
            R::additional_columns(table);
        })
        .await?;
    tx.schema()
        .create(R::ROLE_PERMISSIONS, |table| {
            R::Key::column(table, R::ROLE_PIVOT_KEY, false);
            R::Key::column(table, R::PERMISSION_PIVOT_KEY, false);
            table
                .foreign([R::ROLE_PIVOT_KEY])
                .references(R::META.table, [R::META.key.name()])
                .cascade_on_delete();
            table
                .foreign([R::PERMISSION_PIVOT_KEY])
                .references(R::Permission::META.table, [R::Permission::META.key.name()])
                .cascade_on_delete();
            table.primary([R::PERMISSION_PIVOT_KEY, R::ROLE_PIVOT_KEY]);
        })
        .await?;
    for (name, foreign, parent, key) in [
        (
            R::MODEL_ROLES,
            R::ROLE_PIVOT_KEY,
            R::META.table,
            R::META.key.name(),
        ),
        (
            R::Permission::MODEL_PERMISSIONS,
            R::PERMISSION_PIVOT_KEY,
            R::Permission::META.table,
            R::Permission::META.key.name(),
        ),
    ] {
        tx.schema()
            .create(name, |table| {
                R::Key::column(table, foreign, false);
                table
                    .foreign([foreign])
                    .references(parent, [key])
                    .cascade_on_delete();
                table.string("model_type");
                R::ModelKey::column(table, R::MODEL_MORPH_KEY, false);
                table.index([R::MODEL_MORPH_KEY, "model_type"]);
                if teams {
                    R::TeamKey::column(table, R::TEAM_FOREIGN_KEY, false);
                    table.index([R::TEAM_FOREIGN_KEY]);
                    table.primary([
                        R::TEAM_FOREIGN_KEY,
                        foreign,
                        R::MODEL_MORPH_KEY,
                        "model_type",
                    ]);
                } else {
                    table.primary([foreign, R::MODEL_MORPH_KEY, "model_type"]);
                }
            })
            .await?;
    }
    Ok(())
}
