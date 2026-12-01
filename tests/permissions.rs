//! Public API checks against real migrations, models, transactions and cache stores.

mod support;

use laravel::{db, model::update, testing::prelude::*};
use spatie_permission::{
    Error, Identifier, Permission, PermissionConfig, PermissionRegistrar, Role, Subject,
};
use support::*;

#[laravel::test]
async fn real_migrations_models_relations_and_database_persistence() -> laravel::Result<()> {
    let (directory, app) = setup(PermissionConfig::default()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::default();
        let model = account("writer@example.test", false).await?;
        let writer = registrar.create_role("writer", "web", None).await?;
        registrar.create_role("reviewer", "web", None).await?;
        let edit = registrar.create_permission("edit articles", "web").await?;
        registrar
            .create_permission("publish articles", "web")
            .await?;
        writer.give_permission_to(&edit).await?;
        writer.give_permission_to(&edit).await?;
        assert_eq!(
            writer.permissions().query().get().await?[0].name,
            "edit articles"
        );
        assert_eq!(edit.roles().query().get().await?[0].name, "writer");
        let user = registrar.for_model(&model)?;
        user.assign_role(&writer).await?;
        user.assign_role(&writer).await?;
        user.give_permission_to(&edit).await?;
        assert!(user.has_permission_to("edit articles").await?);
        assert!(
            user.has_any_permission(["missing", "edit articles"])
                .await?
        );
        assert!(
            !user
                .has_all_permissions(["edit articles", "publish articles"])
                .await?
        );
        assert!(user.has_any_role(["reviewer", "writer"]).await?);
        assert!(!user.has_role("missing").await?);
        assert!(user.has_any_role(["missing", "writer"]).await?);
        assert!(!user.has_all_roles(["writer", "reviewer"]).await?);
        assert!(user.has_exact_roles(["writer", "writer"]).await?);
        assert!(!user.has_exact_roles(["writer", "reviewer"]).await?);
        user.assign_role("reviewer").await?;
        assert!(
            user.has_exact_roles(["reviewer", "writer", "reviewer"])
                .await?
        );
        assert!(!user.has_exact_roles(["writer"]).await?);
        user.remove_role("reviewer").await?;
        assert_eq!(user.get_role_names().await?, ["writer"]);
        assert_eq!(user.get_all_permissions().await?.len(), 1);
        user.revoke_permission_to(&edit).await?;
        assert!(!user.has_direct_permission(&edit).await?);
        assert!(user.has_permission_to(&edit).await?);
        writer.revoke_permission_to(&edit).await?;
        assert!(!user.has_permission_to(&edit).await?);
        writer.permissions().attach(&edit).await?;
        assert!(user.has_permission_to(&edit).await?);
        app.assert_database_count("model_has_roles", 1).await;
        app.assert_database_count("role_has_permissions", 1).await;
        assert!(
            registrar
                .create_permission("edit articles", "web")
                .await
                .is_err()
        );
        Ok::<_, laravel::Error>(())
    })
    .await?;

    // A new framework application/connection must see committed grants, not in-memory state.
    let reopened = application(&directory, PermissionConfig::default());
    reopened
        .command("migrate --no-interaction")
        .await
        .assert_successful();
    reopened
        .scope(async || {
            let registrar = PermissionRegistrar::default();
            let model = Account::query().first_or_fail().await?;
            assert!(
                registrar
                    .for_model(&model)?
                    .has_permission_to("edit articles")
                    .await?
            );
            Ok::<_, laravel::Error>(())
        })
        .await
}

#[laravel::test]
async fn team_guard_and_polymorphic_identities_do_not_leak_and_sync_is_atomic()
-> laravel::Result<()> {
    let config = PermissionConfig {
        teams: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config.clone()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::new(config)?;
        let model = account("teams@example.test", false).await?;
        let edit = registrar.create_permission("edit", "web").await?;
        let api = registrar.create_permission("edit", "api").await?;
        let global = registrar.create_role("reader", "web", None).await?;
        let role = registrar.create_role("writer", "web", Some("17")).await?;
        registrar.create_role("writer", "web", Some("29")).await?;
        role.give_permission_to(&edit).await?;
        let user = registrar.for_model(&model)?;
        let a = user.for_team(17)?;
        let b = user.for_team(29)?;
        a.assign_roles([Identifier::from(&role), Identifier::from(&global)])
            .await?;
        a.give_permission_to(&edit).await?;
        assert!(a.has_permission_to(&edit).await?);
        assert!(!b.has_permission_to(&edit).await?);
        assert!(!user.has_permission_to(&edit).await?);
        assert!(
            !registrar
                .user(Subject::new("client", model.id, "web").for_team(17))?
                .has_permission_to(&edit)
                .await?
        );
        let api_user = registrar.user(Subject::new("account", model.id, "api").for_team(17))?;
        api_user.give_permission_to(&api).await?;
        let error = a.give_permission_to(&api).await.unwrap_err();
        assert!(matches!(
            error.downcast_ref::<Error>(),
            Some(Error::GuardDoesNotMatch { .. })
        ));
        assert!(a.sync_roles(["missing"]).await.is_err());
        assert!(a.has_role(&role).await?);
        assert!(
            a.sync_permissions([Identifier::from(&edit), Identifier::from(&api)])
                .await
                .is_err()
        );
        assert!(a.has_direct_permission(&edit).await?);
        a.sync_permissions(Vec::<Identifier>::new()).await?;
        assert!(api_user.has_direct_permission(&api).await?);
        assert!(!a.has_direct_permission(&edit).await?);
        a.sync_roles([Identifier::from(&global)]).await?;
        assert!(!a.has_permission_to(&edit).await?);
        b.assign_role("writer").await?;
        a.sync_roles(Vec::<Identifier>::new()).await?;
        assert!(b.has_role("writer").await?);
        assert!(role.sync_permissions(&[edit.clone(), api]).await.is_err());
        assert_eq!(role.permissions().query().get().await?.len(), 1);
        role.sync_permissions(&[]).await?;
        assert!(role.permissions().query().get().await?.is_empty());
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[laravel::test]
async fn application_transactions_roll_back_records_and_grants_together() -> laravel::Result<()> {
    let config = PermissionConfig {
        events_enabled: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config.clone()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::new(config)?;
        let audit = laravel::resolve::<Audit>().await?;
        registrar.create_permission("edit", "web").await?;
        let result: laravel::Result<()> = db::transaction(async |_| {
            let model = account("rollback@example.test", false).await?;
            registrar
                .for_model(&model)?
                .give_permission_to("edit")
                .await?;
            assert!(
                registrar
                    .for_model(&model)?
                    .has_permission_to("edit")
                    .await?
            );
            Err(laravel::Error::msg("roll back"))
        })
        .await;
        assert!(result.is_err());
        assert!(audit.0.lock().unwrap().is_empty());
        app.assert_database_empty("accounts").await;
        app.assert_database_empty("model_has_permissions").await;
        db::transaction(async |_| {
            let model = account("commit@example.test", false).await?;
            let user = registrar.for_model(&model)?;
            user.give_permission_to("edit").await?;
            let nested: laravel::Result<()> = db::transaction(async |_| {
                user.revoke_permission_to("edit").await?;
                Err(laravel::Error::msg("nested rollback"))
            })
            .await;
            assert!(nested.is_err());
            assert!(user.has_permission_to("edit").await?);
            user.give_permission_to("edit").await?;
            assert!(audit.0.lock().unwrap().is_empty());
            Ok(())
        })
        .await?;
        let changes = audit.0.lock().unwrap().clone();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].relation, "permission_id");
        assert_eq!(changes[0].attached, [1]);
        assert!(changes[0].detached.is_empty());
        app.assert_database_count("accounts", 1).await;
        app.assert_database_count("model_has_permissions", 1).await;
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[laravel::test]
async fn cache_is_real_but_never_overrides_revocation_or_database_failures() -> laravel::Result<()>
{
    let (_directory, app) = setup(PermissionConfig::default()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::default();
        let model = account("cache@example.test", false).await?;
        let mut permission = registrar.create_permission("edit", "web").await?;
        let user = registrar.for_model(&model)?;
        user.give_permission_to(&permission).await?;
        assert_eq!(registrar.cached_permission_names("web").await?, ["edit"]);
        assert!(laravel::cache::has(&registrar.config().cache_key).await?);
        update!(permission { name: "renamed" }).await?;
        assert!(!user.check_permission_to("edit").await?);
        assert!(user.has_permission_to("renamed").await?);
        assert_eq!(registrar.cached_permission_names("web").await?, ["edit"]);
        registrar.forget_cached_permissions().await?;
        assert_eq!(registrar.cached_permission_names("web").await?, ["renamed"]);
        laravel::cache::forget(&registrar.config().cache_key).await?;
        let rolled_back: laravel::Result<()> = db::transaction(async |_| {
            registrar.create_permission("uncommitted", "web").await?;
            assert_eq!(
                registrar.cached_permission_names("web").await?,
                ["renamed", "uncommitted"]
            );
            assert!(!laravel::cache::has(&registrar.config().cache_key).await?);
            Err(laravel::Error::msg("rollback catalog change"))
        })
        .await;
        assert!(rolled_back.is_err());
        assert_eq!(registrar.cached_permission_names("web").await?, ["renamed"]);
        db::transaction(async |_| {
            registrar.create_permission("committed", "web").await?;
            assert_eq!(registrar.cached_permission_names("web").await?, ["renamed"]);
            Ok(())
        })
        .await?;
        assert_eq!(
            registrar.cached_permission_names("web").await?,
            ["committed", "renamed"]
        );
        registrar.create_permission("api edit", "api").await?;
        assert_eq!(
            registrar.cached_permission_names("api").await?,
            ["api edit"]
        );
        registrar.delete_permission(&permission).await?;
        app.assert_database_empty("model_has_permissions").await;
        assert!(!user.check_permission_to("renamed").await?);
        db::default_connection()?
            .schema()
            .drop("permissions")
            .await?;
        assert!(user.check_permission_to("anything").await.is_err());
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[laravel::test]
async fn wildcard_matching_and_numeric_names_use_real_persisted_grants() -> laravel::Result<()> {
    let config = PermissionConfig {
        enable_wildcard_permission: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config.clone()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::new(config)?;
        let model = account("wildcard@example.test", false).await?;
        let user = registrar.for_model(&model)?;
        let permission = registrar
            .create_permission("articles.*.create,edit", "web")
            .await?;
        user.give_permission_to(&permission).await?;
        for (name, allowed) in [
            ("articles.17.edit", true),
            ("articles.29.delete", false),
            ("users.17.edit", false),
            ("articles.17.edit.own", true),
        ] {
            assert_eq!(user.has_permission_to(name).await?, allowed, "{name}");
        }
        assert!(
            registrar
                .create_permission("articles..edit", "web")
                .await
                .is_err()
        );
        assert!(user.has_permission_to("articles..edit").await.is_err());
        let numeric = registrar.create_permission("123", "web").await?;
        assert_eq!(
            registrar.find_permission("123", "web").await?.id,
            numeric.id
        );
        assert_eq!(
            registrar.find_permission(numeric.id, "web").await?.name,
            "123"
        );
        registrar
            .delete_model_assignments("account", &model.id.to_string())
            .await?;
        assert!(!user.has_permission_to("articles.17.edit").await?);
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[laravel::test]
async fn native_deletion_cascades_and_disallowed_contexts_are_rejected() -> laravel::Result<()> {
    let (_directory, app) = setup(PermissionConfig::default()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::default();
        assert!(
            registrar
                .user(Subject::new("account", 1, "web").for_team(17))
                .is_err()
        );
        for (subject, field) in [
            (Subject::new("", 1, "web"), "model type"),
            (Subject::new("account", " \t", "web"), "model ID"),
            (Subject::new("account", 1, ""), "guard"),
        ] {
            assert_eq!(
                registrar.user(subject).unwrap_err().downcast_ref::<Error>(),
                Some(&Error::EmptyField(field)),
            );
        }
        assert_eq!(
            registrar
                .create_role(" ", "web", None)
                .await
                .unwrap_err()
                .downcast_ref::<Error>(),
            Some(&Error::EmptyField("name")),
        );
        let model = account("cascade@example.test", false).await?;
        let role = registrar.create_role("writer", "web", None).await?;
        let permission = registrar.create_permission("edit", "web").await?;
        assert_eq!(
            registrar
                .find_role(&permission, "web", None)
                .await
                .unwrap_err()
                .downcast_ref::<Error>(),
            Some(&Error::ExpectedRole),
        );
        assert_eq!(
            registrar
                .find_permission(&role, "web")
                .await
                .unwrap_err()
                .downcast_ref::<Error>(),
            Some(&Error::ExpectedPermission),
        );
        role.give_permission_to(&permission).await?;
        let user = registrar.for_model(&model)?;
        user.assign_role(&role).await?;
        Role::query().filter(Role::id.eq(role.id)).delete().await?;
        app.assert_database_empty("model_has_roles").await;
        app.assert_database_empty("role_has_permissions").await;
        assert!(!user.has_permission_to(&permission).await?);
        assert_eq!(Permission::query().get().await?.len(), 1);
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[laravel::test]
async fn native_query_scopes_and_bulk_assignments_preserve_guard_team_and_morph_boundaries()
-> laravel::Result<()> {
    let config = PermissionConfig {
        teams: true,
        events_enabled: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config.clone()).await;
    app.scope(async || {
        use spatie_permission::Scope;
        let registrar = PermissionRegistrar::new(config)?;
        let a = account("a@example.test", false).await?;
        let b = account("b@example.test", false).await?;
        let c = account("c@example.test", false).await?;
        let d = account("d@example.test", false).await?;
        let writer = registrar.create_role("writer", "web", None).await?;
        let reviewer = registrar.create_role("reviewer", "web", None).await?;
        let edit = registrar.create_permission("edit", "web").await?;
        let publish = registrar.create_permission("publish", "web").await?;
        writer.give_permission_to(&edit).await?;
        let assignments = registrar.role(&writer).await?;
        assignments
            .assign_to_model_ids([a.id, b.id], "account", Some("17"))
            .await?;
        assignments
            .assign_to_model_ids([c.id], "account", Some("29"))
            .await?;
        assignments
            .assign_to_model_ids([d.id], "client", Some("17"))
            .await?;
        registrar
            .for_model(&b)?
            .for_team(17)?
            .assign_role(&reviewer)
            .await?;
        registrar
            .for_model(&c)?
            .for_team(17)?
            .give_permissions_to([&edit, &publish])
            .await?;
        let scope = Scope {
            guard: "web",
            team: Some("17"),
        };
        let names = |models: Vec<Account>| {
            models
                .into_iter()
                .map(|model| model.email)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names(
                registrar
                    .query_role(&scope, &["writer".into()], false, Account::query())
                    .await?
                    .order_by(Account::email.desc())
                    .limit(1)
                    .get()
                    .await?
            ),
            ["b@example.test"]
        );
        assert_eq!(
            names(
                registrar
                    .query_permission(
                        &scope,
                        &["edit".into(), "publish".into()],
                        false,
                        Account::query()
                    )
                    .await?
                    .filter(Account::email.ne("b@example.test"))
                    .order_by(Account::email)
                    .get()
                    .await?
            ),
            ["a@example.test", "c@example.test"]
        );
        assert_eq!(
            names(
                registrar
                    .query_permission(&scope, &["edit".into()], true, Account::query())
                    .await?
                    .get()
                    .await?
            ),
            ["d@example.test"]
        );
        assert_eq!(
            names(
                registrar
                    .query_without_roles(&scope, Account::query())?
                    .order_by(Account::email)
                    .get()
                    .await?
            ),
            ["c@example.test", "d@example.test"]
        );
        assert!(
            registrar
                .query_role(&scope, &[], false, Account::query())
                .await?
                .get()
                .await?
                .is_empty()
        );
        let loaded = registrar
            .models_with_relations(&scope, Account::query().order_by(Account::email).limit(3))
            .await?;
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].roles[0].name, "writer");
        assert!(loaded[0].permissions.is_empty());
        assert_eq!(loaded[1].roles.len(), 2);
        assert_eq!(
            loaded[2]
                .permissions
                .iter()
                .map(|permission| permission.name.as_str())
                .collect::<Vec<_>>(),
            ["edit", "publish"]
        );
        let api_scope = Scope {
            guard: "api",
            team: Some("17"),
        };
        assert_eq!(
            registrar
                .models_with_relations(&api_scope, Account::query())
                .await?
                .iter()
                .map(|model| model.roles.len() + model.permissions.len())
                .sum::<usize>(),
            0
        );

        let desired = Subject::for_model(&b, "web").for_team(17);
        assignments
            .sync_models(std::slice::from_ref(&desired), Some("17"))
            .await?;
        assert_eq!(
            assignments
                .models("account", Some("17"))
                .await?
                .iter()
                .map(|subject| subject.id.as_str())
                .collect::<Vec<_>>(),
            [b.id.to_string()]
        );
        assert!(assignments.models("client", Some("17")).await?.is_empty());
        assert_eq!(assignments.models("account", Some("29")).await?.len(), 1);
        assert!(
            registrar
                .for_model(&b)?
                .for_team(17)?
                .has_role(&reviewer)
                .await?
        );
        assert!(
            assignments
                .sync_models(
                    &[
                        Subject::for_model(&a, "web").for_team(17),
                        Subject::for_model(&b, "api").for_team(17)
                    ],
                    Some("17")
                )
                .await
                .is_err()
        );
        assert!(
            !registrar
                .for_model(&a)?
                .for_team(17)?
                .has_role(&writer)
                .await?
        );
        assert!(
            registrar
                .for_model(&b)?
                .for_team(17)?
                .has_role(&writer)
                .await?
        );
        assignments
            .remove_from_models(std::slice::from_ref(&desired))
            .await?;
        assert!(assignments.models("account", Some("17")).await?.is_empty());
        assignments.sync_models(&[], Some("29")).await?;
        assert!(assignments.models("account", Some("29")).await?.is_empty());
        Ok::<_, laravel::Error>(())
    })
    .await
}

#[laravel::test]
async fn real_console_commands_write_models_validate_accounts_and_clear_the_cache()
-> laravel::Result<()> {
    let config = PermissionConfig {
        teams: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config).await;
    let id = app
        .scope(async || Ok::<_, laravel::Error>(account("console@example.test", false).await?.id))
        .await?;
    for _ in 0..2 {
        app.command("permission:create-permission 'edit articles' web")
            .await
            .assert_successful();
        app.command(
            "permission:create-role writer web 'edit articles|publish articles' --team-id=17",
        )
        .await
        .assert_successful();
        app.command(&format!(
            "permission:assign-role writer {id} web --team-id=17"
        ))
        .await
        .assert_successful();
    }
    app.command("permission:assign-role ghost 999999 web --team-id=17")
        .await
        .assert_failed()
        .assert_error_output_contains("not found");
    app.command("permission:create-role invalid web 'valid|' --team-id=17")
        .await
        .assert_failed();
    app.command("permission:create-role --unknown")
        .await
        .assert_failed();
    app.command("permission:create-role --help")
        .await
        .assert_successful()
        .assert_output_contains("--team-id");
    app.command("permission:show web")
        .await
        .assert_successful()
        .assert_output_contains("writer")
        .assert_output_contains("publish articles")
        .assert_output_contains("17");
    app.scope(async || {
        let registrar = laravel::resolve::<PermissionRegistrar>().await?;
        let model = Account::query().find_or_fail(id).await?;
        assert!(
            registrar
                .for_model(&model)?
                .for_team(17)?
                .has_permission_to("edit articles")
                .await?
        );
        assert!(
            !registrar
                .for_model(&model)?
                .for_team(29)?
                .has_permission_to("edit articles")
                .await?
        );
        app.assert_database_count("roles", 1).await;
        app.assert_database_count("permissions", 2).await;
        app.assert_database_count("model_has_roles", 1).await;
        registrar.cached_permission_names("web").await?;
        assert!(laravel::cache::has(&registrar.config().cache_key).await?);
        Ok::<_, laravel::Error>(())
    })
    .await?;
    app.command("permission:cache-reset")
        .await
        .assert_successful();
    app.scope(async || {
        let registrar = laravel::resolve::<PermissionRegistrar>().await?;
        assert!(!laravel::cache::has(&registrar.config().cache_key).await?);
        Ok::<_, laravel::Error>(())
    })
    .await
}
