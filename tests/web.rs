//! Authenticated HTTP requests through Laravel sessions, middleware and policies.

mod support;

use laravel::testing::prelude::*;
use serde_json::json;
use spatie_permission::{PermissionConfig, Subject};
use support::*;

#[laravel::test]
async fn middleware_accepts_an_assigned_global_role_with_a_team_namesake() -> laravel::Result<()> {
    let config = PermissionConfig {
        teams: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config.clone()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::new(config)?;
        let writer = account("writer@example.test", false).await?;
        let other = account("other-team@example.test", false).await?;
        let global = registrar.create_role("writer", "web", None).await?;
        registrar.create_role("writer", "web", Some("1")).await?;
        registrar
            .for_model(&writer)?
            .for_team(1)?
            .assign_role(&global)
            .await?;
        registrar
            .for_model(&other)?
            .for_team(2)?
            .assign_role(&global)
            .await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;

    for (email, allowed) in [
        ("writer@example.test", true),
        ("other-team@example.test", false),
    ] {
        let login = app
            .post("/login")
            .json(json!({ "email": email, "password": "correct-password" }))
            .await;
        login.assert_ok();
        for path in ["/role", "/either"] {
            let response = app.get(path).with_cookies_from(&login).await;
            if allowed {
                response.assert_ok();
            } else {
                response.assert_forbidden();
            }
        }
    }
    Ok(())
}

#[laravel::test]
async fn credentials_session_cookies_authentication_permissions_and_policies() -> laravel::Result<()>
{
    let config = PermissionConfig {
        teams: true,
        ..Default::default()
    };
    let (_directory, app) = setup(config.clone()).await;
    app.scope(async || {
        let registrar = PermissionRegistrar::new(config)?;
        let writer = account("writer@example.test", false).await?;
        account("reader@example.test", false).await?;
        account("admin@example.test", true).await?;
        let role = registrar.create_role("writer", "web", None).await?;
        let edit = registrar.create_permission("edit articles", "web").await?;
        registrar.create_permission("edit articles", "api").await?;
        role.give_permission_to(&edit).await?;
        registrar
            .for_model(&writer)?
            .for_team(1)?
            .assign_role(&role)
            .await?;
        let team_permission = registrar.create_permission("team articles", "web").await?;
        let team_role = registrar
            .create_role("team writer", "web", Some("17"))
            .await?;
        team_role.give_permission_to(&team_permission).await?;
        registrar
            .for_model(&writer)?
            .for_team(17)?
            .assign_role(&team_role)
            .await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;

    for path in ["/permission", "/role", "/either", "/policy"] {
        app.get(path)
            .header("accept", "application/json")
            .await
            .assert_unauthorized();
    }
    let wrong = app
        .post("/login")
        .json(json!({ "email": "writer@example.test", "password": "wrong" }))
        .await;
    wrong.assert_unprocessable();
    app.get("/permission")
        .with_cookies_from(&wrong)
        .await
        .assert_unauthorized();
    let writer = app
        .post("/login")
        .json(json!({ "email": "writer@example.test", "password": "correct-password" }))
        .await;
    writer.assert_ok();
    for path in ["/permission", "/role", "/either", "/policy"] {
        app.get(path).with_cookies_from(&writer).await.assert_ok();
    }
    app.get("/team17")
        .with_cookies_from(&writer)
        .await
        .assert_ok();
    app.get("/team29")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();
    app.get("/empty")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();
    app.get("/api-permission")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();

    let reader = app
        .post("/login")
        .json(json!({ "email": "reader@example.test", "password": "correct-password" }))
        .await;
    reader.assert_ok();
    for path in ["/permission", "/role", "/either", "/policy"] {
        app.get(path)
            .with_cookies_from(&reader)
            .await
            .assert_forbidden();
    }
    let admin = app
        .post("/login")
        .json(json!({ "email": "admin@example.test", "password": "correct-password" }))
        .await;
    admin.assert_ok();
    app.get("/policy")
        .with_cookies_from(&admin)
        .await
        .assert_ok();
    app.get("/super-admin")
        .with_cookies_from(&admin)
        .await
        .assert_ok();
    app.get("/super-admin")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();
    app.get("/permission")
        .with_cookies_from(&admin)
        .await
        .assert_forbidden();

    app.scope(async || {
        let registrar = laravel::resolve::<PermissionRegistrar>().await?;
        let model = Account::query()
            .filter(Account::email.eq("writer@example.test"))
            .first_or_fail()
            .await?;
        registrar
            .for_model(&model)?
            .for_team(1)?
            .remove_role("writer")
            .await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;
    app.get("/permission")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();
    app.get("/policy")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();
    app.scope(async || {
        let registrar = laravel::resolve::<PermissionRegistrar>().await?;
        let model = Account::query()
            .filter(Account::email.eq("writer@example.test"))
            .first_or_fail()
            .await?;
        registrar
            .for_model(&model)?
            .for_team(1)?
            .give_permission_to("edit articles")
            .await?;
        registrar
            .user(Subject::new("account", model.id, "api").for_team(1))?
            .give_permission_to("edit articles")
            .await?;
        Ok::<_, laravel::Error>(())
    })
    .await?;
    app.get("/permission")
        .with_cookies_from(&writer)
        .await
        .assert_ok();
    app.get("/either")
        .with_cookies_from(&writer)
        .await
        .assert_ok();
    app.get("/role")
        .with_cookies_from(&writer)
        .await
        .assert_forbidden();
    app.get("/api-permission")
        .with_cookies_from(&writer)
        .await
        .assert_ok();
    Ok(())
}

#[laravel::test]
async fn required_names_are_only_disclosed_when_explicitly_enabled() -> laravel::Result<()> {
    for (permission, role) in [(false, false), (true, false), (false, true), (true, true)] {
        let (_directory, app) = setup(PermissionConfig {
            display_permission_in_exception: permission,
            display_role_in_exception: role,
            ..Default::default()
        })
        .await;
        app.scope(async || account("reader@example.test", false).await)
            .await?;
        let session = app
            .post("/login")
            .json(json!({"email": "reader@example.test", "password": "correct-password"}))
            .await;
        session.assert_ok();
        for (path, name, display) in [
            ("/permission", "edit articles", permission),
            ("/role", "writer", role),
            ("/either", "writer", permission && role),
        ] {
            let response = app
                .get(path)
                .with_cookies_from(&session)
                .header("accept", "application/json")
                .await;
            response.assert_forbidden();
            assert_eq!(
                response.json()["message"].as_str().unwrap().contains(name),
                display
            );
        }
    }
    Ok(())
}
