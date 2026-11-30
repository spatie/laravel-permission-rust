use laravel::{
    Application,
    auth::{Auth, Authenticatable, Authenticate, RememberToken, policy},
    hash::{Password, PasswordHash},
    http::{Json, Request},
    model::{self, create, model},
    testing::MakesConsoleRequests,
};
use serde::Deserialize;
use spatie_permission::{
    AssignmentChanged, MiddlewareKind, PermissionConfig, PermissionMiddleware, PermissionRegistrar,
};
use std::sync::Mutex;
use tempfile::TempDir;

#[model(table = "accounts")]
#[derive(Authenticatable)]
pub struct Account {
    pub id: i64,
    pub email: String,
    #[serde(skip)]
    pub password: PasswordHash,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub super_admin: bool,
}

#[derive(Deserialize)]
struct Login {
    email: String,
    password: Password,
}

async fn login(auth: Auth<Account>, Json(login): Json<Login>) -> laravel::Result<&'static str> {
    auth.attempt(&login.email, &login.password).await?;
    Ok("Logged in")
}

pub struct ArticlePolicy;
#[derive(Default)]
pub struct Audit(pub Mutex<Vec<AssignmentChanged>>);

#[policy]
impl ArticlePolicy {
    fn before(user: &Account) -> Option<bool> {
        user.super_admin.then_some(true)
    }

    pub async fn edit(user: &Account) -> laravel::Result<bool> {
        let registrar = laravel::resolve::<PermissionRegistrar>().await?;
        registrar
            .for_model(user)?
            .check_permission_to("edit articles")
            .await
    }
}

async fn edit(request: Request) -> laravel::Result<&'static str> {
    request.authorize(ArticlePolicy::edit, ()).await?;
    Ok("Policy allowed")
}

pub fn application(directory: &TempDir, config: PermissionConfig) -> Application {
    let registrar = PermissionRegistrar::new(config.clone()).unwrap();
    let middleware_registrar = registrar.clone();
    Application::configure()
        .for_testing(directory.path())
        .with_env("DB_CONNECTION", "sqlite")
        .with_env(
            "DATABASE_URL",
            format!(
                "sqlite://{}?mode=rwc",
                directory.path().join("app.sqlite").display()
            ),
        )
        .with_providers(|providers| {
            providers.add(spatie_permission::service_provider::<
                Account,
                spatie_permission::Role,
            >());
        })
        .with_config(move |sections, _| {
            sections.set(config.clone());
        })
        .with_services(|services| {
            services.instance(Audit::default());
        })
        .with_events(|events, _| {
            events.listen(
                |event: laravel::event::Event<AssignmentChanged>,
                 audit: laravel::container::Inject<Audit>| async move {
                    audit.0.lock().unwrap().push((*event).clone());
                },
            );
        })
        .with_migrations(laravel::db::migrations!("tests/migrations"))
        .with_auth(|auth, _| {
            auth.session::<model::Users<Account>>();
        })
        .with_routing(move |routing, _| {
            routing.web(move |route| {
                route.post("/login", login);
                route.middleware(Authenticate).group(|route| {
                    for (path, kind, names) in [
                        (
                            "/permission",
                            MiddlewareKind::Permission,
                            vec!["missing", "edit articles"],
                        ),
                        ("/role", MiddlewareKind::Role, vec!["missing", "writer"]),
                        (
                            "/either",
                            MiddlewareKind::RoleOrPermission,
                            vec!["writer", "edit articles"],
                        ),
                        ("/empty", MiddlewareKind::Permission, vec![]),
                    ] {
                        route
                            .get(path, || async { "Allowed" })
                            .middleware(PermissionMiddleware::<Account>::new(
                                middleware_registrar.clone(),
                                kind,
                                names,
                            ));
                    }
                    route.get("/policy", edit);
                    for (path, team) in [("/team17", 17), ("/team29", 29)] {
                        route.get(path, || async { "Team allowed" }).middleware(
                            PermissionMiddleware::<Account>::new(
                                middleware_registrar.clone(),
                                MiddlewareKind::Permission,
                                ["team articles"],
                            )
                            .team(team),
                        );
                    }
                    route
                        .get("/api-permission", || async { "API allowed" })
                        .middleware(
                            PermissionMiddleware::<Account>::new(
                                middleware_registrar.clone(),
                                MiddlewareKind::Permission,
                                ["edit articles"],
                            )
                            .guard("api"),
                        );
                });
            });
        })
        .create()
}

pub async fn setup(config: PermissionConfig) -> (TempDir, Application) {
    let directory = tempfile::tempdir().unwrap();
    let app = application(&directory, config);
    app.command("migrate --no-interaction")
        .await
        .assert_successful()
        .assert_error_output_contains("2 migrations ran");
    (directory, app)
}

pub async fn account(email: &str, super_admin: bool) -> laravel::Result<Account> {
    create!(Account {
        email,
        password: "correct-password",
        super_admin
    })
    .await
}
