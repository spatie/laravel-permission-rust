---
title: Authenticated routes and policies
weight: 4
---

# Authenticated routes and policies

Use Laravel's real `routing.web`, session provider and `Authenticate` middleware. The package
middleware asks the request for its authenticated model; it does not accept a user ID header.
This route example compiles with the same account model as the installation page:

```rust,no_run
use laravel::{Application, auth::{Authenticatable, Authenticate, RememberToken}, hash::PasswordHash, model::model};
use spatie_permission::{MiddlewareKind, PermissionMiddleware, PermissionRegistrar};
# #[model(table = "accounts")] #[derive(Authenticatable)]
# pub struct Account { pub id: i64, pub email: String, #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken> }

Application::configure().with_routing(|routing, _| {
    routing.web(|route| {
        route.middleware(Authenticate).group(|route| {
            route.get("/articles", || async { "Articles" }).middleware(
                PermissionMiddleware::<Account>::new(
                    PermissionRegistrar::default(), MiddlewareKind::Permission, ["edit articles"],
                )
            );
        });
    });
});
```

`Role`, `Permission` and `RoleOrPermission` are OR checks over their supplied names. An empty
list denies. Stack middleware to require several independent conditions. `.guard("api")`
selects the grant namespace, not authentication. `.team(17)` is a fixed, application-validated
route context; for dynamic teams, validate membership in application middleware and construct
the corresponding `Subject` in the handler/policy. Guests receive 401 unless the application's
native login-page configuration redirects them. Authenticated denials are 403.

Laravel 0.1.0 has typed policies, not a named gate registry. Integrate permission checks in a
real policy method and let Laravel enforce its result:

```rust,no_run
use laravel::{auth::{Authenticatable, RememberToken, policy}, hash::PasswordHash, http::Request, model::model};
use spatie_permission::PermissionRegistrar;
# #[model(table = "accounts")] #[derive(Authenticatable)]
# pub struct Account { pub id: i64, pub email: String, #[serde(skip)] pub password: PasswordHash, #[serde(skip)] pub remember_token: Option<RememberToken>, pub super_admin: bool }

pub struct ArticlePolicy;

#[policy]
impl ArticlePolicy {
    fn before(user: &Account) -> Option<bool> { user.super_admin.then_some(true) }

    pub async fn edit(user: &Account) -> laravel::Result<bool> {
        let registrar = laravel::resolve::<PermissionRegistrar>().await?;
        registrar.for_model(user)?.check_permission_to("edit articles").await
    }
}

async fn edit(request: Request) -> laravel::Result<&'static str> {
    request.authorize(ArticlePolicy::edit, ()).await?;
    Ok("Allowed")
}
```

Install the package provider as shown in the installation page. The policy's
`before` override applies only to that policy. Role/permission middleware remains an exact grant
check and does not silently inherit a global super-admin bypass. The framework's `request.can`
and the user's `Authorizable::can` accept these same typed methods.

Required role/permission names are hidden in middleware errors by default. Opt in using
`display_role_in_exception` or `display_permission_in_exception`. `RoleOrPermission` requires
both flags before revealing its shared list, so enabling one never discloses the other kind.

The framework has no Blade directives, Passport client-credential guard or Octane lifecycle.
Use native policies, `RequestGuard`/`Authenticate::via`, and explicitly computed template data
instead of package substitutes for those APIs. There are no package queue jobs to override;
applications may attach native queued listeners to package events.
