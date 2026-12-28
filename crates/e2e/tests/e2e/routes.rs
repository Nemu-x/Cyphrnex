//! Every address of the server, read from its source: a new one cannot be forgotten here.

use std::collections::BTreeSet;

use axum::http::{Method, StatusCode};
use cyphrnex_server::MIGRATOR;
use serde_json::json;
use sqlx::PgPool;

use crate::{ADMIN, Browser, PASSWORD, administrator, server};

const SOURCE: &str = include_str!("../../../server/src/app.rs");

/// Works without a session. Everything else must ask for one.
const PUBLIC: &[&str] = &[
    "GET /api/auth/company",
    "GET /api/auth/company/{provider}/callback",
    // Answers with nobody instead, see `basics.rs`.
    "GET /api/auth/session",
    "GET /api/health/live",
    "GET /api/health/ready",
    // Asks for a token of its own, see `metrics.rs`.
    "GET /api/metrics",
    "GET /api/setup",
    "POST /api/auth/company/{provider}/directory",
    "POST /api/auth/company/{provider}/start",
    "POST /api/auth/login/finish",
    "POST /api/auth/login/second-factor",
    "POST /api/auth/login/start",
    "POST /api/auth/passkey/finish",
    "POST /api/auth/passkey/start",
    "POST /api/auth/recover/finish",
    "POST /api/auth/recover/lookup",
    "POST /api/auth/recover/start",
    "POST /api/auth/register/finish",
    "POST /api/auth/register/start",
    "POST /api/invitations/open",
];

fn routes() -> Vec<(Method, &'static str)> {
    let mut routes = Vec::new();
    for part in SOURCE.split(".route(").skip(1) {
        let mut quoted = part.split('"');
        let path = quoted.nth(1).unwrap();
        // Up to the end of this call. Layers and other code follow the last route.
        let handlers = quoted.next().unwrap();
        let handlers = handlers.split(".layer(").next().unwrap();
        for (word, method) in [
            ("get(", Method::GET),
            ("post(", Method::POST),
            ("put(", Method::PUT),
            ("delete(", Method::DELETE),
        ] {
            let mut start = 0;
            while let Some(found) = handlers[start..].find(word) {
                let at = start + found;
                // Not the end of a name like `budget(`.
                if !handlers[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                    routes.push((method.clone(), path));
                }
                start = at + word.len();
            }
        }
    }
    routes
}

fn address(path: &str) -> String {
    let id = "00000000-0000-4000-8000-000000000000";
    path.split('/')
        .map(|part| if part.starts_with('{') { id } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn every_address_asks_who_is_there(pool: PgPool) {
    let app = server(pool).await;
    let routes = routes();
    assert!(routes.len() > 80, "{}", routes.len());
    let names: BTreeSet<_> = routes.iter().map(|(m, p)| format!("{m} {p}")).collect();
    for public in PUBLIC {
        assert!(names.contains(*public), "{public} is gone");
    }

    administrator(&app).await;
    let stranger = Browser::new(&app);
    let mut employee = Browser::new(&app);
    employee.register("bob@example.com", PASSWORD).await;
    employee.sign_in("bob@example.com", PASSWORD).await.unwrap();
    // Needs a second factor, which was reset, so nothing but setting one up may work.
    let mut unfinished = Browser::new(&app);
    let code = administrator(&app)
        .await
        .invite("new@example.com", true)
        .await;
    unfinished
        .register_with("new@example.com", &code, PASSWORD)
        .await;
    let (_, session) = unfinished.open("new@example.com", PASSWORD).await.unwrap();
    assert!(session.enrolment_required && ADMIN != "new@example.com");

    for (method, path) in routes {
        let name = format!("{method} {path}");
        if PUBLIC.contains(&name.as_str()) {
            continue;
        }
        let address = address(path);
        let ask = async |browser: &Browser| {
            let reply = browser
                .call(method.clone(), &address, &json!({"revision": 1}))
                .await;
            (reply.status, reply.error())
        };
        let (status, _) = ask(&stranger).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
        if path.starts_with("/api/admin/") {
            assert_eq!(ask(&employee).await.0, StatusCode::NOT_FOUND, "{name}");
        }
        if !path.starts_with("/api/account/") && !path.starts_with("/api/auth/") {
            let (_, error) = ask(&unfinished).await;
            assert_eq!(error, "secondFactorRequired", "{name}");
        }
    }
}
