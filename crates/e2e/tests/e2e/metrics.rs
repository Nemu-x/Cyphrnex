//! Figures for monitoring: only with the token, and without anything about people.

use axum::{
    body::Body,
    http::{Request, StatusCode, header},
};
use cyphrnex_server::{AppState, router};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{ADMIN, administrator, config, secret_file};

const TOKEN: &str = "synthetic-token-for-monitoring-only";

async fn ask(app: &axum::Router, authorization: Option<&str>) -> (StatusCode, String, String) {
    let mut request = Request::get("/api/metrics");
    if let Some(value) = authorization {
        request = request.header(header::AUTHORIZATION, value);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let kind = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
    let kind = kind.to_owned();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    let body = String::from_utf8(body.unwrap().to_vec()).unwrap();
    (status, kind, body)
}

#[sqlx::test(migrations = false)]
async fn monitoring_needs_the_token(pool: PgPool) {
    let right = format!("Bearer {TOKEN}");
    let mut config = config(secret_file());
    // Without a setting, there is nothing to find.
    let closed = router(AppState::new(&config, pool.clone()).await.unwrap());
    for authorization in [None, Some("Bearer "), Some(&*right)] {
        let (status, _, _) = ask(&closed, authorization).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    config.metrics_token = Some(TOKEN.to_owned());
    let app = router(AppState::new(&config, pool).await.unwrap());
    administrator(&app).await;
    for authorization in [
        None,
        Some(""),
        Some("Bearer "),
        Some("Bearer synthetic-token"),
        Some(TOKEN),
    ] {
        let (status, _, body) = ask(&app, authorization).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{authorization:?}");
        assert!(!body.contains("cyphrnex_"), "{body}");
    }

    let (status, kind, body) = ask(&app, Some(&right)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kind, "text/plain; version=0.0.4");
    assert!(body.contains("\ncyphrnex_accounts 1\n"), "{body}");
    assert!(body.contains("\ncyphrnex_info{version=\""), "{body}");
    assert!(body.ends_with('\n'));
    for personal in [ADMIN, ADMIN.split('@').next().unwrap(), TOKEN] {
        assert!(!body.contains(personal), "{body}");
    }
    // Every figure has an explanation and a type, in this order.
    let lines: Vec<_> = body.lines().collect();
    for [help, kind, value] in lines.as_chunks::<3>().0 {
        let name = value.split([' ', '{']).next().unwrap();
        assert!(help.starts_with(&format!("# HELP {name} ")), "{help}");
        assert_eq!(*kind, format!("# TYPE {name} gauge"));
        value.rsplit(' ').next().unwrap().parse::<f64>().unwrap();
    }
    assert_eq!(lines.len() % 3, 0);
}
