use axum::{
    extract::{Form, Path, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::process::Command;

const ALLOWED_HOSTS: &[&str] = &["api.example.com", "cdn.example.com"];

#[derive(Deserialize)]
struct RoleForm { user_id: i64, role: String }
#[derive(Deserialize)]
struct HostQuery { host: String }
#[derive(Deserialize)]
struct UrlQuery { url: String }
#[derive(Serialize, sqlx::FromRow)]
struct User { id: i64, email: String, role: String }
#[derive(Clone)]
struct Session { user_id: i64, role: String }

async fn require_auth(State(db): State<PgPool>, mut req: Request, next: Next) -> Result<Response, StatusCode> {
    let token = req.headers().get("authorization").and_then(|v| v.to_str().ok()).ok_or(StatusCode::UNAUTHORIZED)?.to_string();
    let row: (i64, String) = sqlx::query_as("SELECT user_id, role FROM sessions WHERE token = $1")
        .bind(token).fetch_one(&db).await.map_err(|_| StatusCode::UNAUTHORIZED)?;
    req.extensions_mut().insert(Session { user_id: row.0, role: row.1 });
    Ok(next.run(req).await)
}

async fn set_role(State(db): State<PgPool>, axum::Extension(s): axum::Extension<Session>, Form(f): Form<RoleForm>) -> StatusCode {
    if s.role != "admin" {
        return StatusCode::FORBIDDEN;
    }
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2").bind(f.role).bind(f.user_id).execute(&db).await.unwrap();
    StatusCode::NO_CONTENT
}

async fn ping(Query(q): Query<HostQuery>) -> String {
    let out = Command::new("ping").arg("-c").arg("1").arg(&q.host).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn preview(Query(q): Query<UrlQuery>) -> Result<String, StatusCode> {
    let url = reqwest::Url::parse(&q.url).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !ALLOWED_HOSTS.contains(&url.host_str().unwrap_or("")) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(reqwest::get(url).await.unwrap().text().await.unwrap())
}

async fn user(State(db): State<PgPool>, axum::Extension(s): axum::Extension<Session>, Path(id): Path<i64>) -> Json<User> {
    let u = sqlx::query_as::<_, User>("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2")
        .bind(id).bind(s.user_id).fetch_one(&db).await.unwrap();
    Json(u)
}

#[tokio::main]
async fn main() {
    let db = PgPool::connect(&std::env::var("DATABASE_URL").unwrap()).await.unwrap();
    let app = Router::new()
        .route("/admin/role", post(set_role))
        .route("/api/ping", get(ping))
        .route("/api/preview", get(preview))
        .route("/api/users/:id", get(user))
        .route_layer(middleware::from_fn_with_state(db.clone(), require_auth))
        .with_state(db);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
