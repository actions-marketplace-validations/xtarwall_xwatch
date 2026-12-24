use axum::{
    extract::{Form, Path, Query, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::process::Command;

#[derive(Deserialize)]
struct RoleForm { user_id: i64, role: String }
#[derive(Deserialize)]
struct HostQuery { host: String }
#[derive(Deserialize)]
struct UrlQuery { url: String }
#[derive(Serialize, sqlx::FromRow)]
struct User { id: i64, email: String, role: String }

async fn set_role(State(db): State<PgPool>, Form(f): Form<RoleForm>) -> StatusCode {
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2").bind(f.role).bind(f.user_id).execute(&db).await.unwrap();
    StatusCode::NO_CONTENT
}

async fn ping(Query(q): Query<HostQuery>) -> String {
    let out = Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", q.host)).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

async fn preview(Query(q): Query<UrlQuery>) -> String {
    reqwest::get(&q.url).await.unwrap().text().await.unwrap()
}

async fn user(State(db): State<PgPool>, Path(id): Path<i64>) -> Json<User> {
    let u = sqlx::query_as::<_, User>("SELECT id, email, role FROM users WHERE id = $1").bind(id).fetch_one(&db).await.unwrap();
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
        .with_state(db);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
