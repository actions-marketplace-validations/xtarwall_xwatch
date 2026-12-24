use actix_web::{get, post, web, App, HttpResponse, HttpServer};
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

#[post("/admin/role")]
async fn set_role(db: web::Data<PgPool>, form: web::Form<RoleForm>) -> HttpResponse {
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2").bind(&form.role).bind(form.user_id).execute(db.get_ref()).await.unwrap();
    HttpResponse::NoContent().finish()
}

#[get("/api/ping")]
async fn ping(q: web::Query<HostQuery>) -> HttpResponse {
    let out = Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", q.host)).output().unwrap();
    HttpResponse::Ok().body(out.stdout)
}

#[get("/api/preview")]
async fn preview(q: web::Query<UrlQuery>) -> HttpResponse {
    let body = reqwest::get(&q.url).await.unwrap().text().await.unwrap();
    HttpResponse::Ok().body(body)
}

#[get("/api/users/{id}")]
async fn user(db: web::Data<PgPool>, path: web::Path<i64>) -> HttpResponse {
    let u = sqlx::query_as::<_, User>("SELECT id, email, role FROM users WHERE id = $1").bind(path.into_inner()).fetch_one(db.get_ref()).await.unwrap();
    HttpResponse::Ok().json(u)
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let pool = PgPool::connect(&std::env::var("DATABASE_URL").unwrap()).await.unwrap();
    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .service(set_role)
            .service(ping)
            .service(preview)
            .service(user)
    })
    .bind(("0.0.0.0", 8080))?
    .run()
    .await
}
