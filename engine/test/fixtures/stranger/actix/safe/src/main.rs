use actix_web::{dev::ServiceRequest, get, post, web, App, Error, HttpMessage, HttpResponse, HttpServer};
use actix_web_httpauth::{extractors::bearer::BearerAuth, middleware::HttpAuthentication};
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

async fn validator(req: ServiceRequest, cred: BearerAuth) -> Result<ServiceRequest, (Error, ServiceRequest)> {
    let db = req.app_data::<web::Data<PgPool>>().unwrap().clone();
    match sqlx::query_as::<_, (i64, String)>("SELECT user_id, role FROM sessions WHERE token = $1").bind(cred.token()).fetch_one(db.get_ref()).await {
        Ok((user_id, role)) => {
            req.extensions_mut().insert(Session { user_id, role });
            Ok(req)
        }
        Err(_) => Err((actix_web::error::ErrorUnauthorized("unauthorized"), req)),
    }
}

#[post("/admin/role")]
async fn set_role(db: web::Data<PgPool>, s: web::ReqData<Session>, form: web::Form<RoleForm>) -> HttpResponse {
    if s.role != "admin" {
        return HttpResponse::Forbidden().finish();
    }
    sqlx::query("UPDATE users SET role = $1 WHERE id = $2").bind(&form.role).bind(form.user_id).execute(db.get_ref()).await.unwrap();
    HttpResponse::NoContent().finish()
}

#[get("/api/ping")]
async fn ping(q: web::Query<HostQuery>) -> HttpResponse {
    let out = Command::new("ping").arg("-c").arg("1").arg(&q.host).output().unwrap();
    HttpResponse::Ok().body(out.stdout)
}

#[get("/api/preview")]
async fn preview(q: web::Query<UrlQuery>) -> HttpResponse {
    let url = match reqwest::Url::parse(&q.url) { Ok(u) => u, Err(_) => return HttpResponse::BadRequest().finish() };
    if !ALLOWED_HOSTS.contains(&url.host_str().unwrap_or("")) {
        return HttpResponse::BadRequest().finish();
    }
    let body = reqwest::get(url).await.unwrap().text().await.unwrap();
    HttpResponse::Ok().body(body)
}

#[get("/api/users/{id}")]
async fn user(db: web::Data<PgPool>, s: web::ReqData<Session>, path: web::Path<i64>) -> HttpResponse {
    match sqlx::query_as::<_, User>("SELECT id, email, role FROM users WHERE id = $1 AND owner_id = $2").bind(path.into_inner()).bind(s.user_id).fetch_one(db.get_ref()).await {
        Ok(u) => HttpResponse::Ok().json(u),
        Err(_) => HttpResponse::NotFound().finish(),
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let pool = PgPool::connect(&std::env::var("DATABASE_URL").unwrap()).await.unwrap();
    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .wrap(HttpAuthentication::bearer(validator))
            .service(set_role)
            .service(ping)
            .service(preview)
            .service(user)
    })
    .bind(("0.0.0.0", 8080))?
    .run()
    .await
}
