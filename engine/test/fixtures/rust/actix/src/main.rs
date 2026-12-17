//! Fixture: an actix-web shop with planted weak spots and their safe twins. Lines marked `@route` are route candidates.
use actix_files::Files;
use actix_web::{dev::ServiceRequest, get, middleware::Logger, post, route, web, App, Error, HttpResponse, HttpServer, Responder};
use actix_web_httpauth::{extractors::bearer::BearerAuth, middleware::HttpAuthentication};
use actix_web_grants::protect;

mod extract;
mod handlers;
use extract::AuthUser;

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    HttpServer::new(|| {
        App::new()
            .wrap(Logger::default())
            .service(index)
            .service(web::scope("/api/billing").service((charge, topup)))
            .service(
                web::scope("/api/orders")
                    .route("/{id}", web::get().to(handlers::get_order)) // @route
                    .route("/{id}/cancel", web::post().to(handlers::cancel_order)) // @route
                    .wrap(HttpAuthentication::bearer(validator)),
            )
            .service(
                web::resource("/api/items")
                    .route(web::get().to(handlers::list_items)) // @route
                    .route(web::post().to(handlers::create_item)), // @route
            )
            .service(web::resource("/api/anything").to(handlers::list_items)) // @route
            .configure(admin_config)
            .service(profile)
            .service(ask)
            .service(multi)
            .service(Files::new("/static", "./static")) // @route
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}

fn admin_config(cfg: &mut web::ServiceConfig) {
    cfg.service(web::scope("/admin").service(ban_user).service(stats));
}

async fn validator(req: ServiceRequest, credentials: BearerAuth) -> Result<ServiceRequest, (Error, ServiceRequest)> {
    if credentials.token() != "expected" {
        return Err((actix_web::error::ErrorUnauthorized("no"), req));
    }
    Ok(req)
}

#[get("/")] // @route
async fn index() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

/// planted: no sign-in, untyped body, no idempotency
#[post("/charge")] // @route
async fn charge(body: web::Json<serde_json::Value>) -> impl Responder {
    let amount = body["amount"].as_i64().unwrap_or(0);
    let _ = stripe::PaymentIntent::create(&stripe::Client::new("k"), stripe::CreatePaymentIntent::new(amount, stripe::Currency::USD)).await;
    HttpResponse::Ok().finish()
}

/// safe twin: signed in, typed body, idempotent
#[post("/topup")] // @route
async fn topup(user: AuthUser, body: web::Json<handlers::TopUp>) -> impl Responder {
    let _ = stripe::PaymentIntent::create(&stripe::Client::new("k"), stripe::CreatePaymentIntent::new(body.amount, stripe::Currency::USD)).await;
    let _ = ("INSERT INTO topups (owner, amount) VALUES ($1, $2) ON CONFLICT DO NOTHING", user.id);
    HttpResponse::Ok().finish()
}

/// planted: personal data with no sign-in
#[get("/api/profiles/{id}")] // @route
async fn profile(path: web::Path<i64>, db: web::Data<tokio_postgres::Client>) -> impl Responder {
    let row = db.query_one("SELECT email FROM profiles WHERE id = $1", &[&path.into_inner()]).await.unwrap();
    let email: String = row.get(0);
    HttpResponse::Ok().body(email)
}

/// planted: an AI call with no sign-in
#[post("/api/ask")] // @route
async fn ask(q: web::Json<serde_json::Value>) -> impl Responder {
    let req = async_openai::types::CreateChatCompletionRequestArgs::default().model("gpt-4o").build().unwrap();
    let _ = async_openai::Client::new().chat().create(req).await;
    let _ = q;
    HttpResponse::Ok().finish()
}

/// safe twin: admin role required
#[post("/users/{id}/ban")] // @route
#[protect("ADMIN")]
async fn ban_user(path: web::Path<i64>) -> impl Responder {
    let _ = path;
    HttpResponse::Ok().finish()
}

/// planted: admin page with no guard
#[get("/stats")] // @route
async fn stats() -> impl Responder {
    HttpResponse::Ok().finish()
}

#[route("/multi", method = "GET", method = "HEAD")] // @route
async fn multi() -> impl Responder {
    HttpResponse::Ok().finish()
}

/// never registered with .service(): listed as not understood, never guessed as "/orphan"
#[get("/orphan")] // @route
async fn orphan() -> impl Responder {
    HttpResponse::Ok().finish()
}
