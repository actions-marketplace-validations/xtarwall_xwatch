use actix_web::{get, HttpResponse};
#[get("/bench-only")]
async fn b() -> HttpResponse { HttpResponse::Ok().finish() }
