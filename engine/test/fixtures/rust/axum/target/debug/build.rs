use axum::{routing::get, Router};
fn t() -> Router { Router::new().route("/target-only", get(|| async { "x" })) }
