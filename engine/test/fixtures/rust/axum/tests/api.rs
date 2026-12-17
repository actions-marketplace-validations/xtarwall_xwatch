use axum::{routing::get, Router};
fn t() -> Router { Router::new().route("/integration-test-only", get(|| async { "x" })) }
