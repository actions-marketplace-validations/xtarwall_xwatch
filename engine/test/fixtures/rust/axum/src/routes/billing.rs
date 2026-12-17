use axum::{routing::post, Json, Router, body::Bytes};
use serde::Deserialize;
use serde_json::Value;
use crate::auth::AuthUser;

#[derive(Deserialize)]
pub struct TopUp { pub amount: i64 }

pub fn router() -> Router {
    Router::new()
        .route("/charge", post(charge)) // @route
        .route("/topup", post(topup)) // @route
        .route("/webhooks/stripe-unsigned", post(stripe_unsigned)) // @route
        .route("/webhooks/stripe", post(stripe_signed)) // @route
}

/// planted: no sign-in, untyped body, no idempotency key
async fn charge(Json(body): Json<Value>) -> &'static str {
    let amount = body["amount"].as_i64().unwrap_or(0);
    let _ = stripe::PaymentIntent::create(&client(), stripe::CreatePaymentIntent::new(amount, stripe::Currency::USD)).await;
    "ok"
}

/// safe twin: signed in, typed body, idempotent insert
async fn topup(user: AuthUser, Json(body): Json<TopUp>) -> &'static str {
    let _ = stripe::PaymentIntent::create(&client(), stripe::CreatePaymentIntent::new(body.amount, stripe::Currency::USD)).await;
    sqlx::query("INSERT INTO topups (owner, amount) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(user.id).bind(body.amount);
    "ok"
}

/// planted: a payment webhook that never checks the signature
async fn stripe_unsigned(body: Bytes) -> &'static str {
    let event: stripe::Event = serde_json::from_slice(&body).unwrap();
    let _ = event;
    "ok"
}

/// safe twin: signature checked, duplicate events skipped
async fn stripe_signed(headers: axum::http::HeaderMap, body: String) -> &'static str {
    let sig = headers.get("stripe-signature").and_then(|v| v.to_str().ok()).unwrap_or("");
    let event = stripe::Webhook::construct_event(&body, sig, "whsec").unwrap();
    sqlx::query("INSERT INTO processed_events (id) VALUES ($1) ON CONFLICT DO NOTHING").bind(event.id.to_string());
    "ok"
}

fn client() -> stripe::Client { stripe::Client::new("k") }
