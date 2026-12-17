use axum::{extract::{Path, State}, middleware, routing::{get, post}, Extension, Json, Router};
use async_openai::{types::CreateChatCompletionRequestArgs, Client};
use tower_governor::{governor::GovernorConfigBuilder, GovernorLayer};
use crate::auth::{self, AuthUser, CurrentUser};

pub fn router() -> Router {
    Router::new()
        .route("/:id", get(get_customer)) // @route
        .route("/:id/profile", get(get_profile)) // @route
        .route("/assist", post(assist).layer(GovernorLayer { config: Default::default() })) // @route
        .layer(middleware::from_fn(auth::require_auth))
        .route("/assist-public", post(assist_public)) // @route
        .route("/feed", get(feed)) // @route
}

/// planted: signed in, but any customer id can be read (no owner check)
async fn get_customer(Path(id): Path<i64>, State(pool): State<sqlx::PgPool>) -> String {
    let row: (String,) = sqlx::query_as("SELECT name FROM customers WHERE id = $1").bind(id).fetch_one(&pool).await.unwrap();
    row.0
}

/// safe twin: scoped to the signed-in caller
async fn get_profile(Path(id): Path<i64>, Extension(user): Extension<CurrentUser>, State(pool): State<sqlx::PgPool>) -> String {
    let row: (String,) = sqlx::query_as("SELECT email FROM profiles WHERE id = $1 AND owner_id = $2").bind(id).bind(user.id).fetch_one(&pool).await.unwrap();
    row.0
}

/// safe twin: signed in (layer above) and rate limited
async fn assist(Json(q): Json<serde_json::Value>) -> String {
    let req = CreateChatCompletionRequestArgs::default().model("gpt-4o").build().unwrap();
    let _ = Client::new().chat().create(req).await;
    let _ = q;
    String::new()
}

/// planted: added AFTER the sign-in layer, so the layer does not cover it
async fn assist_public(Json(q): Json<serde_json::Value>) -> String {
    let req = CreateChatCompletionRequestArgs::default().model("gpt-4o").build().unwrap();
    let _ = Client::new().chat().create(req).await;
    let _ = q;
    String::new()
}

/// an optional caller: not a guard, and not "no guard" either
async fn feed(user: Option<AuthUser>) -> String {
    let _ = user;
    String::new()
}
