//! Fixture: an axum shop with planted weak spots and their safe twins. Lines marked `@route` are route candidates.
use axum::{middleware, routing::{any, get, head, post}, Router};
use tower_http::{services::ServeDir, trace::TraceLayer};

mod auth;
mod routes;

const DOCS_PATH: &str = "/docs";

/* a block comment /* with a nested */ Router::new().route("/nested-comment", get(health)) */
const DECOY: &str = r#"Router::new().route("/decoy", get(health)) "quoted" "#;
const DECOY2: &str = r##"also .route("/decoy2", get(x)) with "# inside"##;

#[tokio::main]
async fn main() {
    let lifetime_check: &'static str = "x";
    let c = '{';
    let app = Router::new()
        .route("/health", get(health)) // @route
        .route("/ping", head(health)) // @route
        .route("/anything", any(health)) // @route
        .route(DOCS_PATH, get(health)) // @route
        .nest("/api/billing", routes::billing::router())
        .nest("/api/customers", routes::customers::router())
        .merge(admin_routes())
        .nest_service("/static", ServeDir::new("static")) // @route
        .layer(TraceLayer::new_for_http());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

fn admin_routes() -> Router {
    Router::new()
        .route("/admin/users/:id", axum::routing::delete(routes::admin::delete_user)) // @route
        .route("/admin/sessions/:id", axum::routing::delete(routes::admin::end_session)) // @route
        .merge(
            Router::new()
                .route("/admin/reports", get(routes::admin::reports)) // @route
                .route_layer(middleware::from_fn(auth::require_admin)),
        )
}

async fn health() -> &'static str {
    "ok"
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_router() -> Router {
        Router::new().route("/test-only", post(health))
    }
}
