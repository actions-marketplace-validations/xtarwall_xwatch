use axum::extract::Path;
use crate::auth::AdminUser;

/// planted: an admin action with no guard at all
pub async fn delete_user(Path(id): Path<i64>) -> &'static str {
    let _ = id;
    "deleted"
}

/// safe twin: the AdminUser extractor checks the admin role
pub async fn end_session(_admin: AdminUser, Path(id): Path<i64>) -> &'static str {
    let _ = id;
    "ended"
}

/// guarded by route_layer(from_fn(require_admin)) in main.rs
pub async fn reports() -> &'static str {
    "reports"
}
