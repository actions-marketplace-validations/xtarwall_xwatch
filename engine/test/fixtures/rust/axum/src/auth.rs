use axum::{async_trait, extract::{FromRequestParts, Request}, http::{request::Parts, StatusCode}, middleware::Next, response::Response};
use jsonwebtoken::{decode, DecodingKey, Validation};
use serde::Deserialize;

#[derive(Deserialize, Clone)]
pub struct Claims { pub sub: i64, pub role: String }

#[derive(Clone)]
pub struct CurrentUser { pub id: i64 }

/// The signed-in caller (axum extractor): a request without a valid token is refused.
pub struct AuthUser { pub id: i64 }

#[async_trait]
impl<S: Send + Sync> FromRequestParts<S> for AuthUser {
    type Rejection = StatusCode;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let header = parts.headers.get("authorization").ok_or(StatusCode::UNAUTHORIZED)?;
        let token = header.to_str().map_err(|_| StatusCode::UNAUTHORIZED)?.trim_start_matches("Bearer ");
        let data = decode::<Claims>(token, &DecodingKey::from_secret(b"k"), &Validation::default()).map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(AuthUser { id: data.claims.sub })
    }
}

/// An admin caller: signed in AND the admin role.
pub struct AdminUser { pub id: i64 }

#[async_trait]
impl<S: Send + Sync> FromRequestParts<S> for AdminUser {
    type Rejection = StatusCode;
    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let header = parts.headers.get("authorization").ok_or(StatusCode::UNAUTHORIZED)?;
        let data = decode::<Claims>(header.to_str().unwrap_or(""), &DecodingKey::from_secret(b"k"), &Validation::default()).map_err(|_| StatusCode::UNAUTHORIZED)?;
        if data.claims.role != "admin" {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(AdminUser { id: data.claims.sub })
    }
}

pub async fn require_auth(mut req: Request, next: Next) -> Result<Response, StatusCode> {
    let header = req.headers().get("authorization").ok_or(StatusCode::UNAUTHORIZED)?;
    let data = decode::<Claims>(header.to_str().unwrap_or(""), &DecodingKey::from_secret(b"k"), &Validation::default()).map_err(|_| StatusCode::UNAUTHORIZED)?;
    req.extensions_mut().insert(CurrentUser { id: data.claims.sub });
    Ok(next.run(req).await)
}

pub async fn require_admin(req: Request, next: Next) -> Result<Response, StatusCode> {
    let header = req.headers().get("authorization").ok_or(StatusCode::UNAUTHORIZED)?;
    let data = decode::<Claims>(header.to_str().unwrap_or(""), &DecodingKey::from_secret(b"k"), &Validation::default()).map_err(|_| StatusCode::UNAUTHORIZED)?;
    if data.claims.role != "admin" {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(next.run(req).await)
}
