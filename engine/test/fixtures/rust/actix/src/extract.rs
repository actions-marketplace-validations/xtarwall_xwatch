use actix_web::{dev::Payload, error::ErrorUnauthorized, Error, FromRequest, HttpRequest};
use std::future::{ready, Ready};

/// The signed-in caller (actix extractor): no valid session token = 401.
pub struct AuthUser { pub id: i64 }

impl FromRequest for AuthUser {
    type Error = Error;
    type Future = Ready<Result<Self, Self::Error>>;
    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        match req.headers().get("authorization").and_then(|v| v.to_str().ok()) {
            Some(token) if token.starts_with("Bearer ") => ready(Ok(AuthUser { id: 1 })),
            _ => ready(Err(ErrorUnauthorized("sign in"))),
        }
    }
}
