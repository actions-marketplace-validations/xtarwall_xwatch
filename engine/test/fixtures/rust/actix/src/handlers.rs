use actix_web::{error::ErrorForbidden, web, Error, HttpResponse};
use serde::Deserialize;
use crate::extract::AuthUser;

#[derive(Deserialize)]
pub struct TopUp { pub amount: i64 }

#[derive(Deserialize)]
pub struct NewItem { pub name: String }

/// planted: signed in (scope wrap), but any order id can be read
pub async fn get_order(path: web::Path<i64>, db: web::Data<tokio_postgres::Client>) -> Result<HttpResponse, Error> {
    let row = db.query_one("SELECT total FROM orders WHERE id = $1", &[&path.into_inner()]).await.unwrap();
    let total: i64 = row.get(0);
    Ok(HttpResponse::Ok().body(total.to_string()))
}

/// safe twin: the order must belong to the caller
pub async fn cancel_order(user: AuthUser, path: web::Path<i64>, db: web::Data<tokio_postgres::Client>) -> Result<HttpResponse, Error> {
    db.query_one("SELECT id FROM orders WHERE id = $1 FOR UPDATE", &[&path.clone()]).await.unwrap();
    let order = load(&db, path.into_inner()).await;
    if order.user_id != user.id {
        return Err(ErrorForbidden("not yours"));
    }
    db.execute("UPDATE orders SET status = 'cancelled' WHERE id = $1 AND status <> 'cancelled'", &[&order.id]).await.unwrap();
    Ok(HttpResponse::Ok().finish())
}

pub async fn list_items() -> HttpResponse {
    HttpResponse::Ok().finish()
}

pub async fn create_item(user: AuthUser, item: web::Json<NewItem>) -> HttpResponse {
    let _ = (user, item);
    HttpResponse::Ok().finish()
}

struct Order { id: i64, user_id: i64 }
async fn load(_db: &tokio_postgres::Client, id: i64) -> Order { Order { id, user_id: 0 } }
