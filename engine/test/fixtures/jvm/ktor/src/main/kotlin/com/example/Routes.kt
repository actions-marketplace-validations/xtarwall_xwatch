package com.example

import com.stripe.model.Refund
import com.stripe.net.RequestOptions
import com.stripe.param.RefundCreateParams
import io.ktor.http.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import org.jetbrains.exposed.sql.SqlExpressionBuilder.eq
import org.jetbrains.exposed.sql.deleteWhere
import org.jetbrains.exposed.sql.selectAll
import org.jetbrains.exposed.sql.transactions.transaction

fun Route.orderRoutes() {
    route("/orders") {
        // planted: refunds any order: no owner check, no idempotency key
        post("/{id}/refund") { // @route
            val id = call.parameters["id"]!!.toLong()
            val order = transaction { Orders.selectAll().where { Orders.id eq id }.single() }
            Refund.create(RefundCreateParams.builder().setPaymentIntent(order[Orders.paymentIntent]).build())
            call.respondText("refunded")
        }
        // safe twin: the signed-in owner only, idempotent
        post("/{id}/cancel") { // @route
            val user = call.principal<JWTPrincipal>()!!
            val id = call.parameters["id"]!!.toLong()
            val order = transaction { Orders.selectAll().where { Orders.id eq id }.single() }
            if (order[Orders.ownerId] != user.subject) return@post call.respond(HttpStatusCode.Forbidden)
            Refund.create(
                RefundCreateParams.builder().setPaymentIntent(order[Orders.paymentIntent]).build(),
                RequestOptions.builder().setIdempotencyKey("cancel-$id").build(),
            )
            call.respondText("cancelled")
        }
    }
}

fun Route.adminRoutes() {
    delete("/admin/users/{uid}") { // @route
        val p = call.principal<JWTPrincipal>()!!
        if (p.payload.getClaim("role").asString() != "admin") return@delete call.respond(HttpStatusCode.Forbidden)
        transaction { Users.deleteWhere { Users.id eq call.parameters["uid"]!!.toLong() } }
        call.respondText("deleted")
    }
}

// never called from routing: its route is listed as not understood, never dropped
fun Route.legacyRoutes() {
    get("/legacy") { // @route
        call.respondText("legacy")
    }
}
