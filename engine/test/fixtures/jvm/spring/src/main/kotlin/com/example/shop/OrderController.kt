package com.example.shop

import com.stripe.model.Refund
import com.stripe.net.RequestOptions
import com.stripe.param.RefundCreateParams
import org.springframework.http.HttpStatus
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.web.bind.annotation.*
import org.springframework.web.server.ResponseStatusException

/* a nested /* block */ comment: @PostMapping("/nested-comment-fake") */
@RestController
@RequestMapping("/api/orders")
class OrderController(private val orders: OrderRepository) {

    // planted: refunds any order by id: no owner check, no idempotency key
    @PostMapping("/{id}/refund") // @route
    fun refund(@PathVariable id: Long): Map<String, String> {
        val order = orders.findById(id).orElseThrow()
        val refund = Refund.create(RefundCreateParams.builder().setPaymentIntent(order.paymentIntentId).build())
        return mapOf("status" to refund.status)
    }

    // safe twin: the signed-in owner only, idempotent
    @PostMapping("/{id}/cancel") // @route
    fun cancel(@PathVariable id: Long, @AuthenticationPrincipal me: AppUser): Map<String, String> {
        val order = orders.findById(id).orElseThrow()
        if (order.ownerId != me.id) throw ResponseStatusException(HttpStatus.FORBIDDEN)
        val refund = Refund.create(
            RefundCreateParams.builder().setPaymentIntent(order.paymentIntentId).build(),
            RequestOptions.builder().setIdempotencyKey("cancel-$id").build(),
        )
        return mapOf("status" to refund.status)
    }

    @GetMapping(value = ["/{id}", "/by-id/{id}"]) // @route
    fun show(@PathVariable id: Long, @AuthenticationPrincipal me: AppUser) = orders.findByIdAndUserId(id, me.id)
}
