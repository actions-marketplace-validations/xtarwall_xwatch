package com.example.shop;

import com.stripe.model.PaymentIntent;
import com.stripe.net.RequestOptions;
import com.stripe.param.PaymentIntentCreateParams;
import jakarta.validation.Valid;
import java.util.Map;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/billing")
public class BillingController {

    // planted: a money route the security config leaves open; raw body; no idempotency key
    @PostMapping("/charge") // @route
    public Map<String, Object> charge(@RequestBody Map<String, Object> body) throws Exception {
        PaymentIntent intent = PaymentIntent.create(PaymentIntentCreateParams.builder()
            .setAmount(Long.valueOf(body.get("amount").toString()))
            .setCurrency("usd")
            .build());
        return Map.of("id", intent.getId());
    }

    // safe twin: signed in (anyRequest().authenticated()), validated body, idempotency key
    @PostMapping("/topup") // @route
    public Map<String, Object> topup(@Valid @RequestBody TopupRequest req) throws Exception {
        RequestOptions opts = RequestOptions.builder().setIdempotencyKey(req.requestId()).build();
        PaymentIntent intent = PaymentIntent.create(PaymentIntentCreateParams.builder().setAmount(req.amount()).setCurrency("usd").build(), opts);
        return Map.of("id", intent.getId());
    }

    @RequestMapping(value = "/status", method = RequestMethod.HEAD) // @route
    public void status() {
    }
}
