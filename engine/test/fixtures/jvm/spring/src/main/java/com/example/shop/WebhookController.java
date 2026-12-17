package com.example.shop;

import com.stripe.model.Event;
import com.stripe.model.Invoice;
import com.stripe.net.ApiResource;
import com.stripe.net.Webhook;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/webhooks")
public class WebhookController {

    private final ProcessedEventRepository processedEvents;

    @Value("${stripe.webhook-secret}")
    private String endpointSecret;

    public WebhookController(ProcessedEventRepository processedEvents) {
        this.processedEvents = processedEvents;
    }

    // planted: trusts the body with no signature check, and pays twice on a retry
    @PostMapping("/stripe-unsigned") // @route
    public String unsigned(@RequestBody String payload) throws Exception {
        Event event = ApiResource.GSON.fromJson(payload, Event.class);
        if ("invoice.paid".equals(event.getType())) {
            Invoice invoice = (Invoice) event.getDataObjectDeserializer().getObject().orElseThrow();
            Invoice.retrieve(invoice.getId()).pay();
        }
        return "ok";
    }

    // safe twin: signature verified, each event handled once
    @PostMapping("/stripe") // @route
    public String signed(@RequestBody String payload, @RequestHeader("Stripe-Signature") String sigHeader) throws Exception {
        Event event = Webhook.constructEvent(payload, sigHeader, endpointSecret);
        if (processedEvents.existsById(event.getId())) {
            return "duplicate";
        }
        processedEvents.save(new ProcessedEvent(event.getId()));
        return "ok";
    }
}
