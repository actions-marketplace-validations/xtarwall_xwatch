<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use Stripe\StripeClient;
use Stripe\Webhook;

class StripeWebhookController extends Controller
{
    public function handle(Request $request)
    {
        $event = Webhook::constructEvent($request->getContent(), $request->header('Stripe-Signature'), config('services.stripe.webhook'));
        Order::firstOrCreate(['stripe_event' => $event->id]);
        return response()->noContent();
    }

    public function unsigned(Request $request)
    {
        $payload = json_decode($request->getContent(), true);
        $stripe = new StripeClient(config('services.stripe.key'));
        $stripe->refunds->create(['payment_intent' => $payload['data']['object']['id']]);
        return response()->noContent();
    }
}
