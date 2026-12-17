<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use Stripe\StripeClient;

class OrderController extends Controller
{
    public function show(Order $order)
    {
        return view('orders.show', ['order' => $order]);
    }

    public function receipt(Request $request, Order $order)
    {
        $this->authorize('view', $order);
        return view('orders.receipt', ['order' => $order]);
    }

    public function refund(Order $order)
    {
        $stripe = new StripeClient(config('services.stripe.key'));
        $stripe->refunds->create(['payment_intent' => $order->payment_intent]);
        return back();
    }

    public function cancel(Request $request, Order $order)
    {
        abort_if($order->user_id !== $request->user()->id, 403);
        $stripe = new StripeClient(config('services.stripe.key'));
        $stripe->refunds->create(['payment_intent' => $order->payment_intent], ['idempotency_key' => 'cancel-'.$order->id]);
        return back();
    }
}
