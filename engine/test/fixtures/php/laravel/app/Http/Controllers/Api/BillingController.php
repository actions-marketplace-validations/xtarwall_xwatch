<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use Stripe\StripeClient;

class BillingController extends Controller
{
    public function charge(Request $request)
    {
        $stripe = new StripeClient(config('services.stripe.key'));
        $intent = $stripe->paymentIntents->create(['amount' => $request->input('amount'), 'currency' => 'usd']);
        return response()->json(['id' => $intent->id]);
    }

    public function topup(Request $request)
    {
        $data = $request->validate(['amount' => 'required|integer|min:100', 'key' => 'required|uuid']);
        $stripe = new StripeClient(config('services.stripe.key'));
        $intent = $stripe->paymentIntents->create(['amount' => $data['amount'], 'currency' => 'usd'], ['idempotency_key' => $data['key']]);
        return response()->json(['id' => $intent->id]);
    }
}
