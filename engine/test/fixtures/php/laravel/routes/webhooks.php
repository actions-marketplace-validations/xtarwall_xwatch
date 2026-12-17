<?php

use App\Http\Controllers\StripeWebhookController;
use Illuminate\Support\Facades\Route;

Route::post('/stripe', [StripeWebhookController::class, 'handle']); // @route  safe: signature verified, idempotent
Route::post('/stripe-unsigned', [StripeWebhookController::class, 'unsigned']); // @route  weak: unsigned webhook moves money
