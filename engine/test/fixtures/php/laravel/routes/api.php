<?php

use App\Http\Controllers\Api\AssistController;
use App\Http\Controllers\Api\BillingController;
use App\Http\Controllers\Api\InvoiceController;
use Illuminate\Support\Facades\Route;

Route::post('/assist', [AssistController::class, 'ask']); // @route  weak: model call with no sign-in
Route::post('/assist/member', [AssistController::class, 'askMember'])->middleware(['auth:sanctum', 'throttle:10,1']); // @route  safe twin: signed in, rate limited
Route::post('/billing/charge', [BillingController::class, 'charge']); // @route  weak: charges with no sign-in, unvalidated, not idempotent
Route::middleware('auth:sanctum')->post('/billing/topup', [BillingController::class, 'topup']); // @route  safe twin
Route::apiResource('invoices', InvoiceController::class)->middleware('auth:sanctum'); // @route  apiResource: show has no owner check
Route::get($dynamicPath, fn () => 'x'); // @route  dynamic path: listed
