<?php

use App\Http\Controllers\Admin\UserAdminController;
use App\Http\Controllers\OrderController;
use App\Http\Controllers\ProfileController;
use Illuminate\Support\Facades\Route;

Route::get('/', function () { // @route  safe: nothing sensitive
    return view('welcome');
});

Route::view('/about', 'about'); // @route  safe: a static page

Route::middleware(['auth', 'verified'])->group(function () {
    Route::get('/orders/{order}', [OrderController::class, 'show']); // @route  weak: any signed-in user reads any order
    Route::get('/orders/{order}/receipt', [OrderController::class, 'receipt']); // @route  safe twin: policy check
    Route::post('/orders/{order}/refund', [OrderController::class, 'refund']); // @route  weak: refunds any order, not idempotent
    Route::post('/orders/{order}/cancel', [OrderController::class, 'cancel']); // @route  safe twin: owner checked, idempotent
    Route::patch('/profile', [ProfileController::class, 'update']); // @route  safe: a FormRequest validates
    Route::resource('photos', PhotoController::class)->only(['index', 'store', 'destroy']); // @route  resource: destroy has no method
});

Route::prefix('admin')->group(function () {
    Route::delete('/users/{id}', [UserAdminController::class, 'destroy']); // @route  weak: admin action with no sign-in
    Route::delete('/sessions/{id}', [UserAdminController::class, 'revoke'])->middleware('admin'); // @route  safe twin: admin middleware
});

Route::any('/legacy', fn () => 'x'); // @route  any method: assessed as POST
Route::match(['GET', 'HEAD'], '/ping', fn () => 'pong'); // @route  GET summarised, HEAD listed

// Route::post('/commented-out', fn () => 'never');
$note = "Route::post('/in-a-string', fn () => 'never')";

require __DIR__.'/auth.php';
