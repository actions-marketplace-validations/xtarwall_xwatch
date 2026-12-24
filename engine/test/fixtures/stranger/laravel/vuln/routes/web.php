<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

Route::post('/admin/role', function (Request $request) {
    DB::update('UPDATE users SET role = ? WHERE id = ?', [$request->input('role'), $request->input('user_id')]);
    return response()->noContent();
});

Route::get('/api/ping', function (Request $request) {
    $host = $request->query('host');
    return shell_exec('ping -c 1 ' . $host);
});

Route::get('/api/preview', function (Request $request) {
    return Http::get($request->query('url'))->body();
});

Route::get('/api/users/{id}', function ($id) {
    return DB::table('users')->select('id', 'email', 'role')->where('id', $id)->first();
});
