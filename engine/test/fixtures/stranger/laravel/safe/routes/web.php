<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Symfony\Component\Process\Process;

const ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com'];

Route::middleware('auth')->group(function () {
    Route::post('/admin/role', function (Request $request) {
        DB::update('UPDATE users SET role = ? WHERE id = ?', [$request->input('role'), $request->input('user_id')]);
        return response()->noContent();
    })->middleware('can:admin');

    Route::get('/api/ping', function (Request $request) {
        $process = new Process(['ping', '-c', '1', $request->query('host')]);
        $process->run();
        return $process->getOutput();
    });

    Route::get('/api/preview', function (Request $request) {
        $url = $request->query('url');
        $host = parse_url($url, PHP_URL_HOST);
        if (!in_array($host, ALLOWED_HOSTS, true)) {
            abort(400);
        }
        return Http::get($url)->body();
    });

    Route::get('/api/users/{id}', function (Request $request, $id) {
        return DB::table('users')->select('id', 'email', 'role')->where('id', $id)->where('owner_id', $request->user()->id)->first();
    });
});
