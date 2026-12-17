<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class PhotoController extends Controller
{
    public function index(Request $request)
    {
        return $request->user()->photos()->latest()->get();
    }

    public function store(Request $request)
    {
        $path = $request->file('photo')->store('photos');
        return $request->user()->photos()->create(['path' => $path]);
    }
}
