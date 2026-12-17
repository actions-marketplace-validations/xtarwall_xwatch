<?php

namespace App\Http\Controllers\Admin;

use App\Http\Controllers\Controller;
use App\Models\User;
use Illuminate\Support\Facades\DB;

class UserAdminController extends Controller
{
    public function destroy($id)
    {
        User::findOrFail($id)->delete();
        return response()->noContent();
    }

    public function revoke($id)
    {
        DB::table('sessions')->where('id', $id)->delete();
        return response()->noContent();
    }
}
