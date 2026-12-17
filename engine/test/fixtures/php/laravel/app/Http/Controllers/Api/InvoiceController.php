<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use App\Models\Invoice;
use Illuminate\Http\Request;

class InvoiceController extends Controller
{
    public function index(Request $request)
    {
        return $request->user()->invoices()->latest()->get();
    }

    public function store(Request $request)
    {
        $data = $request->validate(['note' => 'required|string']);
        return $request->user()->invoices()->create($data);
    }

    public function show(Invoice $invoice)
    {
        return $invoice;
    }

    public function update(Request $request, Invoice $invoice)
    {
        $this->authorize('update', $invoice);
        $invoice->update($request->validate(['note' => 'string']));
        return $invoice;
    }

    public function destroy(Invoice $invoice)
    {
        abort_unless($invoice->user_id === auth()->id(), 403);
        $invoice->delete();
        return response()->noContent();
    }
}
