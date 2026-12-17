<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use OpenAI\Laravel\Facades\OpenAI;

class AssistController extends Controller
{
    public function ask(Request $request)
    {
        $answer = OpenAI::chat()->create(['model' => 'gpt-fixture', 'messages' => [['role' => 'user', 'content' => $request->input('q')]]]);
        return response()->json(['text' => $answer->choices[0]->message->content]);
    }

    public function askMember(Request $request)
    {
        $data = $request->validate(['q' => 'required|string|max:2000']);
        $answer = OpenAI::chat()->create(['model' => 'gpt-fixture', 'messages' => [['role' => 'user', 'content' => $data['q']]]]);
        return response()->json(['text' => $answer->choices[0]->message->content]);
    }
}
