package com.example.shop;

import com.openai.client.OpenAIClient;
import com.openai.models.ChatCompletion;
import com.openai.models.ChatCompletionCreateParams;
import com.openai.models.ChatModel;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.*;

@RestController
public class AssistController {

    private final OpenAIClient client;

    public AssistController(OpenAIClient client) {
        this.client = client;
    }

    // planted: a model call with no rate limit
    @PostMapping("/api/assist") // @route
    public String assist(@Valid @RequestBody AssistRequest req) {
        ChatCompletion out = client.chat().completions().create(ChatCompletionCreateParams.builder()
            .model(ChatModel.GPT_4O_MINI)
            .addUserMessage(req.question())
            .build());
        return out.choices().get(0).message().content().orElse("");
    }
}
