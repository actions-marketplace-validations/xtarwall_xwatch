package com.example

import com.openai.models.ChatCompletionCreateParams
import com.openai.models.ChatModel
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import io.ktor.server.plugins.ratelimit.*
import io.ktor.server.request.*
import io.ktor.server.resources.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.websocket.*
import org.jetbrains.exposed.sql.selectAll
import kotlin.time.Duration.Companion.seconds

fun Application.module() {
    install(Authentication) {
        jwt("auth-jwt") {
            verifier(JwtConfig.verifier)
            validate { c -> JWTPrincipal(c.payload) }
        }
    }
    install(RateLimit) {
        register(RateLimitName("ai")) { rateLimiter(limit = 10, refillPeriod = 60.seconds) }
    }
    routing {
        get("/") { // @route
            call.respondText("ok")
        }
        route("/api") {
            // planted: a model call anyone can make
            post("/ask") { // @route
                val q = call.receiveText()
                val out = openai.chat().completions().create(ChatCompletionCreateParams.builder().addUserMessage(q).model(ChatModel.GPT_4O_MINI).build())
                call.respondText(out.choices()[0].message().content().orElse(""))
            }
            authenticate("auth-jwt") {
                // safe twin: signed in and rate limited
                rateLimit(RateLimitName("ai")) {
                    post("/ask-member") { // @route
                        val q = call.receive<AskRequest>()
                        val out = openai.chat().completions().create(ChatCompletionCreateParams.builder().addUserMessage(q.question).model(ChatModel.GPT_4O_MINI).build())
                        call.respondText(out.choices()[0].message().content().orElse(""))
                    }
                }
                orderRoutes()
                adminRoutes()
            }
            // planted: customer data with no sign-in
            get("/profiles/{pid}") { // @route
                val p = Profiles.selectAll().where { Profiles.id eq call.parameters["pid"]!!.toLong() }.single()
                call.respond(mapOf("email" to p[Profiles.email], "fake" to "${"get(\"/template-fake\") { }"}"))
            }
        }
        webSocket("/ws") { // @route
            send("hi")
        }
        get<ArticleResource> { // @route
            call.respondText("article")
        }
    }
}
