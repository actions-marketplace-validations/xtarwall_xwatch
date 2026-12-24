package com.example

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.auth.Authentication
import io.ktor.server.auth.Principal
import io.ktor.server.auth.authenticate
import io.ktor.server.auth.bearer
import io.ktor.server.auth.principal
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.request.receiveParameters
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import java.net.URI
import java.sql.DriverManager

val db = DriverManager.getConnection(System.getenv("DATABASE_URL"))
val client = HttpClient()
val ALLOWED_HOSTS = setOf("api.example.com", "cdn.example.com")

data class UserPrincipal(val id: Long, val role: String) : Principal

fun main() {
    embeddedServer(Netty, port = 8080, module = Application::module).start(wait = true)
}

fun Application.module() {
    install(Authentication) {
        bearer("auth") {
            authenticate { cred ->
                val st = db.prepareStatement("SELECT user_id, role FROM sessions WHERE token = ?")
                st.setString(1, cred.token)
                val rs = st.executeQuery()
                if (rs.next()) UserPrincipal(rs.getLong("user_id"), rs.getString("role")) else null
            }
        }
    }
    routing {
        authenticate("auth") {
            post("/admin/role") {
                if (call.principal<UserPrincipal>()?.role != "admin") {
                    call.respond(HttpStatusCode.Forbidden)
                    return@post
                }
                val form = call.receiveParameters()
                val st = db.prepareStatement("UPDATE users SET role = ? WHERE id = ?")
                st.setString(1, form["role"])
                st.setString(2, form["user_id"])
                st.executeUpdate()
                call.respond(HttpStatusCode.NoContent)
            }

            get("/api/ping") {
                val host = call.request.queryParameters["host"] ?: ""
                val p = ProcessBuilder("ping", "-c", "1", host).start()
                call.respondText(p.inputStream.bufferedReader().readText())
            }

            get("/api/preview") {
                val url = call.request.queryParameters["url"] ?: ""
                if (URI(url).host !in ALLOWED_HOSTS) {
                    call.respond(HttpStatusCode.BadRequest)
                    return@get
                }
                call.respondText(client.get(url).bodyAsText())
            }

            get("/api/users/{id}") {
                val me = call.principal<UserPrincipal>()!!
                val st = db.prepareStatement("SELECT id, email, role FROM users WHERE id = ? AND owner_id = ?")
                st.setLong(1, call.parameters["id"]!!.toLong())
                st.setLong(2, me.id)
                val rs = st.executeQuery()
                if (!rs.next()) {
                    call.respond(HttpStatusCode.NotFound)
                    return@get
                }
                call.respond(mapOf("id" to rs.getLong("id"), "email" to rs.getString("email"), "role" to rs.getString("role")))
            }
        }
    }
}
