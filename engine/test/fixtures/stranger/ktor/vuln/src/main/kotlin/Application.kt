package com.example

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.request.receiveParameters
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import java.sql.DriverManager

val db = DriverManager.getConnection(System.getenv("DATABASE_URL"))
val client = HttpClient()

fun main() {
    embeddedServer(Netty, port = 8080, module = Application::module).start(wait = true)
}

fun Application.module() {
    routing {
        post("/admin/role") {
            val form = call.receiveParameters()
            val st = db.prepareStatement("UPDATE users SET role = ? WHERE id = ?")
            st.setString(1, form["role"])
            st.setString(2, form["user_id"])
            st.executeUpdate()
            call.respond(HttpStatusCode.NoContent)
        }

        get("/api/ping") {
            val host = call.request.queryParameters["host"]
            val p = ProcessBuilder("sh", "-c", "ping -c 1 $host").start()
            call.respondText(p.inputStream.bufferedReader().readText())
        }

        get("/api/preview") {
            val url = call.request.queryParameters["url"]!!
            call.respondText(client.get(url).bodyAsText())
        }

        get("/api/users/{id}") {
            val st = db.prepareStatement("SELECT id, email, role FROM users WHERE id = ?")
            st.setLong(1, call.parameters["id"]!!.toLong())
            val rs = st.executeQuery()
            rs.next()
            call.respond(mapOf("id" to rs.getLong("id"), "email" to rs.getString("email"), "role" to rs.getString("role")))
        }
    }
}
