plugins {
    kotlin("jvm") version "2.1.0"
    id("io.ktor.plugin") version "3.0.3"
}

dependencies {
    implementation(libs.ktor.server.core)
    implementation(libs.ktor.server.auth)
    implementation("io.ktor:ktor-server-netty:3.0.3")
    implementation("io.ktor:ktor-server-auth-jwt:3.0.3")
    implementation("io.ktor:ktor-server-rate-limit:3.0.3")
    implementation("io.ktor:ktor-server-websockets:3.0.3")
    implementation("com.openai:openai-java:0.8.0")
    implementation("com.stripe:stripe-java:28.2.0")
    implementation("org.jetbrains.exposed:exposed-core:0.57.0")
    implementation("org.postgresql:postgresql:42.7.4")
    // implementation("com.twilio.sdk:twilio:10.6.0")
}
