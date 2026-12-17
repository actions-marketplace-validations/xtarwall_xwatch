package com.example.shop

import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

@RestController
class HealthController {
    @GetMapping("/health") // @route
    fun health() = mapOf("status" to "up")
}
