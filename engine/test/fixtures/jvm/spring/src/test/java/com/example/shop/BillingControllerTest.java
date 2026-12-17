package com.example.shop;

import org.springframework.web.bind.annotation.*;

@RestController
class FakeTestController {
    @PostMapping("/never-test-route")
    public String x() { return "x"; }
}
