package com.example.shop;

import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

// an HTTP CLIENT (calls another service): never a route of this app
@FeignClient(name = "orders")
public interface OrderClient {
    @GetMapping("/remote/orders/{id}")
    String get(@PathVariable("id") Long id);
}
