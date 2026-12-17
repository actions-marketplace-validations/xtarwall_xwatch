package com.example.shop;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/customers")
public class CustomerController {

    private final CustomerRepository customers;

    public CustomerController(CustomerRepository customers) {
        this.customers = customers;
    }

    // planted: any signed-in user reads any customer by id
    @GetMapping("/{id}") // @route
    public CustomerView get(@PathVariable Long id) {
        Customer c = customers.findById(id).orElseThrow();
        return new CustomerView(c.getEmail(), c.getPhone());
    }

    // safe twin: scoped to the signed-in owner
    @GetMapping("/{id}/profile") // @route
    public CustomerView profile(@PathVariable Long id, @AuthenticationPrincipal AppUser user) {
        Customer c = customers.findByIdAndOwnerId(id, user.getId()).orElseThrow();
        return new CustomerView(c.getEmail(), c.getPhone());
    }

    /* @GetMapping("/commented-out") */
    @GetMapping(Paths.EXPORT) // @route
    public String export() {
        String doc = """
            @GetMapping("/text-block-fake")
            """;
        return doc;
    }
}
