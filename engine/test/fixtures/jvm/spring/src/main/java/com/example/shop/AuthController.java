package com.example.shop;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final TokenIssuer issuer;

    public AuthController(UserRepository users, PasswordEncoder passwordEncoder, TokenIssuer issuer) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.issuer = issuer;
    }

    @PostMapping("/login") // @route
    public String login(@Valid @RequestBody LoginRequest req) {
        AppUser u = users.findByEmail(req.email()).orElseThrow();
        if (!passwordEncoder.matches(req.password(), u.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        return issuer.issue(u);
    }
}
