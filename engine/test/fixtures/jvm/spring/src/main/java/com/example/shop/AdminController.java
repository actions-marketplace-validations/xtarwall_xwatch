package com.example.shop;

import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/admin")
public class AdminController {

    private final UserRepository users;
    private final SessionRepository sessions;

    public AdminController(UserRepository users, SessionRepository sessions) {
        this.users = users;
        this.sessions = sessions;
    }

    // planted: "/admin/*" does not cover two levels, so any signed-in user may delete users
    @DeleteMapping("/users/{id}") // @route
    public void deleteUser(@PathVariable Long id) {
        users.deleteById(id);
    }

    // safe twin: method security names the admin role
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/sessions/{sid}") // @route
    public void revoke(@PathVariable String sid) {
        sessions.deleteById(sid);
    }

    @GetMapping("/stats") // @route
    public Map<String, Long> stats() {
        return Map.of("users", users.count());
    }
}
