package com.example.app;

import java.net.URI;
import java.security.Principal;
import java.util.Map;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class AppController {
    private static final Set<String> ALLOWED_HOSTS = Set.of("api.example.com", "cdn.example.com");
    private final JdbcTemplate jdbc;
    private final RestTemplate restTemplate = new RestTemplate();

    public AppController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @PostMapping("/admin/role")
    public void setRole(@RequestParam String userId, @RequestParam String role) {
        jdbc.update("UPDATE users SET role = ? WHERE id = ?", role, userId);
    }

    @GetMapping("/api/ping")
    public String ping(@RequestParam String host) throws Exception {
        Process p = new ProcessBuilder("ping", "-c", "1", host).start();
        return new String(p.getInputStream().readAllBytes());
    }

    @GetMapping("/api/preview")
    public String preview(@RequestParam String url) {
        String host = URI.create(url).getHost();
        if (host == null || !ALLOWED_HOSTS.contains(host)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/api/users/{id}")
    public Map<String, Object> user(@PathVariable Long id, Principal principal) {
        return jdbc.queryForMap("SELECT id, email, role FROM users WHERE id = ? AND owner_id = ?", id, principal.getName());
    }
}
