package com.example.app;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
public class AppController {
    private final JdbcTemplate jdbc;
    private final RestTemplate restTemplate = new RestTemplate();

    public AppController(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    @PostMapping("/admin/role")
    public void setRole(@RequestParam String userId, @RequestParam String role) {
        jdbc.update("UPDATE users SET role = ? WHERE id = ?", role, userId);
    }

    @GetMapping("/api/ping")
    public String ping(@RequestParam String host) throws Exception {
        Process p = new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
        return new String(p.getInputStream().readAllBytes());
    }

    @GetMapping("/api/preview")
    public String preview(@RequestParam String url) {
        return restTemplate.getForObject(url, String.class);
    }

    @GetMapping("/api/users/{id}")
    public Map<String, Object> user(@PathVariable Long id) {
        return jdbc.queryForMap("SELECT id, email, role FROM users WHERE id = ?", id);
    }
}
