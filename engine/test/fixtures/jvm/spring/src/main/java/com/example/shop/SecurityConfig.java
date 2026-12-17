package com.example.shop;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    // "/admin/*" covers ONE level below /admin: /admin/users/{id} falls through to authenticated() (planted)
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/**"))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/health", "/auth/**").permitAll()
                .requestMatchers(HttpMethod.POST, "/api/billing/charge").permitAll()
                .requestMatchers("/webhooks/**", "/api/public/**").permitAll()
                .requestMatchers("/admin/*").hasRole("ADMIN")
                .anyRequest().authenticated())
            .httpBasic(b -> {});
        return http.build();
    }
}
