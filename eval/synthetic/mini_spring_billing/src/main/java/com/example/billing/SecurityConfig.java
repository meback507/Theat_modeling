package com.example.billing;

import org.springframework.context.annotation.Configuration;

@Configuration
public class SecurityConfig {
    void configure(Object http) {
        // http.authorizeHttpRequests().anyRequest().authenticated().oauth2ResourceServer().jwt();
    }
}
