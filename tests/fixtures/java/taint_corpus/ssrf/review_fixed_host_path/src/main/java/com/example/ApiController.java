package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ApiController {
    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/users/{id}")
    public String user(@PathVariable String id) {
        return rest.getForObject("https://api.example.com/users/" + id, String.class);
    }
}
