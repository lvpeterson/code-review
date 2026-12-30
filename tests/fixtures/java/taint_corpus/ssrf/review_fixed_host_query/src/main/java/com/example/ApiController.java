package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class ApiController {
    private final WebClient client = WebClient.create();

    @GetMapping("/search")
    public String search(@RequestParam String q) {
        String url = "https://api.example.com/search?q=" + q;
        return client.get().uri(url).retrieve().bodyToMono(String.class).block();
    }
}
