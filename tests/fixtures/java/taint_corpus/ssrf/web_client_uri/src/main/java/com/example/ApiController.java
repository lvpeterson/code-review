package com.example;

import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.client.WebClient;

@RestController
public class ApiController {
    private final WebClient client = WebClient.create();

    @PostMapping("/preview")
    public String preview(@RequestBody Map<String, String> body) {
        String link = body.get("link");
        return client.get().uri(link).retrieve().bodyToMono(String.class).block();
    }
}
