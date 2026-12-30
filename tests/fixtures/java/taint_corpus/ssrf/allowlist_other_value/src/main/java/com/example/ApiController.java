package com.example;

import java.net.URI;
import java.util.Set;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ApiController {
    private static final Set<String> ALLOWED = Set.of("api.example.com", "files.example.com");

    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/mirror")
    public String mirror(@RequestParam String check, @RequestParam String url) {
        URI checked = URI.create(check);
        if (!ALLOWED.contains(checked.getHost())) {
            throw new IllegalArgumentException("host");
        }
        return rest.getForObject(url, String.class);
    }
}
