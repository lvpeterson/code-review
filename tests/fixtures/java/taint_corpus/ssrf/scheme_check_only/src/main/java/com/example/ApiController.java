package com.example;

import java.net.URI;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ApiController {
    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) {
        URI target = URI.create(url);
        if (!"https".equals(target.getScheme())) {
            throw new IllegalArgumentException("https only");
        }
        return rest.getForObject(target, String.class);
    }
}
