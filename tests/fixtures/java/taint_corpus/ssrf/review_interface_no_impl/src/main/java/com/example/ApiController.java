package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ApiController {
    private final Endpoints endpoints;

    public ApiController(Endpoints endpoints) {
        this.endpoints = endpoints;
    }

    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/fetch")
    public String fetch(@RequestParam String region) {
        String url = endpoints.endpointFor(region);
        return rest.getForObject(url, String.class);
    }
}
