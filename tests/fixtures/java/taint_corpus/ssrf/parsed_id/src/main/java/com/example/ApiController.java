package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ApiController {
    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/items")
    public String item(@RequestParam String id) {
        int number = Integer.parseInt(id);
        return rest.getForObject("https://api.example.com/items/" + number, String.class);
    }
}
