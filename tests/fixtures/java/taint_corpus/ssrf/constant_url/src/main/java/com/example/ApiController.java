package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ApiController {
    private final RestTemplate rest = new RestTemplate();

    @GetMapping("/rates")
    public String rates(@RequestParam boolean europe) {
        String url = europe ? "https://eu.example.com/rates" : "https://us.example.com/rates";
        return rest.getForObject(url, String.class);
    }
}
