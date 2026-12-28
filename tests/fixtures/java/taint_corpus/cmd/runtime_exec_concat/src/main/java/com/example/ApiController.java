package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host);
    }
}
