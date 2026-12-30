package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/info")
    public void info(@RequestParam String kind) throws IOException {
        String command = switch (kind) {
            case "disk" -> "df -h";
            case "memory" -> "free -m";
            default -> "uptime";
        };
        Runtime.getRuntime().exec(command);
    }
}
