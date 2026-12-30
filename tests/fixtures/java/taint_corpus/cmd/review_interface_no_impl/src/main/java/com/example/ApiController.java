package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final CommandFactory factory;

    public ApiController(CommandFactory factory) {
        this.factory = factory;
    }

    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws IOException {
        String command = factory.pingCommand(host);
        Runtime.getRuntime().exec(command);
    }
}
