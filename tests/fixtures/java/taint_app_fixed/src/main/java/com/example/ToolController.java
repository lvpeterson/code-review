package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ToolController {
    private final ToolService service;

    public ToolController(ToolService service) {
        this.service = service;
    }

    @GetMapping("/tools/ping")
    public void ping(@RequestParam String count) throws IOException {
        service.ping(count);
    }
}
