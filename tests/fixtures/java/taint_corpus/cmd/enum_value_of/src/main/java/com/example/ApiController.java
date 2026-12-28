package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    enum Tool {
        DATE, UPTIME
    }

    @GetMapping("/tool")
    public void tool(@RequestParam String name) throws IOException {
        Tool tool = Tool.valueOf(name);
        new ProcessBuilder("sh", "-c", "/usr/bin/" + tool.name()).start();
    }
}
