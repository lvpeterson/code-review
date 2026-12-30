package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/size")
    public void size(@RequestParam String dir) throws IOException {
        new ProcessBuilder("sh", "-c", "du -sh " + dir).start();
    }
}
