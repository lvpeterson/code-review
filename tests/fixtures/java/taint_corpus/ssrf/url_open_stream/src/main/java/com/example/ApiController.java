package com.example;

import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/image")
    public byte[] image(@RequestParam String src) throws IOException {
        try (InputStream in = new URL(src).openStream()) {
            return in.readAllBytes();
        }
    }
}
