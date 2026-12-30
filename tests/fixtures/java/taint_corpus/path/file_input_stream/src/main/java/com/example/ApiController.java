package com.example;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/download")
    public byte[] download(@RequestParam String name) throws IOException {
        try (InputStream in = new FileInputStream("/srv/files/" + name)) {
            return in.readAllBytes();
        }
    }
}
