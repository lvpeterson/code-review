package com.example;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/terms")
    public String terms(@RequestParam String lang) throws IOException {
        String file = "fr".equals(lang) ? "terms-fr.txt" : "terms-en.txt";
        return Files.readString(Path.of("/srv/legal", file));
    }
}
