package com.example;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/read")
    public String read(@RequestParam String name) throws IOException {
        String full = "/srv/files/" + name;
        if (!full.startsWith("/srv/files/")) {
            throw new IllegalArgumentException("outside");
        }
        return Files.readString(Path.of(full));
    }
}
