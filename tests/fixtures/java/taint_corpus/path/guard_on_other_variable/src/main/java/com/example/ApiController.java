package com.example;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private static final Path BASE = Path.of("/srv/files");

    @GetMapping("/read")
    public String read(@RequestParam String name) throws IOException {
        Path index = Path.of("/srv/files/index.txt").normalize();
        if (!index.startsWith(BASE)) {
            throw new IllegalStateException("outside");
        }
        return Files.readString(Path.of("/srv/files/" + name));
    }
}
