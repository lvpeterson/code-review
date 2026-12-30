package com.example;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final NameResolver resolver;

    public ApiController(NameResolver resolver) {
        this.resolver = resolver;
    }

    @GetMapping("/read")
    public String read(@RequestParam String name) throws IOException {
        String leaf = resolver.resolveName(name);
        return Files.readString(Path.of("/srv/files/" + leaf));
    }
}
