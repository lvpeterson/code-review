package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final DocumentService documents;

    public ApiController(DocumentService documents) {
        this.documents = documents;
    }

    @GetMapping("/docs/{name}")
    public byte[] doc(@PathVariable String name) throws IOException {
        return documents.load(name);
    }
}
