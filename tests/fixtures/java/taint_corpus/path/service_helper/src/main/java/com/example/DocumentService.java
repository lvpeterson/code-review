package com.example;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import org.springframework.stereotype.Service;

@Service
public class DocumentService {
    private static final String ROOT = "/srv/docs/";

    public byte[] load(String name) throws IOException {
        return Files.readAllBytes(Paths.get(ROOT + name));
    }
}
