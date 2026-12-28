package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class FileController {
    private final FileService service;

    public FileController(FileService service) {
        this.service = service;
    }

    @GetMapping("/files")
    public byte[] download(@RequestParam String name) throws IOException {
        return service.read(name);
    }

    @PostMapping("/files/import")
    public void upload(@RequestPart("file") MultipartFile file) throws IOException {
        service.importArchive(file);
    }
}
