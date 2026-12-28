package com.example;

import java.io.File;
import java.io.IOException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
public class ApiController {
    @PostMapping("/upload")
    public void upload(@RequestPart("file") MultipartFile file) throws IOException {
        file.transferTo(new File("/srv/uploads/" + file.getOriginalFilename()));
    }
}
