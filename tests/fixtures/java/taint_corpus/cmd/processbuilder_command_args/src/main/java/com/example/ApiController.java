package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @PostMapping("/convert")
    public void convert(@RequestParam("file") String file) throws IOException {
        ProcessBuilder builder = new ProcessBuilder();
        builder.command("convert", file, "out.png");
        builder.start();
    }
}
