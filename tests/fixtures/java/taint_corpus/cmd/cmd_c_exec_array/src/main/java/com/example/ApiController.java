package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/list")
    public void list(@RequestParam String dir) throws IOException {
        String[] command = {"cmd.exe", "/c", "dir " + dir};
        Runtime.getRuntime().exec(command);
    }
}
