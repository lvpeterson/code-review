package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/date")
    public void date(@RequestParam String format) throws IOException {
        String argument = format;
        argument = "+%Y-%m-%d";
        new ProcessBuilder("date", argument).start();
    }
}
