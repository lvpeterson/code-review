package com.example;

import java.io.IOException;
import org.apache.commons.exec.CommandLine;
import org.apache.commons.exec.DefaultExecutor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/probe")
    public int probe(@RequestParam String url) throws IOException {
        CommandLine line = CommandLine.parse("curl -I " + url);
        return new DefaultExecutor().execute(line);
    }
}
