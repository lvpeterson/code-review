package com.example;

import java.io.IOException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/lookup")
    public void lookup(@RequestParam String host) throws IOException {
        Runtime.getRuntime().exec(new String[] {"nslookup", host});
    }
}
