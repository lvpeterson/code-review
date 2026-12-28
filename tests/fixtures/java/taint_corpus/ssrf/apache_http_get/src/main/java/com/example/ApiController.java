package com.example;

import java.io.IOException;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/status")
    public int status(@RequestParam String url) throws IOException {
        HttpGet get = new HttpGet(url);
        try (CloseableHttpClient http = HttpClients.createDefault()) {
            return http.execute(get, reply -> reply.getCode());
        }
    }
}
