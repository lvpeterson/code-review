package com.example;

import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class RemoteClient {
    private final RestTemplate rest = new RestTemplate();

    public String fetch(String url) {
        return rest.getForObject(url, String.class); // sink: ssrf
    }
}
