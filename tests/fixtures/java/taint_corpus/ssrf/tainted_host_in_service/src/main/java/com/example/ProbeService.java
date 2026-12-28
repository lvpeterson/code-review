package com.example;

import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

@Service
public class ProbeService {
    private final RestTemplate rest = new RestTemplate();

    public String check(String host) {
        String url = "http://" + host + "/health";
        return rest.getForEntity(url, String.class).getBody();
    }
}
