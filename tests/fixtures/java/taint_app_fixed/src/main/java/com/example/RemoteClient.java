package com.example;

import java.net.URI;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

@Component
public class RemoteClient {
    private static final Set<String> ALLOWED = Set.of("api.example.com", "files.example.com");

    private final RestTemplate rest = new RestTemplate();

    @Value("${remote.base-url}")
    private String baseUrl;

    public String fetch(String url) {
        URI target = URI.create(url);
        if (!ALLOWED.contains(target.getHost())) {
            throw new IllegalArgumentException("host not allowed");
        }
        return rest.getForObject(target, String.class);
    }

    public String item(String id) {
        return rest.getForObject(baseUrl + "/items/" + id, String.class); // sink: configured
    }
}
