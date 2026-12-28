package com.example;

import org.springframework.stereotype.Service;

@Service
public class RemoteService {
    private final RemoteClient client;

    public RemoteService(RemoteClient client) {
        this.client = client;
    }

    public String fetch(String url) {
        return client.fetch(url);
    }

    public String item(String id) {
        return client.item(id);
    }
}
