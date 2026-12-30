package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class RemoteController {
    private final RemoteService service;

    public RemoteController(RemoteService service) {
        this.service = service;
    }

    @GetMapping("/remote")
    public String remote(@RequestParam String url) {
        return service.fetch(url);
    }

    @GetMapping("/remote/items/{id}")
    public String item(@PathVariable String id) {
        return service.item(id);
    }
}
