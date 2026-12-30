package com.example;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final ProbeService probes;

    public ApiController(ProbeService probes) {
        this.probes = probes;
    }

    @GetMapping("/health/{host}")
    public String health(@PathVariable String host) {
        return probes.check(host);
    }
}
