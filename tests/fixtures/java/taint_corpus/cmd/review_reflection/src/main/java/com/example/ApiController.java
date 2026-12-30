package com.example;

import java.lang.reflect.Method;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/ping")
    public void ping(@RequestParam String host) throws Exception {
        Method build = Commands.class.getDeclaredMethod("ping", String.class);
        Object command = build.invoke(new Commands(), host);
        Runtime.getRuntime().exec((String) command);
    }
}
