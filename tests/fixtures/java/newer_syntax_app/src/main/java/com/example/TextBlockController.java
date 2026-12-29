package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
class TextBlockController {
    @GetMapping("/textblock")
    String text() {
        return """
            { "hello": "world" }
            """;
    }
}
