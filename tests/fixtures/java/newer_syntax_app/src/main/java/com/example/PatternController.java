package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
class PatternController {
    @PutMapping("/pattern")
    String describe(@RequestBody Object value) {
        if (value instanceof String text && !text.isEmpty()) {
            return text;
        }
        return "other";
    }
}
