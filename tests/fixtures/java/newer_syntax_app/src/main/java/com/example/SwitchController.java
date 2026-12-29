package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
class SwitchController {
    @GetMapping("/switch/{id}")
    String pick(@PathVariable Long id) {
        return switch (id.intValue()) {
            case 1 -> "one";
            default -> "many";
        };
    }
}
