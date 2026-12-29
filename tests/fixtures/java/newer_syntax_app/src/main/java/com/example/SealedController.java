package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
class SealedController {
    sealed interface Shape permits Square {}

    record Square(int side) implements Shape {}

    @DeleteMapping("/sealed/{id}")
    void remove(@PathVariable Long id) {
    }
}
