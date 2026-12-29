package com.example;

import org.springframework.web.bind.annotation.*;

@RestController
class RecordController {
    record Item(String name, int count) {}

    @PostMapping("/record")
    Item create(@RequestBody Item item) {
        return item;
    }
}
