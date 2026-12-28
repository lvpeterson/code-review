package com.example;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ProductController {
    private final ProductService service;

    public ProductController(ProductService service) {
        this.service = service;
    }

    @GetMapping("/products")
    public List<Map<String, Object>> byName(@RequestParam String name) {
        return service.byName(name);
    }

    @GetMapping("/products/search")
    public List<Map<String, Object>> byOwner(@RequestParam String owner) {
        return service.byOwner(owner);
    }
}
