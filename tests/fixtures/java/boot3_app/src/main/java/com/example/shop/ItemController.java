package com.example.shop;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class ItemController {
  public record Item(long id, String name) {}
  public record NewItem(String name) {}

  @GetMapping("/public/ping")
  public String ping() { return "ok"; }

  @GetMapping("/items/{id}")
  public Item get(@PathVariable long id) { return new Item(id, "x"); }

  @PostMapping("/items")
  public Item create(@RequestBody NewItem body) { return new Item(1L, body.name()); }
}
