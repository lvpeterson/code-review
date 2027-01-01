package com.example.shop;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class OrderController {
    private final OrderRepository orders;

    public OrderController(OrderRepository orders) {
        this.orders = orders;
    }

    @GetMapping("/orders/{id}")
    public Order one(@PathVariable Long id) {
        return orders.findById(id).orElseThrow();
    }

    @PostMapping("/checkout")
    public Order checkout(@RequestBody Order order) {
        return orders.save(order);
    }
}
