package com.example.shop;

import java.security.Principal;
import jakarta.validation.Valid;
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
    public String one(@PathVariable Long id, Principal principal) {
        return orders.findByIdAndOwner(id, principal.getName()).orElseThrow().getStatus();
    }

    @PostMapping("/checkout")
    public Long checkout(@Valid @RequestBody OrderRequest request, Principal principal) {
        Order order = new Order();
        order.setOwner(principal.getName());
        order.setStatus("new");
        return orders.save(order).getId();
    }
}
