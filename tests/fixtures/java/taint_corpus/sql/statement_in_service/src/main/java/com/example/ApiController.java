package com.example;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final OrderDao orders;

    public ApiController(OrderDao orders) {
        this.orders = orders;
    }

    @GetMapping("/orders/{id}")
    public void order(@PathVariable String id) throws SQLException {
        orders.find(id);
    }
}
