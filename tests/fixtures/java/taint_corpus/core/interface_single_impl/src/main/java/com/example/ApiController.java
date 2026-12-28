package com.example;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final UserFinder finder;

    public ApiController(UserFinder finder) {
        this.finder = finder;
    }

    @GetMapping("/find")
    public void find(@RequestParam String name) throws SQLException {
        finder.find(name);
    }
}
