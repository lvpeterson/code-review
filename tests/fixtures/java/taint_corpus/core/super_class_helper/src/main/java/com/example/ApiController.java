package com.example;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final UserDao users;

    public ApiController(UserDao users) {
        this.users = users;
    }

    @GetMapping("/find")
    public void find(@RequestParam String name) throws SQLException {
        users.byName(name);
    }
}
