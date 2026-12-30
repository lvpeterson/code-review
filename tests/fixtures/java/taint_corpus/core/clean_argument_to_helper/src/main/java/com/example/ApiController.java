package com.example;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final QueryRunner runner;

    public ApiController(QueryRunner runner) {
        this.runner = runner;
    }

    @GetMapping("/find")
    public String find(@RequestParam String name) throws SQLException {
        runner.run("SELECT * FROM t WHERE state = 'active'");
        return name;
    }
}
