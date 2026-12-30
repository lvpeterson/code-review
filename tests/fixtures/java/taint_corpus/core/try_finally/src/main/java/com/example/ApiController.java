package com.example;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final JdbcTemplate jdbc;

    public ApiController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/find")
    public void find(@RequestParam String name) {
        String filter = "none";
        try {
            filter = name;
        } finally {
            jdbc.execute("DELETE FROM t WHERE name = '" + filter + "'");
        }
    }
}
