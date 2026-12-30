package com.example;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final JdbcTemplate jdbc;
    private final InputScrubber scrubber;

    public ApiController(JdbcTemplate jdbc, InputScrubber scrubber) {
        this.jdbc = jdbc;
        this.scrubber = scrubber;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> users(@RequestParam String name) {
        String safe = scrubber.scrub(name);
        return jdbc.queryForList("SELECT * FROM users WHERE name = '" + safe + "'");
    }
}
