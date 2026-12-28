package com.example;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;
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

    @GetMapping("/users")
    public List<Map<String, Object>> users(@RequestParam String name) throws Exception {
        Method m = Filters.class.getMethod("apply", String.class);
        String clause = (String) m.invoke(null, name);
        return jdbc.queryForList("SELECT * FROM users WHERE " + clause);
    }
}
