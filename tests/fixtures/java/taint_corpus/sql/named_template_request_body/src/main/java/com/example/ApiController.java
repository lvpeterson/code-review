package com.example;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final NamedParameterJdbcTemplate jdbc;

    public ApiController(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/search")
    public List<Map<String, Object>> search(@RequestBody Map<String, String> body) {
        String where = body.get("where");
        String sql = String.format("SELECT * FROM products WHERE %s", where);
        return jdbc.queryForList(sql, Map.of());
    }
}
