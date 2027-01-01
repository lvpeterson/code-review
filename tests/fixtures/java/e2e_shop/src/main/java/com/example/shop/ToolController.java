package com.example.shop;

import java.io.ObjectInputStream;
import java.util.List;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;

@RestController
public class ToolController {
    private final JdbcTemplate jdbc;
    private final RestTemplate rest = new RestTemplate();

    public ToolController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/search")
    public List<String> search(@RequestParam String q) {
        return jdbc.queryForList("select name from items where name = '" + q + "'", String.class);
    }

    @GetMapping("/fetch")
    public String fetch(@RequestParam String url) {
        return rest.getForObject(url, String.class);
    }

    @GetMapping("/rates")
    public List<String> rates() {
        String name = rest.getForObject("https://rates.example.com/latest", String.class);
        return jdbc.queryForList("select name from items where code = '" + name + "'", String.class);
    }

    @PostMapping("/import")
    public String restore(HttpServletRequest request) {
        try {
            Object read = new ObjectInputStream(request.getInputStream()).readObject();
            return String.valueOf(read);
        } catch (Exception e) {
            return e.getMessage();
        }
    }
}
