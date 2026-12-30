package com.example;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final SearchService search;

    public ApiController(SearchService search) {
        this.search = search;
    }

    @GetMapping("/find")
    public void find(@RequestParam String name) throws SQLException {
        search.setFilter(name);
        search.run();
    }
}
