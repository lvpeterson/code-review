package com.example;

import java.sql.SQLException;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final ClauseBuilder clauses;
    private final QueryRunner runner;

    public ApiController(ClauseBuilder clauses, QueryRunner runner) {
        this.clauses = clauses;
        this.runner = runner;
    }

    @GetMapping("/find")
    public void find(@RequestParam String name) throws SQLException {
        String clause = clauses.byName(name);
        runner.run("SELECT * FROM t WHERE " + clause);
    }
}
