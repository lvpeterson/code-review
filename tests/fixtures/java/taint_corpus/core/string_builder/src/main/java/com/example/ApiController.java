package com.example;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final DataSource dataSource;

    public ApiController(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @GetMapping("/find")
    public void find(@RequestParam String name) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM t");
        sql.append(" WHERE name = '").append(name).append("'");
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            st.executeQuery(sql.toString());
        }
    }
}
