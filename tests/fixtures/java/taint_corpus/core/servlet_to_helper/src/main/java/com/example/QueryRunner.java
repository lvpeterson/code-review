package com.example;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;
import org.springframework.stereotype.Component;

@Component
public class QueryRunner {
    private final DataSource dataSource;

    public QueryRunner(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public void run(String sql) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            st.executeQuery(sql);
        }
    }
}
