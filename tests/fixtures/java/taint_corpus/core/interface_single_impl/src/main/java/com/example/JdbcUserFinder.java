package com.example;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;
import org.springframework.stereotype.Repository;

@Repository
public class JdbcUserFinder implements UserFinder {
    private final DataSource dataSource;

    public JdbcUserFinder(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @Override
    public void find(String name) throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
        }
    }
}
