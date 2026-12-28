package com.example;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;
import org.springframework.stereotype.Service;

@Service
public class SearchService {
    private String filter;
    private final DataSource dataSource;

    public SearchService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public void setFilter(String value) {
        this.filter = value;
    }

    public void run() throws SQLException {
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            st.executeQuery("SELECT * FROM t WHERE name = '" + filter + "'");
        }
    }
}
