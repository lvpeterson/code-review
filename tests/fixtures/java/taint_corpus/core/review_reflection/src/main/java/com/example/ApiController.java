package com.example;

import java.lang.reflect.Method;
import java.sql.Connection;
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
    public void find(@RequestParam String name) throws Exception {
        Method quote = Quoting.class.getMethod("quote", String.class);
        Object quoted = quote.invoke(null, name);
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            st.executeQuery("SELECT * FROM t WHERE name = " + quoted);
        }
    }
}
