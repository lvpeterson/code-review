package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
@Path("/items")
public class ItemResource {
    private final JdbcTemplate jdbc;

    public ItemResource(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GET
    public String list(@QueryParam("tag") String tag) {
        jdbc.execute(buildQuery(tag));
        return "ok";
    }

    private String buildQuery(String tag) {
        return "SELECT * FROM items WHERE tag = '" + tag.trim() + "'";
    }
}
