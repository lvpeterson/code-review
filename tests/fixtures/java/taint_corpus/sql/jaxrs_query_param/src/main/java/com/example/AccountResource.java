package com.example;

import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
@Path("/accounts")
public class AccountResource {
    private final JdbcTemplate jdbc;

    public AccountResource(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @POST
    public void close(@QueryParam("owner") String owner) {
        jdbc.update("UPDATE accounts SET closed = true WHERE owner = '" + owner + "'");
    }
}
