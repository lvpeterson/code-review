package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.annotation.security.PermitAll;

@Path("/public/ping")
public class PingResource {

    @GET
    @PermitAll
    public String handle() {
        return "ok";
    }
}
