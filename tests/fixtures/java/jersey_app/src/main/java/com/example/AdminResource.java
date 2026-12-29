package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.annotation.security.RolesAllowed;

@Path("/admin")
public class AdminResource {

    @GET
    @RolesAllowed("admin")
    public String handle() {
        return "ok";
    }
}
