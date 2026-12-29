package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.annotation.security.RolesAllowed;

@Path("/orders")
public class OrderResource {

    @POST
    @RolesAllowed("clerk")
    public String handle() {
        return "ok";
    }
}
