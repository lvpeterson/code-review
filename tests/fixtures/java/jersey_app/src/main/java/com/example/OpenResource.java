package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;

@Path("/open")
public class OpenResource {

    @GET
    public String handle() {
        return "ok";
    }
}
