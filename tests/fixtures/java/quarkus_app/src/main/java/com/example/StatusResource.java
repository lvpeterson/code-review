package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;

@Path("/status")
public class StatusResource {

    @GET
    public String handle() {
        return "ok";
    }
}
