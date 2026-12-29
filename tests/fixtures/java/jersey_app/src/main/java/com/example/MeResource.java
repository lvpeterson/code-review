package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;

@Path("/me")
public class MeResource {

    @GET
    @SignedIn
    public String handle() {
        return "ok";
    }
}
