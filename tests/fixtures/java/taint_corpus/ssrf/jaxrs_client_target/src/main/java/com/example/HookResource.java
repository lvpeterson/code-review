package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.client.Client;
import jakarta.ws.rs.client.ClientBuilder;
import org.springframework.stereotype.Component;

@Component
@Path("/hooks")
public class HookResource {
    private final Client client = ClientBuilder.newClient();

    @GET
    public String test(@QueryParam("endpoint") String endpoint) {
        return client.target(endpoint).request().get(String.class);
    }
}
