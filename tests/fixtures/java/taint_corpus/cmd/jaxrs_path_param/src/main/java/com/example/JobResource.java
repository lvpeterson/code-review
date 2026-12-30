package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import org.springframework.stereotype.Component;

@Component
@Path("/jobs")
public class JobResource {
    @GET
    @Path("/{name}")
    public String status(@PathParam("name") String name) throws IOException {
        new ProcessBuilder("/bin/bash", "-c", "systemctl status " + name).start();
        return "ok";
    }
}
