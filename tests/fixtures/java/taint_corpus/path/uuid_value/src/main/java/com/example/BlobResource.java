package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import java.io.IOException;
import java.util.UUID;
import org.springframework.stereotype.Component;

@Component
@Path("/blobs")
public class BlobResource {
    @GET
    @Path("/{id}")
    public byte[] blob(@PathParam("id") String id) throws IOException {
        UUID key = UUID.fromString(id);
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/srv/blobs/" + key));
    }
}
