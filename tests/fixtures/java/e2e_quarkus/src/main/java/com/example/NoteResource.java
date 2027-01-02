package com.example;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import java.nio.file.Files;

@Path("/notes")
public class NoteResource {
    @GET
    public String read(@QueryParam("name") String name) throws Exception {
        return Files.readString(java.nio.file.Path.of("/srv/notes/" + name));
    }
}
