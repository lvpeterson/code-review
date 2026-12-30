package com.example;

import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import java.io.File;
import org.springframework.stereotype.Component;

@Component
@Path("/cache")
public class CacheResource {
    @POST
    public boolean purge(@QueryParam("key") String key) {
        File entry = new File("/var/cache/app", key);
        return entry.delete();
    }
}
