package com.example;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    @GetMapping("/read")
    public String read(@RequestParam String name) throws Exception {
        Method clean = Names.class.getMethod("clean", String.class);
        String leaf = (String) clean.invoke(null, name);
        return Files.readString(Path.of("/srv/files/" + leaf));
    }
}
