package com.example;

import java.io.IOException;
import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApiController {
    private final BackupService backups;

    public ApiController(BackupService backups) {
        this.backups = backups;
    }

    @PostMapping("/backup")
    public void backup(@RequestBody Map<String, String> body) throws IOException {
        backups.run(body.get("target"));
    }
}
