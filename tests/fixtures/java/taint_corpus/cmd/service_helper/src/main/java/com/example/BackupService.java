package com.example;

import java.io.IOException;
import org.springframework.stereotype.Service;

@Service
public class BackupService {
    public void run(String target) throws IOException {
        String command = "tar czf /tmp/backup.tgz " + target;
        Runtime.getRuntime().exec(command);
    }
}
