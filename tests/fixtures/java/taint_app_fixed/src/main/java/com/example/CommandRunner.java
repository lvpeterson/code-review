package com.example;

import java.io.IOException;
import org.springframework.stereotype.Component;

@Component
public class CommandRunner {
    public void ping(int count) throws IOException {
        new ProcessBuilder("ping", "-c", String.valueOf(count), "status.example.com").start();
    }
}
