package com.example;

import java.io.IOException;
import org.springframework.stereotype.Service;

@Service
public class ToolService {
    private final CommandRunner runner;

    public ToolService(CommandRunner runner) {
        this.runner = runner;
    }

    public void ping(String count) throws IOException {
        runner.ping(Integer.parseInt(count));
    }
}
