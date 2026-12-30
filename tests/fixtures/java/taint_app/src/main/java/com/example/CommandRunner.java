package com.example;

import java.io.IOException;
import org.springframework.stereotype.Component;

@Component
public class CommandRunner {
    public void ping(String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host); // sink: cmd
    }
}
