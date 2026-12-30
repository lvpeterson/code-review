package com.example;

public class Commands {
    public String ping(String host) {
        return "ping -c 1 " + host.trim();
    }
}
