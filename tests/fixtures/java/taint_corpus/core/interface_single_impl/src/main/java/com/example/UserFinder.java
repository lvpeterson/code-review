package com.example;

import java.sql.SQLException;

public interface UserFinder {
    void find(String name) throws SQLException;
}
