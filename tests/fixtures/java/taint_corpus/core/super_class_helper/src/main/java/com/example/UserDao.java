package com.example;

import java.sql.SQLException;
import javax.sql.DataSource;
import org.springframework.stereotype.Repository;

@Repository
public class UserDao extends BaseDao {
    public UserDao(DataSource dataSource) {
        super(dataSource);
    }

    public void byName(String name) throws SQLException {
        select("name = '" + name + "'");
    }
}
