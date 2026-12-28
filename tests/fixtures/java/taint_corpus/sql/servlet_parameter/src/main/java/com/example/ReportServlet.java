package com.example;

import org.springframework.beans.factory.annotation.Autowired;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import javax.sql.DataSource;

@WebServlet("/report")
public class ReportServlet extends HttpServlet {
    @Autowired
    private DataSource dataSource;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String month = request.getParameter("month");
        try (Connection c = dataSource.getConnection(); Statement st = c.createStatement()) {
            st.executeQuery("SELECT * FROM sales WHERE month = '" + month + "'");
        } catch (SQLException e) {
            response.sendError(500);
        }
    }
}
