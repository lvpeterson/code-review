package com.example;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.sql.SQLException;

@WebServlet("/session")
public class ReportServlet extends HttpServlet {
    private QueryRunner runner;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String token = request.getCookies()[0].getValue();
        try {
            runner.run("SELECT * FROM sessions WHERE token = '" + token + "'");
        } catch (SQLException e) {
            response.sendError(500);
        }
    }
}
