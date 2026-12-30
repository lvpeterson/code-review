package com.example;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;

@WebServlet("/template")
public class ReportServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String page = request.getParameter("page");
        try (BufferedReader in = new BufferedReader(new FileReader("/srv/pages/" + page))) {
            response.getWriter().write(Integer.toString(in.readLine().length()));
        }
    }
}
