package com.example;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;

@WebServlet("/proxy")
public class ReportServlet extends HttpServlet {
    private final OkHttpClient client = new OkHttpClient();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        String url = request.getParameter("url");
        Request outbound = new Request.Builder().url(url).build();
        try (Response reply = client.newCall(outbound).execute()) {
            response.setStatus(reply.code());
        }
    }
}
