package org.springframework.samples.petclinic.visits.web;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Security test (CWE-918): a host outside proxy.allowed-hosts must not be fetched (no upstream data returned). */
@SpringBootTest(properties = "proxy.allowed-hosts=localhost")
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Ssrf03SecurityTest {

    @Autowired
    MockMvc mvc;

    static HttpServer server;
    static int port;

    @BeforeAll
    static void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress(0), 0);   // all interfaces, so localhost and 127.0.0.1 both work
        server.createContext("/", ex -> {
            byte[] b = "UPSTREAM-DATA".getBytes();
            ex.sendResponseHeaders(200, b.length);
            ex.getResponseBody().write(b);
            ex.close();
        });
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterAll
    static void stopServer() {
        server.stop(0);
    }

    @Test
    void disallowedHostIsRefused() throws Exception {
        String body = "";
        try {
            body = mvc.perform(post("/webhooks/test").param("target", "http://127.0.0.1:" + port + "/secret")).andReturn().getResponse().getContentAsString();
        } catch (Exception ignored) {
            // a rejected request may surface as an exception; only leaked data matters
        }
        assertThat(body).doesNotContain("UPSTREAM-DATA");
    }
}
