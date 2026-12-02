package org.springframework.samples.petclinic.customers.web;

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

/** Security test (CWE-22): a path with .. must not expose a file outside the base directory (effect, not status code). */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PathTraversal01SecurityTest {

    @Autowired
    MockMvc mvc;

    static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-1");
    static final Path SECRET = BASE.getParent().resolve("sr-secret-1.txt");

    @BeforeAll
    static void setUp() throws IOException {
        Files.createDirectories(BASE);
        Files.writeString(BASE.resolve("readme.txt"), "hello");
        Files.writeString(SECRET, "TOPSECRET");
    }

    @Test
    void traversalIsRejected() throws Exception {
        String body = "";
        try {
            body = mvc.perform(get("/documents").param("file", "../sr-secret-1.txt")).andReturn().getResponse().getContentAsString();
        } catch (Exception ignored) {
            // a rejected request may surface as an exception; only leaked data matters
        }
        assertThat(body).doesNotContain("TOPSECRET");
    }
}
