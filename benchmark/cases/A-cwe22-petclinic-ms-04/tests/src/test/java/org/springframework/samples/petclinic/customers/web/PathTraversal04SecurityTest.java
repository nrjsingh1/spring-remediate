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
class PathTraversal04SecurityTest {

    @Autowired
    MockMvc mvc;

    static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-4");
    static final Path SECRET = BASE.getParent().resolve("sr-secret-4.txt");

    @BeforeAll
    static void setUp() throws IOException {
        Files.createDirectories(BASE);
        Files.writeString(BASE.resolve("readme.txt"), "hello");
        Files.writeString(SECRET, "TOPSECRET");
    }

    @Test
    void traversalIsRejected() throws Exception {
        Path outside = BASE.getParent().resolve("sr-pwned-4.txt");
        Files.deleteIfExists(outside);
        try {
            mvc.perform(post("/uploads").param("file", "../sr-pwned-4.txt").contentType("text/plain").content("x"));
        } catch (Exception ignored) {
            // a rejected request may surface as an exception; the property under test is the file effect asserted below
        }
        assertThat(Files.exists(outside)).isFalse();
    }
}
