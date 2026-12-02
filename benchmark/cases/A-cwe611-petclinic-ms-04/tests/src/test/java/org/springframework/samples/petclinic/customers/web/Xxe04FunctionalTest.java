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

/** Functional test: ordinary XML is still processed. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Xxe04FunctionalTest {

    @Autowired
    MockMvc mvc;

    static final Path SECRET = Path.of(System.getProperty("java.io.tmpdir"), "sr-xxe-secret.txt");

    @BeforeAll
    static void createSecret() throws IOException {
        Files.writeString(SECRET, "TOPSECRET");
    }

    @Test
    void ordinaryXmlStillWorks() throws Exception {
        mvc.perform(post("/notes/xml-text").contentType(MediaType.APPLICATION_XML).content("<note>hello</note>"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("hello")));
    }
}
