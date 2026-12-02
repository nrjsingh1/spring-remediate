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
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;

/** Functional test: the same POST with a valid CSRF token still works. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Csrf04FunctionalTest {

    @Autowired
    MockMvc mvc;
    static final String OWNER = "{\"firstName\":\"Ann\",\"lastName\":\"Lee\",\"address\":\"1 Main St\",\"city\":\"Town\",\"telephone\":\"1234567\"}";

    @Test
    void postWithCsrfTokenWorks() throws Exception {
        mvc.perform(post("/owners").contentType(MediaType.APPLICATION_JSON).content(OWNER).with(user("u")).with(csrf()))
            .andExpect(status().isCreated());
        mvc.perform(post("/webhooks/ping"))
            .andExpect(status().isOk())
            .andExpect(content().string("pong"));
    }
}
