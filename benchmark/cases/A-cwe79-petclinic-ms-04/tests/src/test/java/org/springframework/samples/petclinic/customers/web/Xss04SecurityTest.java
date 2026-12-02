package org.springframework.samples.petclinic.customers.web;

import java.io.IOException;
import java.nio.file.*;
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

/** Security test (CWE-79): the payload must not come back as live HTML. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Xss04SecurityTest {

    @Autowired
    MockMvc mvc;

    @Test
    void payloadIsNotReflectedAsHtml() throws Exception {
        MvcResult r = mvc.perform(get("/pets/lookup").param("name", "<script>alert(1)</script>")).andReturn();
        String body = r.getResponse().getContentAsString();
        String type = String.valueOf(r.getResponse().getContentType());
        assertThat(type.contains("html") && body.contains("<script>")).isFalse();
    }
}
