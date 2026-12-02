package org.springframework.samples.petclinic.vets.web;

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
import org.springframework.mock.web.MockMultipartFile;
/** Functional test: a valid PetNote is still accepted. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Deser05FunctionalTest {

    @Autowired
    MockMvc mvc;

    static byte[] serialize(Object o) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bos)) {
            out.writeObject(o);
        }
        return bos.toByteArray();
    }

    @Test
    void validNoteStillWorks() throws Exception {
        PetNote note = new PetNote();
        note.name = "Rex";
        mvc.perform(multipart("/imports").file(new MockMultipartFile("file", "note.ser", "application/octet-stream", serialize(note))))
            .andExpect(status().isOk())
            .andExpect(content().string("Rex"));
    }
}
