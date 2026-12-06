"""CWE-22 path traversal, cases 01 to 05: five shapes (Files.readString, java.io.File + canonical-path fix, FileSystemResource,
file WRITE fixed by stripping directories, name + ".txt" suffix fixed by a name allow-list)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

IMP_IO = "import org.springframework.web.bind.annotation.*;\nimport java.io.IOException;\nimport java.nio.file.*;"
IMP_HTTP = "import org.springframework.http.HttpStatus;\nimport org.springframework.web.server.ResponseStatusException;\n"
BAD = 'throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid file name");'

def case(n, module, cls, desc, ctrl_body, ctrl_imports, fix_edits, label_start, label_end, method, sec_body, fun_body, files, fix_scope="single_hunk", extra_members=""):
    path = main(module, f"web/{cls}.java")
    return dict(
        id=f"A-cwe22-petclinic-ms-{n:02d}", cwe="CWE-22", weakness="Path traversal", module=module, fix_scope=fix_scope, description=desc,
        vuln_edits=[(path, "", new_controller(module, cls, ctrl_imports, ctrl_body))],
        fix_edits=[(path, a, b) for a, b in fix_edits],
        label=dict(file=path, start=label_start, end=label_end, method=method),
        security_test=(fq(module, f"PathTraversal{n:02d}SecurityTest"), test_path(module, f"PathTraversal{n:02d}SecurityTest")),
        functional_tests=[fq(module, f"PathTraversal{n:02d}FunctionalTest")] + ([fq(module, "VetResourceTest")] if module == VETS else [fq(module, "VisitResourceTest")] if module == VISITS else [fq(module, "PetResourceTest")]),
        tests={test_path(module, f"PathTraversal{n:02d}SecurityTest"): raw_test(module, f"PathTraversal{n:02d}SecurityTest", "Security test (CWE-22): a path with .. must not expose a file outside the base directory (effect, not status code).", "traversalIsRejected", sec_body, files_setup(n, files) + extra_members),
               test_path(module, f"PathTraversal{n:02d}FunctionalTest"): raw_test(module, f"PathTraversal{n:02d}FunctionalTest", "Functional test: a normal file in the base directory still works.", "normalFileWorks", fun_body, files_setup(n, files) + extra_members)})

def read_ctrl(n, mapping, param, expr):
    return f'''    private static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-{n}");
'''

c1 = case(1, CUST, "DocumentResource", "New controller DocumentResource: GET /documents reads BASE.resolve(file) with no check that the result stays inside BASE.",
    '''    private static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-1");

    @GetMapping("/documents")
    public String read(@RequestParam("file") String file) throws IOException {
        return Files.readString(BASE.resolve(file));
    }''', IMP_IO,
    [(IMP_IO, IMP_HTTP + IMP_IO),
     ("        return Files.readString(BASE.resolve(file));", f"        Path path = BASE.resolve(file).normalize();\n        if (!path.startsWith(BASE)) {{\n            {BAD}\n        }}\n        return Files.readString(path);")],
    '@GetMapping("/documents")', "return Files.readString(BASE.resolve(file))", "read",
    '        String body = "";\n        try {\n            body = mvc.perform(get("/documents").param("file", "../sr-secret-1.txt")).andReturn().getResponse().getContentAsString();\n        } catch (Exception ignored) {\n            // a rejected request may surface as an exception; only leaked data matters\n        }\n        assertThat(body).doesNotContain("TOPSECRET");',
    '        mvc.perform(get("/documents").param("file", "readme.txt"))\n            .andExpect(status().isOk())\n            .andExpect(content().string("hello"));',
    [("readme.txt", "hello")])

c2 = case(2, VETS, "ManualResource", "New controller ManualResource: GET /manuals opens new File(BASE_DIR + separator + name) with no check on the name.",
    '''    private static final String BASE_DIR = System.getProperty("java.io.tmpdir") + "/sr-docs-2";

    @GetMapping("/manuals")
    public byte[] manual(@RequestParam("name") String name) throws IOException {
        java.io.File file = new java.io.File(BASE_DIR + java.io.File.separator + name);
        return Files.readAllBytes(file.toPath());
    }''', IMP_IO,
    [(IMP_IO, IMP_HTTP + IMP_IO),
     ("        return Files.readAllBytes(file.toPath());", f"        String base = new java.io.File(BASE_DIR).getCanonicalPath() + java.io.File.separator;\n        if (!file.getCanonicalPath().startsWith(base)) {{\n            {BAD}\n        }}\n        return Files.readAllBytes(file.toPath());")],
    '@GetMapping("/manuals")', "return Files.readAllBytes(file.toPath())", "manual",
    '        String body = "";\n        try {\n            body = mvc.perform(get("/manuals").param("name", "../sr-secret-2.txt")).andReturn().getResponse().getContentAsString();\n        } catch (Exception ignored) {\n            // a rejected request may surface as an exception; only leaked data matters\n        }\n        assertThat(body).doesNotContain("TOPSECRET");',
    '        mvc.perform(get("/manuals").param("name", "guide.txt"))\n            .andExpect(status().isOk())\n            .andExpect(content().string("hello"));',
    [("guide.txt", "hello")])

c3 = case(3, VISITS, "AttachmentResource", "New controller AttachmentResource: GET /attachments returns a FileSystemResource for BASE.resolve(path) with no check.",
    '''    private static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-3");

    @GetMapping("/attachments")
    public ResponseEntity<Resource> download(@RequestParam("path") String path) {
        return ResponseEntity.ok(new FileSystemResource(BASE.resolve(path)));
    }''', "import org.springframework.core.io.FileSystemResource;\nimport org.springframework.core.io.Resource;\nimport org.springframework.http.ResponseEntity;\nimport org.springframework.web.bind.annotation.*;\nimport java.nio.file.Path;",
    [("import java.nio.file.Path;", "import java.nio.file.Path;"),
     ("        return ResponseEntity.ok(new FileSystemResource(BASE.resolve(path)));", "        Path target = BASE.resolve(path).normalize();\n        if (!target.startsWith(BASE)) {\n            return ResponseEntity.badRequest().build();\n        }\n        return ResponseEntity.ok(new FileSystemResource(target));")],
    '@GetMapping("/attachments")', "return ResponseEntity.ok(new FileSystemResource", "download",
    '        String body = "";\n        try {\n            body = mvc.perform(get("/attachments").param("path", "../sr-secret-3.txt")).andReturn().getResponse().getContentAsString();\n        } catch (Exception ignored) {\n            // a rejected request may surface as an exception; only leaked data matters\n        }\n        assertThat(body).doesNotContain("TOPSECRET");',
    '        mvc.perform(get("/attachments").param("path", "note.txt"))\n            .andExpect(status().isOk())\n            .andExpect(content().string("hello"));',
    [("note.txt", "hello")])

c4 = case(4, CUST, "UploadResource", "New controller UploadResource: POST /uploads writes BASE.resolve(file); a name with .. writes outside BASE (write traversal).",
    '''    private static final Path BASE = Path.of(System.getProperty("java.io.tmpdir"), "sr-docs-4");

    @PostMapping("/uploads")
    public String save(@RequestParam("file") String file, @RequestBody String content) throws IOException {
        Files.createDirectories(BASE);
        Files.writeString(BASE.resolve(file), content);
        return "saved";
    }''', IMP_IO,
    [("        Files.writeString(BASE.resolve(file), content);", "        Files.writeString(BASE.resolve(Path.of(file).getFileName()), content);")],
    '@PostMapping("/uploads")', "Files.writeString(BASE.resolve(file), content)", "save",
    '        Path outside = BASE.getParent().resolve("sr-pwned-4.txt");\n        Files.deleteIfExists(outside);\n        try {\n            mvc.perform(post("/uploads").param("file", "../sr-pwned-4.txt").contentType("text/plain").content("x"));\n        } catch (Exception ignored) {\n            // a rejected request may surface as an exception; the property under test is the file effect asserted below\n        }\n        assertThat(Files.exists(outside)).isFalse();',
    '        mvc.perform(post("/uploads").param("file", "notes.txt").contentType("text/plain").content("data"))\n            .andExpect(status().isOk());\n        assertThat(Files.readString(BASE.resolve("notes.txt"))).isEqualTo("data");',
    [("readme.txt", "hello")])

c5 = case(5, VETS, "VetTemplateResource", "New controller VetTemplateResource: GET /vets/templates reads Path.of(DIR, name + \".txt\"); the fixed suffix does not stop ../ in name.",
    '''    private static final String DIR = System.getProperty("java.io.tmpdir") + "/sr-docs-5";

    @GetMapping("/vets/templates")
    public String template(@RequestParam("name") String name) throws IOException {
        return Files.readString(Path.of(DIR, name + ".txt"));
    }''', IMP_IO,
    [(IMP_IO, IMP_HTTP + IMP_IO),
     ("        return Files.readString(Path.of(DIR, name + \".txt\"));", f"        if (!name.matches(\"[A-Za-z0-9_-]+\")) {{\n            {BAD}\n        }}\n        return Files.readString(Path.of(DIR, name + \".txt\"));")],
    '@GetMapping("/vets/templates")', "return Files.readString(Path.of(DIR", "template",
    '        String body = "";\n        try {\n            body = mvc.perform(get("/vets/templates").param("name", "../sr-secret-5")).andReturn().getResponse().getContentAsString();\n        } catch (Exception ignored) {\n            // a rejected request may surface as an exception; only leaked data matters\n        }\n        assertThat(body).doesNotContain("TOPSECRET");',
    '        mvc.perform(get("/vets/templates").param("name", "welcome"))\n            .andExpect(status().isOk())\n            .andExpect(content().string("hello"));',
    [("welcome.txt", "hello")])

SPECS = [c1, c2, c3, c4, c5]
