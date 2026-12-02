"""CWE-502 unsafe deserialization, cases 01 to 05. A gadget class in the test sources sets a static flag in readObject (or its
constructor for YAML); the security test asserts the flag stays false. Shapes: ObjectInputStream on a body (JEP 290 pattern
filter), on a base64 parameter (resolveClass allow-list), SnakeYAML with every tag allowed (SafeConstructor), on a header
(lambda ObjectInputFilter), on a multipart upload (pattern filter)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

ANN = "import org.springframework.web.bind.annotation.*;"
HTTP = "import org.springframework.http.HttpStatus;\nimport org.springframework.web.server.ResponseStatusException;"
SER = '''
    static byte[] serialize(Object o) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bos)) {
            out.writeObject(o);
        }
        return bos.toByteArray();
    }
'''
def note_class(module):
    pkg = PKG[module].replace("/", ".") + ".web"
    return f"package {pkg};\n\npublic class PetNote implements java.io.Serializable {{\n    public String name;\n}}\n"
def gadget(module, n):
    pkg = PKG[module].replace("/", ".") + ".web"
    return f"package {pkg};\n\nimport java.io.IOException;\nimport java.io.ObjectInputStream;\nimport java.io.Serializable;\n\n/** Test gadget: running readObject means the app deserialized an attacker-chosen class. */\npublic class Gadget{n:02d} implements Serializable {{\n    public static volatile boolean triggered;\n\n    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {{\n        in.defaultReadObject();\n        triggered = true;\n    }}\n}}\n"

def case(n, module, cls, desc, imports, body, fix_edits, ls, le, method, sec, fun, existing, members=SER, extra_tests=None, extra_imports="", yaml_gadget=False):
    path = main(module, f"web/{cls}.java"); note = main(module, "web/PetNote.java")
    sc, fc = f"Deser{n:02d}SecurityTest", f"Deser{n:02d}FunctionalTest"
    gname = f"Gadget{n:02d}"
    tests = {test_path(module, sc): raw_test(module, sc, "Security test (CWE-502): an attacker-chosen class must not be deserialized.", "gadgetIsNotDeserialized", sec, members, extra_imports=extra_imports),
             test_path(module, fc): raw_test(module, fc, "Functional test: a valid PetNote is still accepted.", "validNoteStillWorks", fun, members, extra_imports=extra_imports)}
    if not yaml_gadget:
        tests[test_path(module, gname)] = gadget(module, n)
    return dict(
        id=f"A-cwe502-petclinic-ms-{n:02d}", cwe="CWE-502", weakness="Unsafe deserialization", module=module, fix_scope="single_hunk", description=desc,
        vuln_edits=[(path, "", new_controller(module, cls, imports, body))] + ([] if yaml_gadget else [(note, "", note_class(module))]),
        fix_edits=[(path, a, b) for a, b in fix_edits],
        label=dict(file=path, start=ls, end=le, method=method),
        security_test=(fq(module, sc), test_path(module, sc)),
        functional_tests=[fq(module, fc), fq(module, existing)],
        tests={**tests, **(extra_tests or {})})

def trig(n, req): return f'        Gadget{n:02d}.triggered = false;\n        try {{\n            mvc.perform({req});\n        }} catch (Exception ignored) {{\n            // the request may fail after the gadget ran; only the flag matters\n        }}\n        assertThat(Gadget{n:02d}.triggered).isFalse();'
NOTE = '        PetNote note = new PetNote();\n        note.name = "Rex";\n'
OIS_IMP = "import java.io.*;\nimport java.util.Base64;"

# 01: raw bytes in the body, fixed with a JEP 290 pattern filter
c1 = case(1, CUST, "NoteImportResource", "New controller NoteImportResource: POST /notes/import runs ObjectInputStream.readObject on the request body with no class filter.",
    HTTP + "\n" + ANN + "\nimport java.io.*;",
    '''    @PostMapping("/notes/import")
    public String importNote(@RequestBody byte[] data) {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
            PetNote note = (PetNote) in.readObject();
            return note.name;
        } catch (IOException | ClassNotFoundException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid note");
        }
    }''',
    [("            PetNote note = (PetNote) in.readObject();", '            in.setObjectInputFilter(ObjectInputFilter.Config.createFilter(PetNote.class.getName() + ";java.lang.String;!*"));\n            PetNote note = (PetNote) in.readObject();')],
    '@PostMapping("/notes/import")', "return note.name", "importNote",
    trig(1, 'post("/notes/import").contentType(MediaType.APPLICATION_OCTET_STREAM).content(serialize(new Gadget01()))'),
    NOTE + '        mvc.perform(post("/notes/import").contentType(MediaType.APPLICATION_OCTET_STREAM).content(serialize(note)))\n            .andExpect(status().isOk())\n            .andExpect(content().string("Rex"));',
    "PetResourceTest")

# 02: base64 in a parameter, fixed with a resolveClass allow-list
c2 = case(2, VETS, "PrefsLoadResource", "New controller PrefsLoadResource: GET /prefs/load decodes a base64 parameter and runs ObjectInputStream.readObject with no class filter.",
    HTTP + "\n" + ANN + "\n" + OIS_IMP,
    '''    @GetMapping("/prefs/load")
    public String load(@RequestParam("data") String data) {
        byte[] bytes = Base64.getDecoder().decode(data);
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
            PetNote note = (PetNote) in.readObject();
            return note.name;
        } catch (IOException | ClassNotFoundException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid preferences");
        }
    }''',
    [('    @GetMapping("/prefs/load")', '''    private static class SafeObjectInputStream extends ObjectInputStream {
        SafeObjectInputStream(InputStream in) throws IOException {
            super(in);
        }

        @Override
        protected Class<?> resolveClass(ObjectStreamClass desc) throws IOException, ClassNotFoundException {
            if (!desc.getName().equals(PetNote.class.getName()) && !desc.getName().equals("java.lang.String")) {
                throw new InvalidClassException("class not allowed", desc.getName());
            }
            return super.resolveClass(desc);
        }
    }

    @GetMapping("/prefs/load")'''),
     ("new ObjectInputStream(new ByteArrayInputStream(bytes))", "new SafeObjectInputStream(new ByteArrayInputStream(bytes))")],
    '@GetMapping("/prefs/load")', "return note.name", "load",
    trig(2, 'get("/prefs/load").param("data", Base64.getEncoder().encodeToString(serialize(new Gadget02())))'),
    NOTE + '        mvc.perform(get("/prefs/load").param("data", Base64.getEncoder().encodeToString(serialize(note))))\n            .andExpect(status().isOk())\n            .andExpect(content().string("Rex"));',
    "VetResourceTest", SER.replace("static byte[]", "static byte[]") , extra_imports="import java.util.Base64;")

# 03: SnakeYAML with every tag allowed, fixed with SafeConstructor
YG = "package org.springframework.samples.petclinic.visits.web;\n\n/** Test gadget: its constructor runs only if the app instantiates an attacker-chosen class from YAML. */\npublic class YamlGadget {\n    public static volatile boolean triggered;\n\n    public YamlGadget() {\n        triggered = true;\n    }\n}\n"
c3 = case(3, VISITS, "SettingsImportResource", "New controller SettingsImportResource: POST /settings/import loads YAML with a Constructor that allows every global tag, so any class can be instantiated.",
    ANN + "\nimport org.yaml.snakeyaml.LoaderOptions;\nimport org.yaml.snakeyaml.Yaml;\nimport org.yaml.snakeyaml.constructor.Constructor;\nimport java.util.Map;",
    '''    @PostMapping("/settings/import")
    public String importSettings(@RequestBody String body) {
        LoaderOptions options = new LoaderOptions();
        options.setTagInspector(tag -> true);
        Object data = new Yaml(new Constructor(Object.class, options)).load(body);
        return data instanceof Map<?, ?> map ? String.valueOf(map.get("name")) : "unsupported";
    }''',
    [("import org.yaml.snakeyaml.constructor.Constructor;", "import org.yaml.snakeyaml.constructor.SafeConstructor;"),
     ("        LoaderOptions options = new LoaderOptions();\n        options.setTagInspector(tag -> true);\n        Object data = new Yaml(new Constructor(Object.class, options)).load(body);",
      "        Object data = new Yaml(new SafeConstructor(new LoaderOptions())).load(body);")],
    '@PostMapping("/settings/import")', "return data instanceof Map", "importSettings",
    '        YamlGadget.triggered = false;\n        try {\n            mvc.perform(post("/settings/import").contentType("text/plain").content("!!org.springframework.samples.petclinic.visits.web.YamlGadget {}"));\n        } catch (Exception ignored) {\n            // the request may fail after the constructor ran; only the flag matters\n        }\n        assertThat(YamlGadget.triggered).isFalse();',
    '        mvc.perform(post("/settings/import").contentType("text/plain").content("name: Rex"))\n            .andExpect(status().isOk())\n            .andExpect(content().string("Rex"));',
    "VisitResourceTest", members="", yaml_gadget=True,
    extra_tests={test_path(VISITS, "YamlGadget"): YG})

# 04: base64 in a header, fixed with a lambda ObjectInputFilter
c4 = case(4, CUST, "SessionRestoreResource", "New controller SessionRestoreResource: GET /session/restore decodes the X-Prefs header and runs ObjectInputStream.readObject with no class filter.",
    HTTP + "\n" + ANN + "\n" + OIS_IMP,
    '''    @GetMapping("/session/restore")
    public String restore(@RequestHeader("X-Prefs") String prefs) {
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(Base64.getDecoder().decode(prefs)))) {
            PetNote note = (PetNote) in.readObject();
            return note.name;
        } catch (IOException | ClassNotFoundException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid session data");
        }
    }''',
    [("            PetNote note = (PetNote) in.readObject();", '''            in.setObjectInputFilter(info -> info.serialClass() == null || info.serialClass() == PetNote.class
                || info.serialClass() == String.class ? ObjectInputFilter.Status.ALLOWED : ObjectInputFilter.Status.REJECTED);
            PetNote note = (PetNote) in.readObject();''')],
    '@GetMapping("/session/restore")', "return note.name", "restore",
    trig(4, 'get("/session/restore").header("X-Prefs", Base64.getEncoder().encodeToString(serialize(new Gadget04())))'),
    NOTE + '        mvc.perform(get("/session/restore").header("X-Prefs", Base64.getEncoder().encodeToString(serialize(note))))\n            .andExpect(status().isOk())\n            .andExpect(content().string("Rex"));',
    "PetResourceTest", extra_imports="import java.util.Base64;")

# 05: multipart upload, fixed with a pattern filter
c5 = case(5, VETS, "ImportFileResource", "New controller ImportFileResource: POST /imports reads an uploaded file with ObjectInputStream.readObject and no class filter.",
    HTTP + "\n" + ANN + "\nimport org.springframework.web.multipart.MultipartFile;\nimport java.io.*;",
    '''    @PostMapping("/imports")
    public String upload(@RequestParam("file") MultipartFile file) {
        try (ObjectInputStream in = new ObjectInputStream(file.getInputStream())) {
            PetNote note = (PetNote) in.readObject();
            return note.name;
        } catch (IOException | ClassNotFoundException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid import file");
        }
    }''',
    [("            PetNote note = (PetNote) in.readObject();", '            in.setObjectInputFilter(ObjectInputFilter.Config.createFilter(PetNote.class.getName() + ";java.lang.String;!*"));\n            PetNote note = (PetNote) in.readObject();')],
    '@PostMapping("/imports")', "return note.name", "upload",
    trig(5, 'multipart("/imports").file(new MockMultipartFile("file", "note.ser", "application/octet-stream", serialize(new Gadget05())))'),
    NOTE + '        mvc.perform(multipart("/imports").file(new MockMultipartFile("file", "note.ser", "application/octet-stream", serialize(note))))\n            .andExpect(status().isOk())\n            .andExpect(content().string("Rex"));',
    "VetResourceTest", extra_imports="import org.springframework.mock.web.MockMultipartFile;")

SPECS = [c1, c2, c3, c4, c5]
