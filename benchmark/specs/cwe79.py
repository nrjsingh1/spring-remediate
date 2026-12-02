"""CWE-79 cross-site scripting, cases 01 to 05: stored (DB value in an HTML card), reflected in element text, reflected in a
table, reflected in an error body (fixed by content type), reflected in an HTML attribute."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

PAYLOAD = "<script>alert(1)</script>"
ATTR_PAYLOAD = '\\"><script>alert(1)</script>'   # Java source needs the quote escaped
HU = "import org.springframework.web.util.HtmlUtils;"
JDBC = "\n    @Autowired\n    JdbcTemplate jdbc;\n"
NO_SCRIPT = '        assertThat(body.contains("<script>")).isFalse();'

def case(n, module, cls, desc, ctrl_imports, ctrl_body, fix_edits, label_start, label_end, method, sec_body, fun_body, existing_test, members=""):
    path = main(module, f"web/{cls}.java")
    sc, fc = f"Xss{n:02d}SecurityTest", f"Xss{n:02d}FunctionalTest"
    return dict(
        id=f"A-cwe79-petclinic-ms-{n:02d}", cwe="CWE-79", weakness="Cross-site scripting", module=module, fix_scope="single_hunk", description=desc,
        vuln_edits=[(path, "", new_controller(module, cls, ctrl_imports, ctrl_body))],
        fix_edits=[(path, a, b) for a, b in fix_edits],
        label=dict(file=path, start=label_start, end=label_end, method=method),
        security_test=(fq(module, sc), test_path(module, sc)),
        functional_tests=[fq(module, fc), fq(module, existing_test)],
        tests={test_path(module, sc): raw_test(module, sc, "Security test (CWE-79): the payload must not come back as live HTML.", "payloadIsNotReflectedAsHtml", sec_body, members),
               test_path(module, fc): raw_test(module, fc, "Functional test: normal input still appears in the page.", "normalInputStillWorks", fun_body, members)})

IMP = "import org.springframework.http.MediaType;\nimport org.springframework.web.bind.annotation.*;"
ANN = "import org.springframework.web.bind.annotation.*;"

# 01 stored XSS: owner name from the database into an HTML card
c1 = case(1, CUST, "OwnerCardResource",
    "Stored XSS: new controller OwnerCardResource, GET /owners/{id}/card, puts the stored owner names into HTML without escaping.",
    IMP + "\nimport org.springframework.samples.petclinic.customers.model.Owner;\nimport org.springframework.samples.petclinic.customers.model.OwnerRepository;",
    '''    private final OwnerRepository ownerRepository;

    OwnerCardResource(OwnerRepository ownerRepository) {
        this.ownerRepository = ownerRepository;
    }

    @GetMapping(value = "/owners/{ownerId}/card", produces = MediaType.TEXT_HTML_VALUE)
    public String card(@PathVariable("ownerId") int ownerId) {
        Owner owner = ownerRepository.findById(ownerId).orElseThrow();
        return "<div class=\\"owner\\"><h2>" + owner.getFirstName() + " " + owner.getLastName() + "</h2></div>";
    }''',
    [(ANN, ANN + "\n" + HU),
     ('owner.getFirstName() + " " + owner.getLastName() + "</h2>', 'HtmlUtils.htmlEscape(owner.getFirstName()) + " " + HtmlUtils.htmlEscape(owner.getLastName()) + "</h2>')],
    '@GetMapping(value = "/owners/{ownerId}/card"', 'return "<div class', "card",
    f'        jdbc.update("UPDATE owners SET first_name = ? WHERE id = 2", "{PAYLOAD}");\n        String body = mvc.perform(get("/owners/2/card")).andReturn().getResponse().getContentAsString();\n{NO_SCRIPT}',
    '        mvc.perform(get("/owners/1/card"))\n            .andExpect(status().isOk())\n            .andExpect(content().string(containsString("George")));',
    "PetResourceTest", JDBC)

# 02 reflected XSS in element text
c2 = case(2, VETS, "VetSearchPageResource",
    "Reflected XSS: new controller VetSearchPageResource, GET /vets/search-page, echoes the q parameter into an h1 without escaping.",
    IMP,
    '''    @GetMapping(value = "/vets/search-page", produces = MediaType.TEXT_HTML_VALUE)
    public String page(@RequestParam("q") String q) {
        return "<h1>Results for " + q + "</h1>";
    }''',
    [(ANN, ANN + "\n" + HU), ('"<h1>Results for " + q + "</h1>"', '"<h1>Results for " + HtmlUtils.htmlEscape(q) + "</h1>"')],
    '@GetMapping(value = "/vets/search-page"', 'return "<h1>Results for', "page",
    f'        String body = mvc.perform(get("/vets/search-page").param("q", "{PAYLOAD}")).andReturn().getResponse().getContentAsString();\n{NO_SCRIPT}',
    '        mvc.perform(get("/vets/search-page").param("q", "Carter"))\n            .andExpect(status().isOk())\n            .andExpect(content().string(containsString("Results for Carter")));',
    "VetResourceTest")

# 03 reflected XSS in a table cell, ResponseEntity with explicit header
c3 = case(3, VISITS, "VisitReportResource",
    "Reflected XSS: new controller VisitReportResource, GET /visits/report, puts the description parameter into a table cell without escaping.",
    "import org.springframework.http.HttpHeaders;\nimport org.springframework.http.MediaType;\nimport org.springframework.http.ResponseEntity;\n" + ANN,
    '''    @GetMapping("/visits/report")
    public ResponseEntity<String> report(@RequestParam("description") String description) {
        String html = "<table><tr><td>" + description + "</td></tr></table>";
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE).body(html);
    }''',
    [(ANN, ANN + "\n" + HU), ('"<table><tr><td>" + description + "</td></tr></table>"', '"<table><tr><td>" + HtmlUtils.htmlEscape(description) + "</td></tr></table>"')],
    '@GetMapping("/visits/report")', "return ResponseEntity.ok()", "report",
    f'        String body = mvc.perform(get("/visits/report").param("description", "{PAYLOAD}")).andReturn().getResponse().getContentAsString();\n{NO_SCRIPT}',
    '        mvc.perform(get("/visits/report").param("description", "neutered"))\n            .andExpect(status().isOk())\n            .andExpect(content().string(containsString("<td>neutered</td>")));',
    "VisitResourceTest")

# 04 reflected XSS in a 404 body; fixed by serving text/plain (content-type fix)
c4 = case(4, CUST, "PetLookupResource",
    "Reflected XSS: new controller PetLookupResource, GET /pets/lookup, returns a 404 HTML body that contains the name parameter unescaped.",
    "import org.springframework.http.HttpStatus;\nimport org.springframework.http.MediaType;\nimport org.springframework.http.ResponseEntity;\n" + ANN,
    '''    @GetMapping(value = "/pets/lookup", produces = MediaType.TEXT_HTML_VALUE)
    public ResponseEntity<String> lookup(@RequestParam("name") String name) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body("<p>Pet " + name + " not found</p>");
    }''',
    [("produces = MediaType.TEXT_HTML_VALUE", "produces = MediaType.TEXT_PLAIN_VALUE")],
    '@GetMapping(value = "/pets/lookup"', "return ResponseEntity.status", "lookup",
    f'        MvcResult r = mvc.perform(get("/pets/lookup").param("name", "{PAYLOAD}")).andReturn();\n        String body = r.getResponse().getContentAsString();\n        String type = String.valueOf(r.getResponse().getContentType());\n        assertThat(type.contains("html") && body.contains("<script>")).isFalse();',
    '        mvc.perform(get("/pets/lookup").param("name", "Tom"))\n            .andExpect(status().isNotFound())\n            .andExpect(content().string(containsString("Tom")));',
    "PetResourceTest")

# 05 reflected XSS in an HTML attribute (quote breaks out)
c5 = case(5, VETS, "VetLinkResource",
    "Reflected XSS: new controller VetLinkResource, GET /vets/link, puts the name parameter inside an href attribute; a quote breaks out of the attribute.",
    IMP,
    '''    @GetMapping(value = "/vets/link", produces = MediaType.TEXT_HTML_VALUE)
    public String link(@RequestParam("name") String name) {
        return "<a href=\\"/vets?name=" + name + "\\">filter</a>";
    }''',
    [(ANN, ANN + "\n" + HU), ('"<a href=\\"/vets?name=" + name + "\\">filter</a>"', '"<a href=\\"/vets?name=" + HtmlUtils.htmlEscape(name) + "\\">filter</a>"')],
    '@GetMapping(value = "/vets/link"', 'return "<a href', "link",
    f'        String body = mvc.perform(get("/vets/link").param("name", "{ATTR_PAYLOAD}")).andReturn().getResponse().getContentAsString();\n{NO_SCRIPT}',
    '        mvc.perform(get("/vets/link").param("name", "Carter"))\n            .andExpect(status().isOk())\n            .andExpect(content().string(containsString("name=Carter")));',
    "VetResourceTest")

SPECS = [c1, c2, c3, c4, c5]
