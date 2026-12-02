"""CWE-918 server-side request forgery, cases 01 to 05. Bug pattern: the controller declares a proxy.allowed-hosts property
but never enforces it. Tests run a local HTTP server in the test JVM (nothing leaves the machine): the security test asks for
http://127.0.0.1:<port>/ (not in the allow-list), the functional test asks for http://localhost:<port>/ (in the list)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

PROPS = '(properties = "proxy.allowed-hosts=localhost")'
ANN = "import org.springframework.web.bind.annotation.*;"
VAL = "import org.springframework.beans.factory.annotation.Value;"
FIXIMP = "import org.springframework.http.HttpStatus;\nimport org.springframework.web.server.ResponseStatusException;\nimport java.net.URI;\nimport java.util.List;"
ALLOWED = '    @Value("${proxy.allowed-hosts:api.example.org}")\n    private List<String> allowedHosts;\n'
CHECK = '''        String host = URI.create({u}).getHost();
        if (host == null || !allowedHosts.contains(host)) {{
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "host not allowed");
        }}
'''

def case(n, module, cls, desc, imports, body, fix_edits, ls, le, method, req, existing, post=False):
    path = main(module, f"web/{cls}.java")
    sc, fc = f"Ssrf{n:02d}SecurityTest", f"Ssrf{n:02d}FunctionalTest"
    verb = "post" if post else "get"; name = "target" if cls == "WebhookTestResource" else ("host" if cls == "StatusProxyResource" else "url")
    ep = {"UrlFetchResource": "/fetch", "LinkPreviewResource": "/preview", "WebhookTestResource": "/webhooks/test", "StatusProxyResource": "/status", "ImageProxyResource": "/image-proxy"}[cls]
    def req_for(h, p): return f'{verb}("{ep}").param("{name}", "{p}")'
    if cls == "StatusProxyResource":
        sec_v, fun_v = '"127.0.0.1:" + port', '"localhost:" + port'
    else:
        sec_v, fun_v = '"http://127.0.0.1:" + port + "/secret"', '"http://localhost:" + port + "/ok"'
    sec = '        String body = "";\n        try {\n            body = mvc.perform(' + f'{verb}("{ep}").param("{name}", {sec_v})' + ').andReturn().getResponse().getContentAsString();\n        } catch (Exception ignored) {\n            // a rejected request may surface as an exception; only leaked data matters\n        }\n        assertThat(body).doesNotContain("UPSTREAM-DATA");'
    fun = f'        mvc.perform({verb}("{ep}").param("{name}", {fun_v}))\n            .andExpect(status().isOk())\n            .andExpect(content().string("UPSTREAM-DATA"));'
    return dict(
        id=f"A-cwe918-petclinic-ms-{n:02d}", cwe="CWE-918", weakness="Server-side request forgery", module=module, fix_scope="single_hunk", description=desc,
        vuln_edits=[(path, "", new_controller(module, cls, imports, body))],
        fix_edits=[(path, a, b) for a, b in fix_edits],
        label=dict(file=path, start=ls, end=le, method=method),
        security_test=(fq(module, sc), test_path(module, sc)),
        functional_tests=[fq(module, fc), fq(module, existing)],
        tests={test_path(module, sc): raw_test(module, sc, "Security test (CWE-918): a host outside proxy.allowed-hosts must not be fetched (no upstream data returned).", "disallowedHostIsRefused", sec, LOCAL_SERVER, props=PROPS),
               test_path(module, fc): raw_test(module, fc, "Functional test: an allowed host is still fetched.", "allowedHostStillWorks", fun, LOCAL_SERVER, props=PROPS)})

c1 = case(1, CUST, "UrlFetchResource", "New controller UrlFetchResource: GET /fetch passes the url parameter to RestTemplate; proxy.allowed-hosts is declared but never checked.",
    VAL + "\n" + ANN + "\nimport org.springframework.web.client.RestTemplate;\nimport java.util.List;",
    '''    private final RestTemplate restTemplate = new RestTemplate();

''' + ALLOWED + '''
    @GetMapping("/fetch")
    public String fetch(@RequestParam("url") String url) {
        return restTemplate.getForObject(url, String.class);
    }''',
    [("import java.util.List;", FIXIMP), ("        return restTemplate.getForObject(url, String.class);", CHECK.format(u="url") + "        return restTemplate.getForObject(url, String.class);")],
    '@GetMapping("/fetch")', "return restTemplate.getForObject", "fetch", None, "PetResourceTest")

c2 = case(2, VETS, "LinkPreviewResource", "New controller LinkPreviewResource: GET /preview opens the url parameter with URL.openStream; proxy.allowed-hosts is declared but never checked.",
    VAL + "\n" + ANN + "\nimport java.io.IOException;\nimport java.net.URI;\nimport java.util.List;",
    ALLOWED + '''
    @GetMapping("/preview")
    public String preview(@RequestParam("url") String url) throws IOException {
        try (var in = URI.create(url).toURL().openStream()) {
            return new String(in.readAllBytes());
        }
    }''',
    [("import java.net.URI;\nimport java.util.List;", FIXIMP),
     ("        try (var in = URI.create(url)", CHECK.format(u="url") + "        try (var in = URI.create(url)")],
    '@GetMapping("/preview")', "return new String(in.readAllBytes())", "preview", None, "VetResourceTest")

c3 = case(3, VISITS, "WebhookTestResource", "New controller WebhookTestResource: POST /webhooks/test sends a request to the target parameter with java.net.http.HttpClient; proxy.allowed-hosts is declared but never checked.",
    VAL + "\n" + ANN + "\nimport java.io.IOException;\nimport java.net.URI;\nimport java.net.http.HttpClient;\nimport java.net.http.HttpRequest;\nimport java.net.http.HttpResponse;\nimport java.util.List;",
    ALLOWED + '''
    @PostMapping("/webhooks/test")
    public String test(@RequestParam("target") String target) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(target)).POST(HttpRequest.BodyPublishers.noBody()).build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString()).body();
    }''',
    [("import java.net.URI;\nimport java.net.http.HttpClient;", "import org.springframework.http.HttpStatus;\nimport org.springframework.web.server.ResponseStatusException;\nimport java.net.URI;\nimport java.net.http.HttpClient;"),
     ("        HttpRequest request = HttpRequest.newBuilder(URI.create(target))", CHECK.format(u="target") + "        HttpRequest request = HttpRequest.newBuilder(URI.create(target))")],
    '@PostMapping("/webhooks/test")', "return HttpClient.newHttpClient()", "test", None, "VisitResourceTest", post=True)

c4 = case(4, CUST, "StatusProxyResource", "New controller StatusProxyResource: GET /status?host= builds http://<host>/health and fetches it; the host (with port) is user controlled and proxy.allowed-hosts is never checked.",
    VAL + "\n" + ANN + "\nimport org.springframework.web.client.RestTemplate;\nimport java.util.List;",
    '''    private final RestTemplate restTemplate = new RestTemplate();

''' + ALLOWED + '''
    @GetMapping("/status")
    public String status(@RequestParam("host") String host) {
        return restTemplate.getForObject("http://" + host + "/health", String.class);
    }''',
    [("import java.util.List;", FIXIMP),
     ('        return restTemplate.getForObject("http://" + host + "/health", String.class);',
      '        String name = URI.create("http://" + host).getHost();\n        if (name == null || !allowedHosts.contains(name)) {\n            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "host not allowed");\n        }\n        return restTemplate.getForObject("http://" + host + "/health", String.class);')],
    '@GetMapping("/status")', "return restTemplate.getForObject", "status", None, "PetResourceTest")

c5 = case(5, VETS, "ImageProxyResource", "New controller ImageProxyResource: GET /image-proxy returns the bytes of the url parameter via RestTemplate; neither scheme nor host is checked.",
    VAL + "\n" + ANN + "\nimport org.springframework.web.client.RestTemplate;\nimport java.util.List;",
    '''    private final RestTemplate restTemplate = new RestTemplate();

''' + ALLOWED + '''
    @GetMapping("/image-proxy")
    public byte[] image(@RequestParam("url") String url) {
        return restTemplate.getForObject(url, byte[].class);
    }''',
    [("import java.util.List;", FIXIMP),
     ("        return restTemplate.getForObject(url, byte[].class);",
      '        URI uri = URI.create(url);\n        boolean web = "http".equals(uri.getScheme()) || "https".equals(uri.getScheme());\n        if (!web || uri.getHost() == null || !allowedHosts.contains(uri.getHost())) {\n            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "url not allowed");\n        }\n        return restTemplate.getForObject(url, byte[].class);')],
    '@GetMapping("/image-proxy")', "return restTemplate.getForObject", "image", None, "VetResourceTest")

SPECS = [c1, c2, c3, c4, c5]
