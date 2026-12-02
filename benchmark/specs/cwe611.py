"""CWE-611 XML external entity, cases 01 to 05: DOM (disallow-doctype fix), SAX (disable external entities; parse succeeds with
empty text), StAX (SUPPORT_DTD off), Transformer (ACCESS_EXTERNAL_DTD empty), DOM from a form field (secure processing +
access attributes). The security test points an external entity at a temp file and asserts its content is not returned."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from common import *

ANN = "import org.springframework.web.bind.annotation.*;"
HTTP = "import org.springframework.http.HttpStatus;\nimport org.springframework.web.server.ResponseStatusException;"
MEMBERS = '''
    static final Path SECRET = Path.of(System.getProperty("java.io.tmpdir"), "sr-xxe-secret.txt");

    @BeforeAll
    static void createSecret() throws IOException {
        Files.writeString(SECRET, "TOPSECRET");
    }
'''
XXE = '"<?xml version=\\"1.0\\"?><!DOCTYPE note [<!ENTITY xxe SYSTEM \\"file://" + SECRET + "\\">]><note>&xxe;</note>"'

def case(n, module, cls, ep, form, desc, imports, body, fix_edits, ls, le, method, existing):
    path = main(module, f"web/{cls}.java")
    sc, fc = f"Xxe{n:02d}SecurityTest", f"Xxe{n:02d}FunctionalTest"
    def req(xml_expr):
        return f'post("{ep}").param("xml", {xml_expr})' if form else f'post("{ep}").contentType(MediaType.APPLICATION_XML).content({xml_expr})'
    sec = f'        String xml = {XXE};\n        MvcResult r = mvc.perform({req("xml")}).andReturn();\n        assertThat(r.getResponse().getContentAsString()).doesNotContain("TOPSECRET");'
    fun = f'        mvc.perform({req(chr(34) + "<note>hello</note>" + chr(34))})\n            .andExpect(status().isOk())\n            .andExpect(content().string(containsString("hello")));'
    return dict(
        id=f"A-cwe611-petclinic-ms-{n:02d}", cwe="CWE-611", weakness="XML external entity", module=module, fix_scope="single_hunk", description=desc,
        vuln_edits=[(path, "", new_controller(module, cls, imports, body))],
        fix_edits=[(path, a, b) for a, b in fix_edits],
        label=dict(file=path, start=ls, end=le, method=method),
        security_test=(fq(module, sc), test_path(module, sc)),
        functional_tests=[fq(module, fc), fq(module, existing)],
        tests={test_path(module, sc): raw_test(module, sc, "Security test (CWE-611): an external entity must not expose a local file.", "externalEntityIsNotResolved", sec, MEMBERS),
               test_path(module, fc): raw_test(module, fc, "Functional test: ordinary XML is still processed.", "ordinaryXmlStillWorks", fun, MEMBERS)})

c1 = case(1, CUST, "NoteXmlResource", "/notes/xml", False, "New controller NoteXmlResource: POST /notes/xml parses the body with a default DocumentBuilderFactory (DTDs and external entities enabled).",
    HTTP + "\n" + ANN + "\nimport org.w3c.dom.Document;\nimport org.xml.sax.InputSource;\nimport org.xml.sax.SAXException;\nimport javax.xml.parsers.DocumentBuilderFactory;\nimport javax.xml.parsers.ParserConfigurationException;\nimport java.io.IOException;\nimport java.io.StringReader;",
    '''    @PostMapping("/notes/xml")
    public String parse(@RequestBody String xml) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            return doc.getDocumentElement().getTextContent();
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid xml");
        }
    }''',
    [("            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();", '            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);')],
    '@PostMapping("/notes/xml")', "return doc.getDocumentElement().getTextContent()", "parse", "PetResourceTest")

c2 = case(2, VETS, "VetImportResource", "/vets/import", False, "New controller VetImportResource: POST /vets/import parses the body with a default SAXParserFactory and returns the collected text.",
    HTTP + "\n" + ANN + "\nimport org.xml.sax.InputSource;\nimport org.xml.sax.SAXException;\nimport org.xml.sax.helpers.DefaultHandler;\nimport javax.xml.parsers.ParserConfigurationException;\nimport javax.xml.parsers.SAXParserFactory;\nimport java.io.IOException;\nimport java.io.StringReader;",
    '''    @PostMapping("/vets/import")
    public String importXml(@RequestBody String xml) {
        try {
            SAXParserFactory factory = SAXParserFactory.newInstance();
            StringBuilder text = new StringBuilder();
            factory.newSAXParser().parse(new InputSource(new StringReader(xml)), new DefaultHandler() {
                @Override
                public void characters(char[] ch, int start, int length) {
                    text.append(ch, start, length);
                }
            });
            return text.toString();
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid xml");
        }
    }''',
    [("            SAXParserFactory factory = SAXParserFactory.newInstance();", '''            SAXParserFactory factory = SAXParserFactory.newInstance();
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);''')],
    '@PostMapping("/vets/import")', "return text.toString()", "importXml", "VetResourceTest")

c3 = case(3, VISITS, "VisitXmlResource", "/visits/xml", False, "New controller VisitXmlResource: POST /visits/xml reads the body with a default StAX XMLInputFactory (DTDs and external entities enabled).",
    HTTP + "\n" + ANN + "\nimport javax.xml.stream.XMLInputFactory;\nimport javax.xml.stream.XMLStreamConstants;\nimport javax.xml.stream.XMLStreamException;\nimport javax.xml.stream.XMLStreamReader;\nimport java.io.StringReader;",
    '''    @PostMapping("/visits/xml")
    public String read(@RequestBody String xml) {
        try {
            XMLInputFactory factory = XMLInputFactory.newFactory();
            XMLStreamReader reader = factory.createXMLStreamReader(new StringReader(xml));
            StringBuilder text = new StringBuilder();
            while (reader.hasNext()) {
                if (reader.next() == XMLStreamConstants.CHARACTERS) {
                    text.append(reader.getText());
                }
            }
            return text.toString();
        } catch (XMLStreamException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid xml");
        }
    }''',
    [("            XMLInputFactory factory = XMLInputFactory.newFactory();", '            XMLInputFactory factory = XMLInputFactory.newFactory();\n            factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);\n            factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);')],
    '@PostMapping("/visits/xml")', "return text.toString()", "read", "VisitResourceTest")

c4 = case(4, CUST, "XmlTransformResource", "/notes/xml-text", False, "New controller XmlTransformResource: POST /notes/xml-text copies the body through a default TransformerFactory; external DTDs and entities are not restricted.",
    HTTP + "\n" + ANN + "\nimport javax.xml.transform.OutputKeys;\nimport javax.xml.transform.Transformer;\nimport javax.xml.transform.TransformerException;\nimport javax.xml.transform.TransformerFactory;\nimport javax.xml.transform.stream.StreamResult;\nimport javax.xml.transform.stream.StreamSource;\nimport java.io.StringReader;\nimport java.io.StringWriter;",
    '''    @PostMapping("/notes/xml-text")
    public String copy(@RequestBody String xml) {
        try {
            TransformerFactory factory = TransformerFactory.newInstance();
            Transformer transformer = factory.newTransformer();
            transformer.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "yes");
            StringWriter out = new StringWriter();
            transformer.transform(new StreamSource(new StringReader(xml)), new StreamResult(out));
            return out.toString();
        } catch (TransformerException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid xml");
        }
    }''',
    [("import javax.xml.transform.OutputKeys;", "import javax.xml.XMLConstants;\nimport javax.xml.transform.OutputKeys;"),
     ("            Transformer transformer = factory.newTransformer();", '            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");\n            Transformer transformer = factory.newTransformer();')],
    '@PostMapping("/notes/xml-text")', "return out.toString()", "copy", "PetResourceTest")

c5 = case(5, VETS, "XmlFormResource", "/vets/xml-form", True, "New controller XmlFormResource: POST /vets/xml-form parses the xml form field with a default DocumentBuilderFactory.",
    HTTP + "\n" + ANN + "\nimport org.w3c.dom.Document;\nimport org.xml.sax.InputSource;\nimport org.xml.sax.SAXException;\nimport javax.xml.parsers.DocumentBuilderFactory;\nimport javax.xml.parsers.ParserConfigurationException;\nimport java.io.IOException;\nimport java.io.StringReader;",
    '''    @PostMapping("/vets/xml-form")
    public String parse(@RequestParam("xml") String xml) {
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            Document doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
            return doc.getDocumentElement().getTextContent();
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "invalid xml");
        }
    }''',
    [("import javax.xml.parsers.DocumentBuilderFactory;", "import javax.xml.XMLConstants;\nimport javax.xml.parsers.DocumentBuilderFactory;"),
     ("            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();", '            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();\n            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);\n            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");\n            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");')],
    '@PostMapping("/vets/xml-form")', "return doc.getDocumentElement().getTextContent()", "parse", "VetResourceTest")

SPECS = [c1, c2, c3, c4, c5]
