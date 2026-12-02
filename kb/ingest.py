"""Build the knowledge base (ChromaDB) from kb/sources. Usage: uv run python kb/ingest.py
Chunks: OWASP cheat sheets and Spring docs by heading; MITRE CWE description + mitigations per weakness; real fix diffs (Vul4J) per file.
Metadata: type (guideline | patch), source, cwes ("|89|22|"). Embeddings: Chroma default (ONNX MiniLM, local).
No benchmark case, reference patch or label is ever added here (cases are injected code, not public fixes)."""
import json, pathlib, re, xml.etree.ElementTree as ET
import chromadb

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "kb/sources"; INDEX = ROOT / "kb/index"
OWASP_CWES = {"SQL_Injection_Prevention": [89], "Query_Parameterization": [89], "Cross_Site_Scripting_Prevention": [79], "DOM_based_XSS_Prevention": [79],
              "Server_Side_Request_Forgery_Prevention": [918], "Deserialization": [502], "XML_External_Entity_Prevention": [611],
              "Cross-Site_Request_Forgery_Prevention": [352], "Input_Validation": [22, 89, 79, 918], "File_Upload": [22], "Error_Handling": [200],
              "REST_Security": [200, 352], "Unvalidated_Redirects_and_Forwards": [918]}
TARGET = [89, 22, 79, 918, 502, 611, 352, 200]
MAXC = 1800

def tag(cwes): return "|" + "|".join(map(str, cwes)) + "|"

def split_text(title, text, heading_re):
    parts, cur, head = [], [], title
    for line in text.splitlines():
        if re.match(heading_re, line) and cur:
            parts.append((head, "\n".join(cur))); cur = []
        if re.match(heading_re, line): head = f"{title} / {line.lstrip('#= ').strip()}"
        cur.append(line)
    if cur: parts.append((head, "\n".join(cur)))
    out = []
    for head, body in parts:                      # cut long sections at paragraph boundaries
        body = body.strip()
        while len(body) > MAXC:
            cut = body.rfind("\n\n", 0, MAXC); cut = cut if cut > 400 else MAXC
            out.append((head, body[:cut].strip())); body = body[cut:].strip()
        if len(body) > 120: out.append((head, body))
    return out

def cwe_chunks():
    root = ET.parse(SRC / "cwe/cwec_v5.0.xml").getroot(); ns = {"c": root.tag.split("}")[0].strip("{")}
    def txt(e): return " ".join("".join(e.itertext()).split()) if e is not None else ""
    for w in root.iter(f"{{{ns['c']}}}Weakness"):
        n = int(w.get("ID"))
        if n not in TARGET: continue
        name = f"CWE-{n} {w.get('Name')}"
        yield name + " (description)", f"{name}\n{txt(w.find('c:Description', ns))}\n{txt(w.find('c:Extended_Description', ns))}".strip(), [n], "MITRE CWE"
        for m in w.findall("c:Potential_Mitigations/c:Mitigation", ns):
            t = txt(m.find("c:Description", ns))
            if len(t) > 60: yield name + " (mitigation)", f"{name} - potential mitigation ({txt(m.find('c:Phase', ns))}): {t}"[:MAXC], [n], "MITRE CWE"

def patch_chunks():
    for item in json.loads((SRC / "patches/index.json").read_text()):
        diff = (SRC / "patches" / f"{item['id']}.diff").read_text()
        for fd in re.split(r"(?m)^diff --git ", diff)[1:]:
            path = fd.split("\n", 1)[0].split(" b/")[-1]
            if "/test" in path or not re.search(r"\.(java|xml|properties|ya?ml)$", path): continue
            body = fd.split("\n@@", 1)
            if len(body) < 2: continue
            text = f"Real security fix ({item['cwe']}, {item['cve']}, {item['repo']} commit {item['commit'][:10]}), file {path}:\n@@" + body[1]
            yield f"{item['id']} {path}", text[:3000], [int(item["cwe"].split("-")[1])], f"Vul4J {item['id']} ({item['repo']}@{item['commit'][:10]})"

def main():
    client = chromadb.PersistentClient(path=str(INDEX))
    try: client.delete_collection("knowledge_base")
    except Exception: pass
    col = client.create_collection("knowledge_base", metadata={"hnsw:space": "cosine"})
    ids, docs, metas = [], [], []
    def add(kind, title, text, cwes, source):
        ids.append(f"{kind}-{len(ids):05d}"); docs.append(text); metas.append({"type": kind, "title": title[:200], "source": source[:200], "cwes": tag(cwes)})
    for f in sorted((SRC / "owasp").glob("*.md")):
        key = f.stem.replace("_Cheat_Sheet", "")
        for head, body in split_text(key.replace("_", " "), f.read_text(), r"^#{1,3} "): add("guideline", head, body, OWASP_CWES.get(key, []), f"OWASP Cheat Sheet {key}")
    for name, cwes in [("security_csrf.adoc", [352]), ("boot_actuator_endpoints.adoc", [200])]:
        for head, body in split_text(name.split(".")[0].replace("_", " "), (SRC / "spring" / name).read_text(), r"^={2,4} "): add("guideline", head, body, cwes, f"Spring docs {name}")
    for title, text, cwes, source in cwe_chunks(): add("guideline", title, text, cwes, source)
    for title, text, cwes, source in patch_chunks(): add("patch", title, text, cwes, source)
    for i in range(0, len(ids), 100): col.add(ids=ids[i:i + 100], documents=docs[i:i + 100], metadatas=metas[i:i + 100])
    g = sum(m["type"] == "guideline" for m in metas)
    print(f"{len(ids)} chunks: {g} guideline, {len(ids) - g} patch")
    for c in TARGET:
        print(f"  CWE-{c}: guideline {sum(m['type']=='guideline' and f'|{c}|' in m['cwes'] for m in metas)}, patch {sum(m['type']=='patch' and f'|{c}|' in m['cwes'] for m in metas)}")

if __name__ == "__main__": main()
