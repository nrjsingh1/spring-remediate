"""Track B knowledge base: guidance on managing dependency versions (collection 'dependency_guidelines' in kb/index, separate from the Track A collection).
Sources (kb/sources/deps): Spring Boot 2.7.18 reference docs (build systems, how-to build) and the Apache Maven dependency-mechanism guide. Apache-2.0.
Usage: uv run python kb/ingest_b.py   (does not touch the Track A collection)"""
import pathlib, sys, chromadb
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ingest import split_text, SRC, INDEX

SOURCES = [("boot_build_systems.adoc", r"^={2,4} ", "Spring Boot 2.7.18 docs: Build Systems"),
           ("boot_howto_build.adoc", r"^={2,4} ", "Spring Boot 2.7.18 docs: How-to, Build"),
           ("maven_dependency_mechanism.md", r"^#{2,3} ", "Apache Maven: Introduction to the Dependency Mechanism")]

def main():
    client = chromadb.PersistentClient(path=str(INDEX))
    try: client.delete_collection("dependency_guidelines")
    except Exception: pass
    col = client.create_collection("dependency_guidelines", metadata={"hnsw:space": "cosine"})
    ids, docs, metas = [], [], []
    for name, head_re, source in SOURCES:
        text = (SRC / "deps" / name).read_text()
        text = "\n".join(l for l in text.splitlines() if not l.startswith("<!--") and not l.startswith("//"))   # drop licence/comment lines
        for head, body in split_text(source.split(": ")[-1], text, head_re):
            ids.append(f"dep-{len(ids):04d}"); docs.append(body); metas.append({"title": head[:200], "source": source})
    col.add(ids=ids, documents=docs, metadatas=metas); print(f"{len(ids)} dependency-guidance chunks")

if __name__ == "__main__": main()
