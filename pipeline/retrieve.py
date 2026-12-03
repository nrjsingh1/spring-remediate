"""Hybrid retrieval: hard filter by chunk type and CWE id, then rank by vector similarity to the query (weakness + vulnerable code)."""
import pathlib, threading, chromadb
ROOT = pathlib.Path(__file__).resolve().parent.parent
_col = None
_lock = threading.Lock()

def _collection():
    global _col
    with _lock:   # the client must be created once, not by several worker threads at the same time
        if _col is None: _col = chromadb.PersistentClient(path=str(ROOT / "kb/index")).get_collection("knowledge_base")
    return _col

def retrieve(query, cwe, kind, k):
    """Top-k chunks of `kind` ('guideline' | 'patch') tagged with `cwe` (any CWE if None), most similar first. Fewer (or none) if the KB has fewer."""
    res = _collection().query(query_texts=[query], n_results=80, where={"type": kind})
    out = []
    for i, m, d, dist in zip(res["ids"][0], res["metadatas"][0], res["documents"][0], res["distances"][0]):
        if cwe is None or f"|{cwe}|" in m["cwes"]:
            out.append({"id": i, "title": m["title"], "source": m["source"], "text": d, "distance": round(dist, 3)})
        if len(out) == k: break
    return out
