"""The only module that calls a model. Gemini REST API, no extra dependency.
Every call is cached on disk (key = model, system, prompt, temperature, repeat index) and logged to results/llm_log.jsonl
(tokens, latency, status; never the key). The key is read from .env and never printed."""
import hashlib, json, os, pathlib, threading, time, urllib.error, urllib.request, yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE = ROOT / "results/llm_cache"; LOG = ROOT / "results/llm_log.jsonl"
_lock = threading.Lock()

def _env():
    env = {}
    for line in (ROOT / ".env").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1); env[k.strip()] = v.strip().strip("\"'")
    return env

def model_id(key):
    return yaml.safe_load((ROOT / "configs/models.yaml").read_text())[key]["id"]

def call(prompt, system=None, model="cheap", temperature=0.5, repeat=0, max_tokens=8192, tag="", json_mode=False):
    """Returns {"text", "usage", "model", "cached"}. Raises RuntimeError after repeated failures."""
    mid = model_id(model)
    key = hashlib.sha256(json.dumps([mid, system, prompt, temperature, repeat, max_tokens] + ([True] if json_mode else [])).encode()).hexdigest()
    cf = CACHE / f"{key}.json"
    if cf.exists():
        d = json.loads(cf.read_text()); d["cached"] = True; return d
    if os.environ.get("SR_NO_API"): raise RuntimeError("cache miss and SR_NO_API is set: no API call made")   # replay-only mode (used by pipeline/rescore.py)
    if yaml.safe_load((ROOT / "configs/models.yaml").read_text())[model].get("provider") == "ollama":
        return _ollama(mid, prompt, system, temperature, repeat, max_tokens, json_mode, tag, cf)
    secret = _env()["GEMINI_API_KEY" if model != "strong" else "STRONG_MODEL_API_KEY"]
    body = {"contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens}}
    if json_mode: body["generationConfig"]["responseMimeType"] = "application/json"
    if system: body["systemInstruction"] = {"parts": [{"text": system}]}
    req = urllib.request.Request(f"https://generativelanguage.googleapis.com/v1beta/models/{mid}:generateContent",
                                 data=json.dumps(body).encode(), headers={"x-goog-api-key": secret, "Content-Type": "application/json"})
    t0 = time.time(); err = None
    for attempt in range(7):
        try:
            d = json.load(urllib.request.urlopen(req, timeout=180))
            parts = d["candidates"][0]["content"]["parts"]
            out = {"text": "".join(p.get("text", "") for p in parts), "usage": d.get("usageMetadata", {}), "model": mid, "cached": False}
            CACHE.mkdir(parents=True, exist_ok=True); cf.write_text(json.dumps(out))
            _log({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": mid, "tag": tag, "status": "ok", "seconds": round(time.time() - t0, 1),
                  "prompt_tokens": out["usage"].get("promptTokenCount"), "output_tokens": out["usage"].get("candidatesTokenCount"),
                  "thought_tokens": out["usage"].get("thoughtsTokenCount"), "attempts": attempt + 1})
            return out
        except urllib.error.HTTPError as e:
            err = f"HTTP {e.code}"
            if e.code == 429 and "PerDay" in e.read().decode(errors="replace"):
                err = "daily quota exhausted (free tier); wait for the reset or enable billing"; break   # retrying cannot help
            if e.code not in (429, 500, 503): break
        except (urllib.error.URLError, TimeoutError, KeyError, IndexError) as e:
            err = type(e).__name__
        time.sleep(min(60, 4 * 2 ** attempt))
    _log({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": mid, "tag": tag, "status": "failed: " + str(err), "attempts": attempt + 1})
    raise RuntimeError(f"model call failed: {err}")

def _ollama(mid, prompt, system, temperature, repeat, max_tokens, json_mode, tag, cf):
    """Local open-weights model through Ollama (http://localhost:11434). seed = repeat index, so a repeat is reproducible on the same machine and model build.
    Same cache and log as the hosted path. Usage is mapped to the Gemini field names so the rest of the pipeline reads it unchanged."""
    body = {"model": mid, "stream": False, "messages": ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}],
            "options": {"temperature": temperature, "num_predict": max_tokens, "num_ctx": 16384, "seed": repeat}}
    if json_mode: body["format"] = "json"
    req = urllib.request.Request("http://localhost:11434/api/chat", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    t0 = time.time(); err = None
    for attempt in range(3):
        try:
            d = json.load(urllib.request.urlopen(req, timeout=900))
            out = {"text": d["message"]["content"], "usage": {"promptTokenCount": d.get("prompt_eval_count"), "candidatesTokenCount": d.get("eval_count")},
                   "model": mid, "cached": False, "provider": "ollama", "seed": repeat}
            CACHE.mkdir(parents=True, exist_ok=True); cf.write_text(json.dumps(out))
            _log({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": mid, "tag": tag, "status": "ok", "seconds": round(time.time() - t0, 1),
                  "prompt_tokens": d.get("prompt_eval_count"), "output_tokens": d.get("eval_count"), "thought_tokens": None, "attempts": attempt + 1})
            return out
        except (urllib.error.URLError, TimeoutError, KeyError) as e:
            err = type(e).__name__; time.sleep(5)
    _log({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "model": mid, "tag": tag, "status": "failed: " + str(err), "attempts": attempt + 1})
    raise RuntimeError(f"local model call failed: {err}")

def _log(row):
    with _lock:
        LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG, "a") as f: f.write(json.dumps(row) + "\n")
