"""Ardea home SOC lab: one-time setup, run by the `lab-setup` container.

1. Waits for Elasticsearch, sets the kibana_system password, waits for Kibana.
2. Creates the lab's detection rules in Kibana (custom query rules, they work on the free licence).
3. Creates Ardea's two read-only API keys and writes them to /out/ardea.env for the Ardea containers.
4. Downloads the AI model into Ollama (once; a few GB).
5. Writes 30 days of normal background activity, then the simulated attacks (scenarios.py).

Everything here is made up. No real malware runs: the "attacks" are log events written straight into
Elasticsearch, shaped like Elastic Defend events.
"""
import base64
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request

import scenarios

ES = os.environ.get("ES_URL", "http://elasticsearch:9200")
KIBANA = os.environ.get("KIBANA_URL", "http://kibana:5601")
OLLAMA = os.environ.get("OLLAMA_URL", "http://ollama:11434")
MODEL = os.environ.get("LAB_MODEL", "qwen3:4b-instruct-2507-q4_K_M")
PASSWORD = os.environ["ELASTIC_PASSWORD"]
KIBANA_PASSWORD = os.environ["KIBANA_SYSTEM_PASSWORD"]
OUT = pathlib.Path(os.environ.get("OUT_DIR", "/out"))
ROLES = json.loads(pathlib.Path(os.environ.get("ROLES_FILE", "/roles.json")).read_text())
AUTH = "Basic " + base64.b64encode(f"elastic:{PASSWORD}".encode()).decode()


def say(msg):
    print(f"[lab] {msg}", flush=True)


def call(method, url, body=None, headers=None, timeout=60, ok=(200, 201)):
    data = None
    h = {"Authorization": AUTH, **(headers or {})}
    if body is not None:
        if isinstance(body, (bytes, str)):
            data = body.encode() if isinstance(body, str) else body
            h.setdefault("Content-Type", "application/x-ndjson")
        else:
            data = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code in ok:
            return e.code, {}
        return e.code, {"error": raw[:500]}


def wait_for(name, fn, minutes=10):
    deadline = time.time() + minutes * 60
    while time.time() < deadline:
        try:
            if fn():
                return
        except (urllib.error.URLError, ConnectionError, TimeoutError, OSError):
            pass
        time.sleep(5)
    say(f"{name} did not start within {minutes} minutes")
    sys.exit(1)


def es_ready():
    s, b = call("GET", f"{ES}/_cluster/health")
    return s == 200 and b.get("status") in ("green", "yellow")


def kibana_ready():
    s, b = call("GET", f"{KIBANA}/api/status", timeout=10)
    return s == 200 and b.get("status", {}).get("overall", {}).get("level") == "available"


def create_rules():
    for rule in scenarios.RULES:
        body = {
            "rule_id": rule["id"], "type": "query", "language": "kuery", "name": rule["name"],
            "description": rule["description"] + " (Ardea lab rule.)", "query": rule["query"],
            "index": ["logs-*"], "severity": rule["severity"], "risk_score": rule["risk"],
            "interval": "1m", "from": "now-6m", "enabled": True, "tags": ["Ardea lab"],
            "threat": [{"framework": "MITRE ATT&CK",
                        "tactic": {"id": rule["tactic"][0], "name": rule["tactic"][1],
                                   "reference": f"https://attack.mitre.org/tactics/{rule['tactic'][0]}/"},
                        "technique": [{"id": rule["technique"][0], "name": rule["technique"][1],
                                       "reference": f"https://attack.mitre.org/techniques/{rule['technique'][0]}/"}]}],
        }
        s, b = call("POST", f"{KIBANA}/api/detection_engine/rules", body,
                    headers={"kbn-xsrf": "ardea-lab", "elastic-api-version": "2023-10-31"}, ok=(200, 409))
        if s == 409:
            say(f"rule already there: {rule['name']}")
        elif s == 200:
            say(f"rule created: {rule['name']}")
        else:
            say(f"could not create rule {rule['name']}: {s} {b}")
            sys.exit(1)


def create_keys():
    env = OUT / "ardea.env"
    if env.exists():
        say("API keys already created")
        return
    keys = {}
    for var, role in (("ELASTIC_FETCHER_API_KEY", "ardea_fetcher"), ("ELASTIC_WORKER_API_KEY", "ardea_worker_basic")):
        body = {k: v for k, v in ROLES[role].items() if not k.startswith("_")}
        body["name"] = body["name"] + "-lab"
        s, b = call("POST", f"{ES}/_security/api_key", body)
        if s != 200:
            say(f"could not create the {role} key: {s} {b}")
            sys.exit(1)
        keys[var] = b["encoded"]
    OUT.mkdir(parents=True, exist_ok=True)
    env.write_text("".join(f"{k}={v}\n" for k, v in keys.items()))
    env.chmod(0o644)
    say("created Ardea's two read-only API keys")


def pull_model():
    s, b = call("GET", f"{OLLAMA}/api/tags")
    if any(m.get("name") == MODEL or m.get("model") == MODEL for m in b.get("models", [])):
        say(f"AI model already there: {MODEL}")
        return
    say(f"downloading the AI model {MODEL} (a few GB, once)...")
    req = urllib.request.Request(f"{OLLAMA}/api/pull", data=json.dumps({"model": MODEL}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    last = 0
    with urllib.request.urlopen(req, timeout=3600) as r:
        for line in r:
            msg = json.loads(line)
            if "error" in msg:
                say(f"model download failed: {msg['error']}")
                sys.exit(1)
            total, done = msg.get("total"), msg.get("completed")
            if total and done and time.time() - last > 15:
                say(f"  {done * 100 // total}% of {total // 1_000_000} MB")
                last = time.time()
    say("AI model ready")


def main():
    say("waiting for Elasticsearch...")
    wait_for("Elasticsearch", es_ready)
    s, b = call("POST", f"{ES}/_security/user/kibana_system/_password", {"password": KIBANA_PASSWORD})
    if s != 200:
        say(f"could not set the kibana_system password: {s} {b}")
        sys.exit(1)
    create_keys()
    say("waiting for Kibana (first start takes a few minutes)...")
    wait_for("Kibana", kibana_ready, minutes=15)
    create_rules()
    if not (OUT / "history-written").exists():
        n = scenarios.write(call, ES, with_history=True, with_attacks=False)
        (OUT / "history-written").write_text("yes\n")
        say(f"wrote {n} events of normal activity (last 30 days)")
    pull_model()
    if (OUT / "attacks-written").exists():
        say("lab ready (the first attacks were written before). More: docker compose run --rm attacks")
        return
    # The rules run every minute; wait a little so they are scheduled before the attacks arrive.
    time.sleep(70)
    n = scenarios.write(call, ES, with_history=False, with_attacks=True)
    (OUT / "attacks-written").write_text("yes\n")
    say(f"simulated attacks written ({n} events). Alerts appear in Kibana within 2 minutes,")
    say("and Ardea picks them up within 5. Run more later: docker compose run --rm attacks")


if __name__ == "__main__":
    main()
