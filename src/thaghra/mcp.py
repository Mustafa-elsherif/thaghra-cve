"""A small MCP server over stdio: the scorer as tools an agent can call.

Only two tools, no file or network access, inputs bounded, and every answer is data the agent
reads, never text that tells it what to do.
"""

from __future__ import annotations

import json
from typing import IO, Any

from .model import Model

PROTOCOL = "2025-06-18"
TOOLS = [
    {"name": "score_cve",
     "description": "Chance that a newly published CVE will be exploited in the wild, judged from "
                    "its description, weakness, vendor and CVSS vector on the day it appears.",
     "inputSchema": {"type": "object", "required": ["description"], "additionalProperties": False,
                     "properties": {"description": {"type": "string", "maxLength": 20000},
                                    "cwe": {"type": "string"}, "vendor": {"type": "string"},
                                    "product": {"type": "string"}, "cna": {"type": "string"},
                                    "cvss_score": {"type": "number", "minimum": 0, "maximum": 10},
                                    "cvss_vector": {"type": "string"}}}},
    {"name": "model_card",
     "description": "What the model was trained on, how it was tested and its limits.",
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
]  # fmt: skip


def _text(payload: Any, error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
            "isError": error}  # fmt: skip


def answer(model: Model, message: dict) -> dict | None:
    from .cli import record, verdict

    method, mid = message.get("method"), message.get("id")
    if mid is None:
        return None  # notifications need no answer
    if method == "initialize":
        result = {"protocolVersion": PROTOCOL, "capabilities": {"tools": {}},
                  "serverInfo": {"name": "thaghra", "version": "0.1.0"}}  # fmt: skip
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = message.get("params") or {}
        args = params.get("arguments") or {}
        if params.get("name") == "model_card":
            result = _text({k: model.meta[k] for k in ("trained_on", "calibrated_on", "bands_2024")
                            if k in model.meta} | {"limits": "Ranks, does not decide. Tested on "
                            "2024 CVEs; weaker on 2025-2026. CISA's catalogue is the label, and it "
                            "misses exploitation it has not seen."})  # fmt: skip
        elif params.get("name") == "score_cve":
            allowed = {
                "description",
                "cwe",
                "vendor",
                "product",
                "cna",
                "cvss_score",
                "cvss_vector",
            }
            try:
                if not isinstance(args, dict) or set(args) - allowed:
                    raise ValueError("unknown arguments")
                rec = record(str(args.get("description", "")), str(args.get("cwe", "")),
                             str(args.get("vendor", "")), str(args.get("product", "")),
                             str(args.get("cna", "")), args.get("cvss_score"),
                             str(args.get("cvss_vector", "")))  # fmt: skip
                result = _text(verdict(model, rec))
            except (ValueError, TypeError) as exc:
                result = _text({"error": str(exc)}, error=True)
        else:
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "error": {"code": -32602, "message": "unknown tool"},
            }
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown method"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(model: Model, inp: IO[str], out: IO[str]) -> None:
    for line in inp:
        if len(line) > 100_000:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            out.write(json.dumps({"jsonrpc": "2.0", "id": None,
                                  "error": {"code": -32700, "message": "not JSON"}}) + "\n")  # fmt: skip
            out.flush()
            continue
        reply = answer(model, message) if isinstance(message, dict) else None
        if reply is not None:
            out.write(json.dumps(reply, ensure_ascii=False) + "\n")
            out.flush()
