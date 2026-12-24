import io
import json

import pytest

from thaghra import cli, mcp

M = cli.model()


def test_score_prints_a_probability_a_band_and_reasons(capsys):
    assert cli.main(["score", "--text", "Unauthenticated remote code execution via crafted request",
                     "--cwe", "CWE-78", "--score", "9.8", "--cvss", "AV:N/AC:L/PR:N/UI:N"]) == 0  # fmt: skip
    out = json.loads(capsys.readouterr().out)
    assert 0 < out["probability"] <= 1 and out["rank_in_2024"] and out["reasons"]


@pytest.mark.parametrize("bad", [["--text", " "], ["--text", "x", "--score", "11"],
                                 ["--text", "x", "--cwe", "78"], ["--text", "x", "--cvss", "AV:Z"]])  # fmt: skip
def test_bad_input_is_refused_with_a_message(bad, capsys):
    assert cli.main(["score", *bad]) == 2
    assert capsys.readouterr().err.startswith("thaghra:")


def test_rank_reads_an_nvd_api_answer(tmp_path, capsys):
    base = {"published": "2026-03-01T10:00:00.000", "sourceIdentifier": "psirt@x.com",
            "metrics": {}, "weaknesses": [], "vulnStatus": "Received"}  # fmt: skip
    rows = [{"cve": {**base, "id": "CVE-2026-0001", "descriptions": [{"lang": "en",
             "value": "Unauthenticated remote code execution in the VPN gateway."}]}},
            {"cve": {**base, "id": "CVE-2026-0002", "descriptions": [{"lang": "en",
             "value": "A typo in a help page."}]}},
            {"cve": {**base, "id": "CVE-2026-0003", "vulnStatus": "Rejected", "descriptions": []}}]  # fmt: skip
    path = tmp_path / "nvd.json"
    path.write_text(json.dumps({"vulnerabilities": rows}))
    assert cli.main(["rank", str(path), "--json"]) == 0
    ranked = json.loads(capsys.readouterr().out)
    assert [v["id"] for v in ranked] == ["CVE-2026-0001", "CVE-2026-0002"]


def talk(*messages):
    out = io.StringIO()
    mcp.serve(M, io.StringIO("".join(json.dumps(m) + "\n" for m in messages) + "{oops\n"), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_mcp_lists_two_tools_and_scores():
    replies = talk({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                   {"jsonrpc": "2.0", "method": "notifications/initialized"},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                   {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "score_cve",
                    "arguments": {"description": "Remote code execution in the gateway",
                                  "cvss_score": 9.8}}})  # fmt: skip
    assert [r["id"] for r in replies] == [1, 2, 3, None]
    assert [t["name"] for t in replies[1]["result"]["tools"]] == ["score_cve", "model_card"]
    scored = json.loads(replies[2]["result"]["content"][0]["text"])
    assert not replies[2]["result"]["isError"] and scored["probability"] > 0
    assert replies[3]["error"]["code"] == -32700


def test_mcp_refuses_unknown_arguments_and_tools():
    replies = talk({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "score_cve", "arguments": {"description": "x", "path": "/etc"}}},
                   {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "rm"}},
                   {"jsonrpc": "2.0", "id": 3, "method": "resources/list"})  # fmt: skip
    assert replies[0]["result"]["isError"]
    assert replies[1]["error"]["code"] == -32602 and replies[2]["error"]["code"] == -32601
