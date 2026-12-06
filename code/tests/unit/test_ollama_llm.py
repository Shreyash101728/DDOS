"""OllamaLLM against a mock HTTP transport: wire format in both directions, repairs, and every failure mode."""
import json

import httpx
import pytest

from agent.llm import LLMError
from agent.ollama_llm import OllamaLLM, calls_from_text, default_base_url, to_ollama_messages

TOOLS = [{"name": "block_ip", "description": "d", "input_schema": {"type": "object", "properties": {"ip": {"type": "string"}}, "required": ["ip"]}}]
USER = [{"role": "user", "content": "Block 1.2.3.4"}]


def llm(handler, **kw):
    return OllamaLLM(model="qwen3:8b", base_url="http://ollama.test", transport=httpx.MockTransport(handler), **kw)


def reply(message, **extra):
    return lambda req: httpx.Response(200, json={"message": message, "done": True, **extra})


async def test_request_uses_the_native_format_and_a_large_context():
    seen = {}

    def h(req):
        seen.update(json.loads(req.content))
        assert req.url.path == "/api/chat"
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "hi"}})
    out = await llm(h).acomplete("SYS", USER, TOOLS)
    assert out == [{"type": "text", "text": "hi"}]
    assert seen["stream"] is False and seen["options"]["num_ctx"] >= 8192 and seen["options"]["temperature"] == 0
    assert seen["messages"][0]["role"] == "system" and seen["messages"][0]["content"].startswith("SYS")
    assert seen["tools"][0] == {"type": "function", "function": {"name": "block_ip", "description": "d", "parameters": TOOLS[0]["input_schema"]}}


async def test_native_tool_call():
    out = await llm(reply({"content": "", "tool_calls": [{"function": {"name": "block_ip", "arguments": {"ip": "1.2.3.4"}}}]})).acomplete("s", USER, TOOLS)
    assert out[0]["type"] == "tool_use" and out[0]["name"] == "block_ip" and out[0]["input"] == {"ip": "1.2.3.4"} and out[0]["id"]


async def test_two_calls_get_distinct_ids():
    tc = {"function": {"name": "block_ip", "arguments": {"ip": "1.2.3.4"}}}
    out = await llm(reply({"content": "", "tool_calls": [tc, tc]})).acomplete("s", USER, TOOLS)
    assert len({b["id"] for b in out}) == 2


async def test_arguments_as_json_string_are_repaired():
    out = await llm(reply({"content": "", "tool_calls": [{"function": {"name": "block_ip", "arguments": '{"ip": "1.2.3.4"}'}}]})).acomplete("s", USER, TOOLS)
    assert out[0]["input"] == {"ip": "1.2.3.4"} and "malformed" not in out[0]


@pytest.mark.parametrize("args", ['{"ip": ', "[1, 2]", 7])
async def test_bad_arguments_are_flagged_not_guessed(args):
    out = await llm(reply({"content": "", "tool_calls": [{"function": {"name": "block_ip", "arguments": args}}]})).acomplete("s", USER, TOOLS)
    assert out[0]["malformed"] and out[0]["input"] == {}


@pytest.mark.parametrize("content", [
    '<tool_call>{"name": "block_ip", "arguments": {"ip": "1.2.3.4"}}</tool_call>',
    '```json\n{"name": "block_ip", "arguments": {"ip": "1.2.3.4"}}\n```',
    '{"name": "block_ip", "parameters": {"ip": "1.2.3.4"}}',
    '{"function": {"name": "block_ip", "arguments": "{\\"ip\\": \\"1.2.3.4\\"}"}}',
])
async def test_tool_call_written_as_text_is_recovered(content):
    out = await llm(reply({"content": content})).acomplete("s", USER, TOOLS)
    assert [b["name"] for b in out if b["type"] == "tool_use"] == ["block_ip"] and out[-1]["input"] == {"ip": "1.2.3.4"}


def test_ordinary_json_in_an_answer_stays_text():
    calls, rest = calls_from_text('Example: {"name": "someone", "arguments": {}}', {"block_ip"})
    assert not calls and rest.startswith("Example")
    calls, _ = calls_from_text('{"name": "rm_rf", "arguments": {}}', {"block_ip"})
    assert not calls


def test_broken_tagged_call_is_reported():
    calls, _ = calls_from_text('<tool_call>{"name": "block_ip", "arguments": {</tool_call>', {"block_ip"})
    assert calls[0]["malformed"]


async def test_think_text_is_removed():
    out = await llm(reply({"content": "<think>long reasoning</think>\nDone."})).acomplete("s", USER, TOOLS)
    assert out == [{"type": "text", "text": "Done."}]


def test_history_translation_round_trip():
    hist = USER + [{"role": "assistant", "content": [{"type": "tool_use", "id": "a1", "name": "block_ip", "input": {"ip": "1.2.3.4"}}]},
                   {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "a1", "content": '{"ok": true}'}]}]
    m = to_ollama_messages("s", hist, 6000, 3)
    assert m[2]["tool_calls"][0]["function"] == {"name": "block_ip", "arguments": {"ip": "1.2.3.4"}}
    assert m[3] == {"role": "tool", "tool_name": "block_ip", "content": '{"ok": true}'}


def test_history_is_trimmed_for_small_contexts():
    hist = []
    for i in range(6):
        hist += [{"role": "user", "content": f"q{i}"}, {"role": "assistant", "content": [{"type": "tool_use", "id": f"t{i}", "name": "block_ip", "input": {}}]},
                 {"role": "user", "content": [{"type": "tool_result", "tool_use_id": f"t{i}", "content": "x" * 5000}]},
                 {"role": "assistant", "content": [{"type": "text", "text": f"a{i}"}]}]
    m = to_ollama_messages("s", hist, 3000, 3)
    assert [x["content"] for x in m if x["role"] == "user"] == ["q3", "q4", "q5"]
    sizes = [len(x["content"]) for x in m if x["role"] == "tool"]
    assert sizes == [800, 800, 3000]                                    # older results shrink; the current one stays usable


async def test_connection_refused_explains_what_to_do():
    def h(req):
        raise httpx.ConnectError("refused")
    with pytest.raises(LLMError, match="Cannot reach Ollama at http://ollama.test.*ollama_setup"):
        await llm(h).acomplete("s", USER, TOOLS)


async def test_timeout_is_reported():
    def h(req):
        raise httpx.ReadTimeout("slow")
    with pytest.raises(LLMError, match="did not answer within the timeout"):
        await llm(h).acomplete("s", USER, TOOLS)


async def test_missing_model_says_how_to_install():
    with pytest.raises(LLMError, match="ollama pull qwen3:8b"):
        await llm(lambda r: httpx.Response(404, json={"error": "model not found"})).acomplete("s", USER, TOOLS)


async def test_model_without_tools_is_rejected():
    with pytest.raises(LLMError, match="does not support tool calling"):
        await llm(lambda r: httpx.Response(400, json={"error": "registry.ollama.ai/x does not support tools"})).acomplete("s", USER, TOOLS)


async def test_think_option_rejected_retries_without_it():
    calls = []

    def h(req):
        calls.append(json.loads(req.content))
        if "think" in calls[-1]:
            return httpx.Response(400, json={"error": "model does not support thinking"})
        return httpx.Response(200, json={"message": {"content": "ok"}})
    assert (await llm(h).acomplete("s", USER, TOOLS))[0]["text"] == "ok" and len(calls) == 2


async def test_truncated_output_is_an_error_not_an_answer():
    with pytest.raises(LLMError, match="OLLAMA_NUM_CTX"):
        await llm(reply({"content": "half an ans"}, done_reason="length")).acomplete("s", USER, TOOLS)


async def test_garbage_response_is_reported():
    with pytest.raises(LLMError, match="could not read"):
        await llm(lambda r: httpx.Response(200, text="<html>")).acomplete("s", USER, TOOLS)


async def test_preflight_checks_tool_capability():
    await llm(lambda r: httpx.Response(200, json={"capabilities": ["completion", "tools"]})).preflight()
    await llm(lambda r: httpx.Response(200, json={})).preflight()                     # older servers omit the field
    with pytest.raises(LLMError, match="does not support tool calling"):
        await llm(lambda r: httpx.Response(200, json={"capabilities": ["completion"]})).preflight()
    with pytest.raises(LLMError, match="ollama pull"):
        await llm(lambda r: httpx.Response(404, json={"error": "not found"})).preflight()


def test_base_url_detection(monkeypatch):
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.setenv("OLLAMA_HOST", "10.0.0.1:11434")
    assert default_base_url() == "http://10.0.0.1:11434"
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://x:1/")
    assert default_base_url() == "http://x:1"
