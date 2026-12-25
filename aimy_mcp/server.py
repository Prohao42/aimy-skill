"""aimy-skill MCP server: 把可执行 CLI 命令暴露为 MCP tools (stdio transport)。

默认暴露 111 个工具 (100 个可执行顶层命令 + 11 个 kali 子命令)；
默认排除本地任意命令执行类工具 (见 DANGEROUS_MCP_TOOLS, 审计 H-2);
显式设置 AIMY_MCP_ALLOW_LOCAL_EXEC=1 才放行全部 114 个, 并会在日志里警告。

接入任意 MCP 客户端 (Claude Code / Cursor / Cline):
    {"mcpServers": {"aimy": {"command": "python", "args": ["-m", "aimy_mcp.server"]}}}

运行: python -m aimy_mcp.server  (工作目录为项目根)
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import io
import json
import os
import threading

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

import main as _main
from cli.arg_parsers import InvalidArgumentError, build_parser, validate_args
from cli.check_commands import COMMAND_SPECS, build_dispatcher
from tools.log_utils import get_logger
from tools.manifest import (
    command_funcs,
    global_params,
    list_commands,
    list_nested_commands,
    nested_command_funcs,
)
from tools.output import begin_context, end_context, set_format, to_json

logger = get_logger("mcp_server")

# 本地任意命令执行类工具: 经 MCP 暴露后, AI Agent 的一次提示注入
# (读到不可信网页/扫描结果/他人提示词) 就等于操作者本机的 shell
# (审计 H-2)。默认不暴露, 显式 opt-in 才放行。
DANGEROUS_MCP_TOOLS = frozenset({"kali-exec", "kali-msfconsole", "kali-autoexploit"})
_ALLOW_LOCAL_EXEC = os.environ.get("AIMY_MCP_ALLOW_LOCAL_EXEC") == "1"
if _ALLOW_LOCAL_EXEC:
    logger.warning(
        "AIMY_MCP_ALLOW_LOCAL_EXEC=1: local-execution tools %s are exposed via MCP; "
        "a prompt injection in the connected AI agent can run arbitrary commands "
        "on this machine",
        sorted(DANGEROUS_MCP_TOOLS),
    )
else:
    logger.warning(
        "MCP local-execution tools excluded by default: %s "
        "(set AIMY_MCP_ALLOW_LOCAL_EXEC=1 to opt in)",
        sorted(DANGEROUS_MCP_TOOLS),
    )

# 强制 JSON 输出 (MCP 客户端需要机器可解析，不用 jsonl)
set_format("json")

_dispatchers = {
    name: build_dispatcher(spec, _main._sess, _main._output) for name, spec in COMMAND_SPECS.items()
}
_parser = build_parser(_dispatchers)
_funcs = command_funcs(_parser)
_funcs.update(nested_command_funcs(_parser))
_commands = [
    cmd
    for cmd in list_commands(_parser) + list_nested_commands(_parser)
    if callable(_funcs.get(cmd["name"]))
    and (_ALLOW_LOCAL_EXEC or cmd["name"] not in DANGEROUS_MCP_TOOLS)
]
_global = global_params(_parser)

app = Server("aimy-skill")
_execution_lock = threading.Lock()

_JSON_TYPE = {"string": "string", "integer": "integer", "number": "number", "boolean": "boolean"}


def _tool_schema(cmd: dict) -> dict:
    props: dict = {}
    required: list = []
    # 全局参数合并 (agent 可按需覆盖 timeout / session_id / session_file / mode)
    for p in _global:
        props[p["name"]] = {
            "type": _JSON_TYPE.get(p["type"], "string"),
            "description": p.get("description", ""),
        }
        if "default" in p:
            props[p["name"]]["default"] = p["default"]
    for p in cmd["parameters"]:
        s = {
            "type": _JSON_TYPE.get(p["type"], "string"),
            "description": p.get("description", ""),
        }
        if "choices" in p:
            s["enum"] = p["choices"]
        if "default" in p:
            s["default"] = p["default"]
        props[p["name"]] = s
        if p.get("required"):
            required.append(p["name"])
    return {"type": "object", "properties": props, "required": required}


def _param_default(p: dict):
    if "default" in p:
        default = p["default"]
        if default is argparse.SUPPRESS or default == "==SUPPRESS==":
            default = None
        else:
            return default
    return {"integer": 0, "number": 0.0, "boolean": False, "string": ""}.get(
        p.get("type", "string"), ""
    )


def _build_namespace(cmd: dict, arguments: dict) -> argparse.Namespace:
    ns: dict = {}
    for p in _global:
        ns[p["name"]] = _param_default(p)
    for p in cmd["parameters"]:
        ns[p["name"]] = _param_default(p)
    ns.update(arguments or {})
    ns["command"] = cmd["name"]
    if "kali_command" in cmd:
        ns["kali_command"] = cmd["kali_command"]
    return argparse.Namespace(**ns)


def _run(cmd: dict, arguments: dict):
    func = _funcs.get(cmd["name"])
    ns = _build_namespace(cmd, arguments)
    buf = io.StringIO()
    err = None
    err_code = "command_failed"
    begin_context(cmd["name"])
    try:
        with contextlib.redirect_stdout(buf):
            validate_args(ns)
            from tools.scope import apply as apply_scope
            from tools.scope import reset as reset_scope

            _, scope_token = apply_scope(ns, require=False)
            try:
                if not callable(func):
                    raise ValueError("tool has no callable handler")
                func(ns)
            finally:
                reset_scope(scope_token)
    except InvalidArgumentError as e:
        err = str(e)
        err_code = "invalid_args"
    except SystemExit as e:
        err = "command exited: %s" % (e.code,)
    except Exception as e:
        from tools.scope import ScopeDeniedError

        if isinstance(e, ScopeDeniedError):
            err_code = "scope_denied"
        err = "%s: %s" % (type(e).__name__, e)
    finally:
        text = buf.getvalue()
        if err is not None:
            payload = {"ok": False, "error": err, "code": err_code}
            if text.strip():
                payload["partial_output"] = text.strip()
            text = to_json(payload, status="error", error=err)
        end_context()
    return text, err


def _run_serialized(cmd: dict, arguments: dict):
    with _execution_lock:
        return _run(cmd, arguments)


@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name=cmd["name"],
            description=cmd["description"] or cmd["name"],
            inputSchema=_tool_schema(cmd),
        )
        for cmd in _commands
    ]


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> CallToolResult:
    cmd = next((c for c in _commands if c["name"] == name), None)
    if cmd is None:
        if name in DANGEROUS_MCP_TOOLS and not _ALLOW_LOCAL_EXEC:
            return CallToolResult(
                content=[
                    TextContent(
                        type="text",
                        text=json.dumps(
                            {
                                "error": (
                                    "tool %s is excluded from MCP by default "
                                    "(local command execution; audit H-2). "
                                    "Set AIMY_MCP_ALLOW_LOCAL_EXEC=1 to opt in." % name
                                )
                            }
                        ),
                    )
                ],
                isError=True,
            )
        return CallToolResult(
            content=[
                TextContent(type="text", text=json.dumps({"error": "unknown tool: %s" % name}))
            ],
            isError=True,
        )
    text, err = await asyncio.to_thread(_run_serialized, cmd, arguments or {})
    result = CallToolResult(
        content=[TextContent(type="text", text=text)], isError=bool(err is not None)
    )
    try:
        result.structuredContent = json.loads(text)
    except (ValueError, TypeError):
        pass
    return result


async def serve() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


def main() -> None:
    asyncio.run(serve())


if __name__ == "__main__":
    main()
