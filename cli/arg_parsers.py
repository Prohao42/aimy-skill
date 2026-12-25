"""CLI argument parser construction and post-parse validation.

Extracted from ``main.py`` to improve testability and reduce the entry-point
module size.  ``build_parser`` is called by ``main.main()`` with a dict of
dispatchers; it lazily imports the explicit ``cmd_*`` functions from
``main`` to avoid a circular import at module load time.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse as _urlparse
from typing import Any, Dict, List, Optional, Tuple

from tools.log_utils import get_logger

logger = get_logger("arg_parsers")


class InvalidArgumentError(ValueError):
    """用户输入无法通过命令校验；由 CLI/MCP 统一转换为 invalid_args。"""


def _json_requested(argv=None) -> bool:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--json" in args:
        return True
    for index, value in enumerate(args):
        if value == "--format" and index + 1 < len(args):
            return args[index + 1] == "json"
        if value.startswith("--format="):
            return value.split("=", 1)[1] == "json"
    return False


def _tool_name(prog: str) -> str:
    for token in reversed(str(prog).split()):
        if token not in ("main.py", "__main__.py") and not token.startswith("-"):
            return token
    return "cli"


class AimyArgumentParser(argparse.ArgumentParser):
    """argparse 的 JSON 错误边界，保证 --json 模式 stdout 始终可解析。"""

    def error(self, message):
        if _json_requested():
            from tools.output import error_json

            print(error_json(message, code="invalid_args", tool=_tool_name(self.prog)))
            raise SystemExit(2)
        super().error(message)


URL_SCHEMES = ("http://", "https://", "file://", "gopher://", "dict://")


def _validate_url(url: str, name: str = "url") -> None:
    if not url.startswith(URL_SCHEMES):
        raise ValueError("%s must start with a valid scheme %s: %s" % (name, URL_SCHEMES, url))
    parsed = _urlparse.urlparse(url)
    if not parsed.netloc:
        raise ValueError("Invalid %s (no hostname): %s" % (name, url))


def _add_url_arg(
    p,
    default_param: Optional[str] = "id",
    include_post: bool = False,
    include_data: bool = False,
    context: bool = False,
    token: bool = False,
    vuln_type: bool = False,
    extra_args=None,
):
    """Add common arguments to an injection-style subparser."""
    p.add_argument("url")
    p.add_argument("--param", default=default_param)
    if include_post:
        p.add_argument("--post", action="store_true")
    if include_data:
        p.add_argument("--data", type=json.loads, default=None)
    if context:
        p.add_argument("--context", default="all", help="html/attr/js/all")
    if token:
        p.add_argument("--token", default=None)
    if vuln_type:
        p.add_argument(
            "--vuln-type",
            default="sqli",
            choices=["sqli", "ssrf", "xss", "ssti", "cmdi", "lfi", "nosqli", "xxe"],
        )
    if extra_args:
        for args_spec in extra_args:
            p.add_argument(*args_spec[0], **args_spec[1])


def build_manifest(parser: Optional[argparse.ArgumentParser] = None) -> dict:
    """兼容旧导入；实际格式与 MCP、tools.json 共用 tools.manifest。"""
    from tools.manifest import build_manifest as build_canonical_manifest

    return build_canonical_manifest(parser)


_GLOBAL_ARG_SPECS: List[Tuple[Tuple[str, ...], Dict[str, Any]]] = [
    (("--timeout",), {"type": float, "default": 10.0, "help": "请求超时秒数"}),
    (("--ssl-verify",), {"action": "store_true", "help": "启用SSL证书验证(默认关闭)"}),
    (
        ("--auth-type",),
        {"choices": ["form", "api", "basic", ""], "default": "", "help": "认证类型"},
    ),
    (("--auth-url",), {"default": "", "help": "认证URL"}),
    (("--auth-user",), {"default": "", "help": "认证用户名"}),
    (("--auth-pass",), {"default": "", "help": "认证密码"}),
    (("--session-file",), {"default": "", "help": "会话文件路径(.json)"}),
    (("--session-id",), {"default": "", "help": "会话ID(login后复用, 替代--session-file)"}),
    (
        ("--mode",),
        {
            "choices": ["rookie", "veteran"],
            "default": None,
            "help": "输出模式: rookie(详细说明) / veteran(简洁高价值)，默认由 AIMY_MODE 环境变量决定",
        },
    ),
    (
        ("--format",),
        {"choices": ["json", "jsonl"], "default": "json", "help": "输出格式: json/jsonl"},
    ),
    (("--delay",), {"type": float, "default": 0.0, "help": "请求间延迟秒数"}),
    (
        ("--json",),
        {"action": "store_true", "help": "仅输出 JSON；进度/日志走 stderr，适合 AI Agent 与 CI"},
    ),
    (("--quiet",), {"action": "store_true", "help": "静默进度输出"}),
    (("--kali-host",), {"default": "", "help": "Kali Linux SSH 主机地址"}),
    (("--kali-port",), {"type": int, "default": 22, "help": "Kali SSH 端口"}),
    (("--kali-user",), {"default": "root", "help": "Kali SSH 用户名"}),
    (("--kali-pass",), {"default": "", "help": "Kali SSH 密码"}),
    (("--kali-key",), {"default": "", "help": "Kali SSH 私钥路径"}),
    (("--kali-local",), {"action": "store_true", "help": "本地 Kali 模式 (直接用本机工具)"}),
    (
        ("--scope",),
        {
            "default": "",
            "help": "目标作用域白名单(逗号分隔: host / *.domain / CIDR / URL前缀); 设置后所有请求必须命中",
        },
    ),
    (("--scope-file",), {"default": "", "help": "作用域白名单文件(每行一条, # 注释)"}),
    (
        ("--allow-private",),
        {"action": "store_true", "help": "允许作用域内主机解析到内网/回环地址(内网测试用)"},
    ),
]


def _add_global_args(p) -> None:
    for args_spec, kw in _GLOBAL_ARG_SPECS:
        p.add_argument(*args_spec, **kw)


def build_parser(dispatchers: dict) -> argparse.ArgumentParser:
    """Build the full CLI argument parser.

    ``dispatchers`` must contain entries for every command that uses the
    data-driven check table (from ``cli.check_commands``).  Explicit
    ``cmd_*`` functions are imported lazily from ``main``.
    """
    from main import (
        VERSION,
        cmd_auto,
        cmd_autohunt,
        cmd_batch_recon,
        cmd_binary_scan,
        cmd_capture,
        cmd_chain,
        cmd_cloud_pwn,
        cmd_cms_fingerprint,
        cmd_code_audit,
        cmd_csrf,
        cmd_deepscan,
        cmd_dirfuzz,
        cmd_doctor,
        cmd_domain,
        cmd_fuzz,
        cmd_fuzz_engine,
        cmd_idor,
        cmd_intranet,
        cmd_kali,
        cmd_leak_scan,
        cmd_list,
        cmd_login,
        cmd_manifest,
        cmd_mobile_scan,
        cmd_param_mine,
        cmd_payload_mutate,
        cmd_poja,
        cmd_portscan,
        cmd_proxy,
        cmd_quickscan,
        cmd_recon,
        cmd_smuggler,
        cmd_unauth,
        cmd_webshell,
        cmd_wordgen,
        cmd_workflow,
    )

    parser = AimyArgumentParser(
        description="aimy-skill v%s - 轻量级渗透测试辅助工具链" % VERSION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_global_args(parser)
    parser.add_argument("-v", "--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", parser_class=AimyArgumentParser)

    # ---- Recon / simple commands ----
    p = sub.add_parser("portscan", help="TCP端口扫描")
    p.add_argument("target")
    p.add_argument("--ports", default="", help="端口列表,逗号分隔")
    p.set_defaults(func=cmd_portscan)

    p = sub.add_parser("dirfuzz", help="目录枚举")
    p.add_argument("url")
    p.add_argument("--wordlist", default="", help="字典路径")
    p.add_argument("--max", type=int, default=50, help="最大路径数")
    p.set_defaults(func=cmd_dirfuzz)

    p = sub.add_parser("sqlcheck", help="SQL注入检测")
    _add_url_arg(p, include_post=True, include_data=True)
    p.set_defaults(func=dispatchers["sqlcheck"])

    p = sub.add_parser("xsscheck", help="XSS检测")
    _add_url_arg(p, default_param="q", include_post=True, include_data=True, context=True)
    p.set_defaults(func=dispatchers["xsscheck"])

    p = sub.add_parser("cmdi", help="命令注入检测")
    _add_url_arg(p, default_param="cmd", include_post=True, include_data=True)
    p.set_defaults(func=dispatchers["cmdi"])

    p = sub.add_parser("ssti", help="模板注入检测")
    _add_url_arg(p, default_param="name")
    p.set_defaults(func=dispatchers["ssti"])

    p = sub.add_parser("ssrf", help="SSRF检测")
    _add_url_arg(p, default_param="url")
    p.set_defaults(func=dispatchers["ssrf"])

    p = sub.add_parser("nosqli", help="NoSQL注入检测")
    _add_url_arg(p, default_param="id")
    p.set_defaults(func=dispatchers["nosqli"])

    p = sub.add_parser("lfi", help="本地文件包含检测")
    _add_url_arg(p, default_param="file")
    p.set_defaults(func=dispatchers["lfi"])

    p = sub.add_parser("sqli-blind", help="SQL盲注利用")
    _add_url_arg(p, include_post=True, include_data=True)
    p.set_defaults(func=dispatchers["sqli-blind"])

    p = sub.add_parser("sqli-oob", help="OOB SQL注入")
    p.add_argument("url")
    p.add_argument("--param", default="id")
    p.add_argument("--domain", default="oob.local")
    p.set_defaults(func=dispatchers["sqli-oob"])

    p = sub.add_parser("auth-bypass", help="认证绕过检测")
    _add_url_arg(p)
    p.set_defaults(func=dispatchers["auth-bypass"])

    p = sub.add_parser("jwt", help="JWT检测")
    p.add_argument("url")
    p.add_argument("--param", default=None)
    p.set_defaults(func=dispatchers["jwt"])

    p = sub.add_parser("graphql", help="GraphQL扫描")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["graphql"])

    p = sub.add_parser("deser", help="反序列化检测")
    p.add_argument("url")
    p.add_argument("--param", default=None)
    p.set_defaults(func=dispatchers["deser"])

    p = sub.add_parser("proto-pollution", help="原型链污染检测")
    p.add_argument("url")
    p.add_argument("--param", default=None)
    p.set_defaults(func=dispatchers["proto-pollution"])

    p = sub.add_parser("cors", help="CORS检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["cors"])

    p = sub.add_parser("xss-validate", help="XSS验证")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["xss-validate"])

    p = sub.add_parser("waf", help="WAF指纹识别与绕过")
    p.add_argument("url")
    p.add_argument("--param", default=None)
    p.set_defaults(func=dispatchers["waf"])

    p = sub.add_parser("waf-heavy", help="WAF严格绕过注入检测(HPP/分块/Unicode/注释嵌套)")
    _add_url_arg(p, default_param="id")
    p.set_defaults(func=dispatchers["waf-heavy"])

    p = sub.add_parser("poja", help="破甲一键流程(WAF指纹+绕过payload+穿透验证)")
    p.add_argument("url")
    p.add_argument("--param", default="id")
    p.add_argument("--payload", default="1' OR 1=1 -- -")
    p.add_argument("--waf", default="", help="显式指定WAF名(默认自动指纹)")
    p.add_argument("--vuln-type", default="sqli", choices=["sqli", "xss", "lfi", "ssti", "nosqli"])
    p.add_argument(
        "--adaptive", action="store_true", default=True, help="自适应编码链穿透(默认开启)"
    )
    p.add_argument("--no-adaptive", dest="adaptive", action="store_false", help="关闭自适应")
    p.add_argument(
        "--test-sqli", action="store_true", default=True, help="定向SQLi穿透测试(默认开启)"
    )
    p.add_argument(
        "--no-test-sqli", dest="test_sqli", action="store_false", help="关闭定向SQLi测试"
    )
    p.set_defaults(func=cmd_poja)

    p = sub.add_parser("bizlogic", help="深度业务逻辑漏洞挖掘(2FA/价格/MassAssn/逻辑)")
    _add_url_arg(p, default_param="id")
    p.set_defaults(func=dispatchers["bizlogic"])

    p = sub.add_parser("xxe", help="XXE XML外部实体检测")
    p.add_argument("url")
    p.add_argument("--param", default=None)
    p.set_defaults(func=dispatchers["xxe"])

    p = sub.add_parser("smuggler", help="HTTP请求走私检测 (CL.TE/TE.CL/TE.TE/h2c)")
    p.add_argument("url")
    p.add_argument("--exploit", action="store_true", help="检测到后自动利用")
    p.add_argument("--attack-body", default="", help="走私请求体内容")
    p.set_defaults(func=cmd_smuggler)

    p = sub.add_parser("cloud-pwn", help="云凭据利用 (AWS/GCP/Azure)")
    p.add_argument("--raw", default="", help="原始凭据文本")
    p.add_argument("--file", default="", help="从文件读取凭据文本")
    p.add_argument("--cloud", default="", choices=["aws", "gcp", "azure"], help="云平台提示")
    p.set_defaults(func=cmd_cloud_pwn)

    p = sub.add_parser("csrf", help="CSRF检测与绕过")
    p.add_argument("url")
    p.add_argument("--bypass", action="store_true", help="尝试绕过CSRF保护")
    p.add_argument("--action", default="", help="目标action路径")
    p.add_argument("--data", default="", help="JSON格式的POST数据")
    p.add_argument("--param", default=None)
    p.set_defaults(func=cmd_csrf)

    p = sub.add_parser("webshell", help="Webshell生成与部署")
    p.add_argument(
        "--type",
        default="php_cmd",
        choices=[
            "php_cmd",
            "php_exec",
            "php_b64",
            "asp_cmd",
            "aspx_cmd",
            "jsp_cmd",
            "python_flask",
            "node_express",
        ],
        help="Webshell类型",
    )
    p.add_argument("--encode", default="raw", choices=["raw", "b64", "url"])
    p.add_argument("--deploy", action="store_true", help="尝试部署到目标")
    p.add_argument("url", nargs="?", default="", help="目标URL (部署时需要)")
    p.add_argument("--path", default="", help="部署路径")
    p.set_defaults(func=cmd_webshell)

    p = sub.add_parser("graphql-abuse", help="GraphQL高级利用(内省/批量/深度)")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["graphql-abuse"])

    p = sub.add_parser("jwt-attack", help="JWT攻击(算法混淆/弱密钥/注入)")
    p.add_argument("url")
    p.add_argument("--token", default=None)
    p.set_defaults(func=dispatchers["jwt-attack"])

    p = sub.add_parser("verify", help="第二序交叉验证(多方法确认)")
    p.add_argument("url")
    p.add_argument("--param", default="id")
    p.add_argument(
        "--vuln-type",
        default="sqli",
        choices=["sqli", "ssrf", "xss", "ssti", "cmdi", "lfi", "nosqli", "xxe"],
    )
    p.set_defaults(func=dispatchers["verify"])

    p = sub.add_parser("race", help="竞争条件检测")
    _add_url_arg(p, default_param="q", include_post=True, include_data=True)
    p.set_defaults(func=dispatchers["race"])

    p = sub.add_parser("race-profile", help="竞争条件探测器(自动分析)")
    p.add_argument("url")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["race-profile"])

    p = sub.add_parser("workflow-trace", help="工作流追踪(业务逻辑流分析)")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["workflow-trace"])

    p = sub.add_parser("deviation", help="偏差检测(异常响应分析)")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["deviation"])

    p = sub.add_parser("constraint", help="约束图分析(BL转储)")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["constraint"])

    p = sub.add_parser("bizlogic-v2", help="业务逻辑v2检测(深度状态分析)")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["bizlogic-v2"])

    p = sub.add_parser("xss-verify", help="浏览器级XSS验证")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["xss-verify"])

    p = sub.add_parser("auth-default-creds", help="默认凭证检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["auth-default-creds"])

    p = sub.add_parser("auth-cookie-tamper", help="Cookie篡改检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["auth-cookie-tamper"])

    p = sub.add_parser("auth-header-injection", help="HTTP首部注入检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["auth-header-injection"])

    p = sub.add_parser("auth-method-bypass", help="HTTP方法绕过检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["auth-method-bypass"])

    p = sub.add_parser("auth-mass-assignment", help="批量赋值检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["auth-mass-assignment"])

    p = sub.add_parser("chain-sqli-lfi", help="SQLi→LFI链式利用验证")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["chain-sqli-lfi"])

    p = sub.add_parser("chain-sqli-auth", help="SQLi→Auth链式利用验证")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["chain-sqli-auth"])

    p = sub.add_parser("chain-ssrf-lfi", help="SSRF→LFI链式利用验证")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["chain-ssrf-lfi"])

    p = sub.add_parser("smuggle", help="HTTP请求走私检测")
    _add_url_arg(p, default_param=None)
    p.set_defaults(func=dispatchers["smuggle"])

    p = sub.add_parser("clickjacking", help="Clickjacking检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["clickjacking"])

    p = sub.add_parser("crlf-injection", help="CRLF注入检测")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["crlf-injection"])

    p = sub.add_parser("open-redirect", help="开放重定向检测")
    _add_url_arg(p, default_param="next")
    p.set_defaults(func=dispatchers["open-redirect"])

    p = sub.add_parser("hpp", help="HTTP参数污染检测")
    _add_url_arg(p, default_param="q")
    p.set_defaults(func=dispatchers["hpp"])

    p = sub.add_parser(
        "pointscan",
        help="注入点矩阵扫描 (query/cookie/header/json/path × sqli/xss/ssti/cmdi/lfi/nosqli)",
    )
    _add_url_arg(p, default_param=None)
    p.add_argument(
        "--classes",
        default="",
        help="逗号分隔检测类: sqli,xss,ssti,cmdi,lfi,nosqli (默认全部)",
    )
    p.add_argument(
        "--points",
        default="",
        help="逗号分隔注入点: query,form,json,cookie,header,path (默认自动枚举)",
    )
    p.add_argument(
        "--max-points", dest="max_points", type=int, default=20, help="最多测试的注入点数量"
    )
    p.add_argument(
        "--all-params",
        dest="all_params",
        action="store_true",
        help="URL 里所有 query 参数逐个跑矩阵(默认只测 --param 或首个参数)",
    )
    p.set_defaults(func=dispatchers["pointscan"])

    p = sub.add_parser(
        "surface-matrix",
        help="全站载体矩阵 (爬取发现面 → 每个参数跑 pointscan 的六载体检测)",
    )
    p.add_argument("url")
    p.add_argument("--classes", default="", help="逗号分隔检测类 (默认 sqli,xss)")
    p.add_argument("--points", default="", help="逗号分隔注入点 (默认自动枚举)")
    p.add_argument(
        "--max-endpoints", dest="max_endpoints", type=int, default=15, help="最多测试多少个参数点"
    )
    p.add_argument(
        "--max-points", dest="max_points", type=int, default=6, help="每个参数最多试几个载体"
    )
    p.add_argument("--max-pages", dest="max_pages", type=int, default=20, help="爬取页面上限")
    p.set_defaults(func=dispatchers["surface-matrix"])

    p = sub.add_parser(
        "xss-store",
        help="存储型XSS检测 (写入后二次渲染, 先证存储链路再做转义判定)",
    )
    _add_url_arg(p, default_param="comment")
    p.add_argument("--store-url", dest="store_url", default="", help="写入端点(默认同 url)")
    p.add_argument("--fetch-url", dest="fetch_url", default="", help="二次渲染端点(默认同 url)")
    p.add_argument("--json-body", dest="as_json", action="store_true", help="以 JSON body 提交")
    p.set_defaults(func=dispatchers["xss-store"])

    p = sub.add_parser(
        "ssti-store",
        help="存储型SSTI检测 (写入后模板渲染, 用随机算式乘积判定求值)",
    )
    _add_url_arg(p, default_param="name")
    p.add_argument("--store-url", dest="store_url", default="", help="写入端点(默认同 url)")
    p.add_argument("--fetch-url", dest="fetch_url", default="", help="渲染端点(默认同 url)")
    p.add_argument("--json-body", dest="as_json", action="store_true", help="以 JSON body 提交")
    p.set_defaults(func=dispatchers["ssti-store"])

    p = sub.add_parser(
        "api-surface",
        help="OpenAPI/Swagger 面枚举 + 匿名访问判定 (spec 声明要鉴权却返回数据)",
    )
    p.add_argument("url")
    p.add_argument(
        "--max-operations", dest="max_operations", type=int, default=40, help="最多探测的接口数"
    )
    p.set_defaults(func=dispatchers["api-surface"])

    p = sub.add_parser(
        "upload-shell",
        help="上传绕过→落地WebShell→验证执行 (走完检测到拿访问的整条链)",
    )
    _add_url_arg(p, default_param="file")
    p.add_argument("--action", default="", help="上传处理端点(默认从页面表单解析)")
    p.add_argument(
        "--exec-cmd", dest="exec_cmd", default="", help="命中后执行的命令(默认只 echo 随机 marker)"
    )
    p.set_defaults(func=dispatchers["upload-shell"])

    p = sub.add_parser(
        "sqli-rce",
        help="SQLi→文件读取/写马/命令执行 (LOAD_FILE / INTO OUTFILE / xp_cmdshell)",
    )
    _add_url_arg(p, default_param="id")
    p.add_argument(
        "--mode", default="auto", choices=["auto", "read", "write", "cmd"], help="利用方向"
    )
    p.add_argument("--path", default="/etc/passwd", help="读取的绝对路径")
    p.add_argument(
        "--write-path", dest="write_path", default="", help="写入的绝对路径(需可写且 web 可达)"
    )
    p.add_argument(
        "--fetch-base", dest="fetch_base", default="", help="写入后用于 HTTP 验证的站点根"
    )
    p.add_argument("--dbms", default="mysql", choices=["mysql", "mssql", "postgresql"])
    p.set_defaults(func=dispatchers["sqli-rce"])

    p = sub.add_parser(
        "lfi-rce",
        help="LFI→文件读取/日志投毒/data:///pearcmd/expect→RCE 验证",
    )
    _add_url_arg(p, default_param="file")
    p.add_argument(
        "--mode",
        default="auto",
        choices=["auto", "read", "rce", "log", "environ", "data", "pearcmd", "expect"],
        help="利用方向",
    )
    p.add_argument("--path", default="/etc/passwd", help="读取的绝对路径")
    p.add_argument(
        "--exec-cmd", dest="exec_cmd", default="", help="命中后执行的命令(默认只回显 marker)"
    )
    p.set_defaults(func=dispatchers["lfi-rce"])

    p = sub.add_parser(
        "ssti-rce",
        help="SSTI→随机算术探针确认→多引擎RCE marker验证",
    )
    _add_url_arg(p, default_param="name")
    p.add_argument(
        "--exec-cmd", dest="exec_cmd", default="", help="命中后执行的命令(默认只回显 marker)"
    )
    p.add_argument(
        "--engine",
        default="",
        help="限定模板引擎(jinja2/twig/freemarker/velocity/spel/thymeleaf/smarty/mako/erb/ejs/nunjucks/pug/tornado)",
    )
    p.set_defaults(func=dispatchers["ssti-rce"])

    p = sub.add_parser("web-cache", help="Web缓存反解/投毒检测")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["web-cache"])

    p = sub.add_parser("file-upload", help="文件上传漏洞检测")
    _add_url_arg(p, default_param="file")
    p.set_defaults(func=dispatchers["file-upload"])

    p = sub.add_parser("saml-sso", help="SAML SSO漏洞检测")
    _add_url_arg(p, default_param="SAMLResponse")
    p.set_defaults(func=dispatchers["saml-sso"])

    # ---- Scan orchestration ----
    p = sub.add_parser("recon", help="全面信息收集(指纹/端口/git/目录)")
    p.add_argument("target")
    p.add_argument("--deep", action="store_true", help="深度git泄露检测(所有文件)")
    p.add_argument("--full-ports", action="store_true", help="全端口扫描(>1000)")
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("deepscan", help="深度扫描(爬虫+检测+报告)")
    p.add_argument("target")
    p.add_argument(
        "--endpoints",
        default="",
        help="种子端点文件: 每行 'URL' 或 'URL PARAM'",
    )
    p.add_argument("--session", default="default", help="持久化会话名(可恢复)")
    p.add_argument("--resume", action="store_true", help="恢复上一次会话状态")
    p.set_defaults(func=cmd_deepscan)

    p = sub.add_parser("quickscan", help="快速扫描(极速发现高危漏洞)")
    p.add_argument("target")
    p.add_argument("--threads", type=int, default=30)
    p.add_argument("--timeout", type=float, default=5.0)
    p.add_argument("--session", default="quick", help="持久化会话名")
    p.set_defaults(func=cmd_quickscan)

    p = sub.add_parser("autohunt", help="自动狩猎(爬虫+参数挖掘+检测+武器化)")
    p.add_argument("target")
    p.add_argument("--threads", type=int, default=20)
    p.add_argument("--high-value", action="store_true", help="高价值模式:跳过低危,聚焦高影响漏洞")
    p.add_argument("--turbo", action="store_true", help="极速模式:最大并发+智能终止")
    p.add_argument("--skip-verify", action="store_true", help="跳过交叉验证/Oracle/误报过滤")
    p.add_argument(
        "--endpoints",
        default="",
        help="种子端点文件: 每行 'URL' 或 'URL PARAM'",
    )
    p.add_argument("--session", default="default", help="持久化会话名(可恢复)")
    p.add_argument("--resume", action="store_true", help="恢复上一次会话状态")
    p.set_defaults(func=cmd_autohunt)

    p = sub.add_parser("auto", help="全自动渗透(信息收集+攻击面+检测+链式利用)")
    p.add_argument("target")
    p.add_argument("--threads", type=int, default=20)
    p.add_argument("--max-pages", type=int, default=50)
    p.add_argument("--max-depth", type=int, default=3)
    p.add_argument("--no-fast-recon", action="store_true", help="关闭快速侦察模式，进行完整侦察")
    p.add_argument("--no-chain", action="store_true", help="跳过链式利用阶段")
    p.add_argument(
        "--high-value",
        action="store_true",
        help="高价值模式:跳过低危(XSS/CORS等),聚焦RCE/SQLi/SSRF/认证绕过",
    )
    p.add_argument("--turbo", action="store_true", help="极速模式:最大并发+智能终止+自适应策略")
    p.add_argument(
        "--skip-verify", action="store_true", help="跳过交叉验证/Oracle/误报过滤(极速模式)"
    )
    p.add_argument("--save-report", default="", help="保存报告目录(自动生成 JSON + HTML)")
    p.add_argument(
        "--endpoints",
        default="",
        help="种子端点文件: 每行 'URL' 或 'URL PARAM' (喂入 Burp/手工发现的端点)",
    )
    p.add_argument("--session", default="default", help="持久化会话名(可恢复)")
    p.add_argument("--resume", action="store_true", help="恢复上一次会话状态")
    p.set_defaults(func=cmd_auto)

    p = sub.add_parser("chain", help="利用链组合攻击")
    _add_url_arg(
        p,
        default_param="id",
        extra_args=[
            (("--chain",), {"default": "full_chain"}),
        ],
    )
    p.set_defaults(func=cmd_chain)

    # ---- MITM / domain / workflow ----
    p = sub.add_parser("proxy", help="MITM代理(请求/响应捕获+检测)")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--proxy-host", default="127.0.0.1")
    p.add_argument("--proxy-duration", type=int, default=0, help="自动结束秒数(0=手动Ctrl+C)")
    p.set_defaults(func=cmd_proxy)

    p = sub.add_parser("capture", help="环境感知数据包捕获(Kali tcpdump / 本地)")
    p.add_argument("--capture-iface", default="", help="网卡接口名")
    p.add_argument("--capture-count", type=int, default=1000, help="抓包数量")
    p.add_argument("--capture-filter", default="", help="BPF过滤器")
    p.add_argument("--capture-timeout", type=int, default=60, help="超时秒数")
    p.add_argument("--capture-http", action="store_true", help="仅HTTP(80/8080)")
    p.add_argument("--capture-tls", action="store_true", help="仅TLS(443)")
    p.add_argument("--realtime", action="store_true", help="实时HTTP流模式(tshark -T fields)")
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("domain", help="域渗透审计 (LDAP/Kerberos/SMB/ADCS)")
    p.add_argument("target", help="域名或DC IP")
    p.add_argument("--dc-ip", default="", help="域控IP")
    p.add_argument("--domain", default="", help="域名")
    p.add_argument("--username", default="", help="域用户名")
    p.add_argument("--password", default="", help="域密码")
    p.add_argument("--userlist", default="", help="用户列表文件(AS-REP Roast用)")
    p.add_argument(
        "--native",
        action="store_true",
        help="原生实现(免impacket/ldap3): AS-REP Roast/LDAP枚举/Kerberroast骨架",
    )
    p.set_defaults(func=cmd_domain)

    p = sub.add_parser("workflow", help="工作流执行")
    p.add_argument("workflow", help="工作流名称或JSON文件路径")
    p.add_argument("--target", default="")
    p.add_argument("--username", default="")
    p.add_argument("--password", default="")
    p.set_defaults(func=cmd_workflow)

    # ---- Weaponize ----
    p = sub.add_parser("sqli-second-order", help="二阶SQL注入检测(存储后触发)")
    _add_url_arg(p, default_param="username")
    p.set_defaults(func=dispatchers["sqli-second-order"])

    p = sub.add_parser("sqli-weaponize", help="SQL注入数据提取")
    _add_url_arg(p, default_param="id")
    p.set_defaults(func=dispatchers["sqli-weaponize"])

    p = sub.add_parser("cms-fingerprint", help="CMS版本指纹+已知漏洞映射(74cms等)")
    p.add_argument("url", nargs="?", default="")
    p.add_argument("--urls", action="append", default=[], help="批量目标(可多次)")
    p.set_defaults(func=cmd_cms_fingerprint)

    p = sub.add_parser("dom-xss", help="DOM XSS检测(静态分析sink/source配对)")
    p.add_argument("url")
    p.set_defaults(func=dispatchers["dom-xss"])

    # ---- Auth / access control ----
    p = sub.add_parser("idor", help="水平越权/未授权访问检测(SRC最高频)")
    p.add_argument("url")
    p.add_argument("--param", default="id")
    p.add_argument("--my-id", default="", help="自己资源的id")
    p.add_argument("--other-id", default="", help="目标用户资源的id")
    p.add_argument("--method", default="GET", choices=["GET", "POST"])
    p.add_argument("--json-param", default="", help="POST JSON body 中的参数名")
    p.add_argument("--session-file-b", default="", help="账号B的session文件(对比基准)")
    p.add_argument("--no-auth", action="store_true", help="未授权访问检测(无会话访问)")
    p.set_defaults(func=cmd_idor)

    p = sub.add_parser("login", help="SRC工作流: 登录并保存session文件(供--session-file复用)")
    p.set_defaults(func=cmd_login)

    p = sub.add_parser("jwt-exploit", help="JWT利用(crack/伪造)")
    p.add_argument("url", nargs="?", default="")
    p.add_argument("--param", default=None)
    p.add_argument("--token", default=None)
    p.set_defaults(func=dispatchers["jwt-exploit"])

    p = sub.add_parser("ssrf-pwn", help="SSRF文件读取与云元数据")
    _add_url_arg(p, default_param="url")
    p.set_defaults(func=dispatchers["ssrf-pwn"])

    p = sub.add_parser("ssrf-lateral", help="SSRF横向移动")
    _add_url_arg(p, default_param="url")
    p.set_defaults(func=dispatchers["ssrf-lateral"])

    p = sub.add_parser("deser-weaponize", help="反序列化payload生成")
    p.add_argument("url", nargs="?", default="")
    p.add_argument("--param", default=None)
    p.set_defaults(func=dispatchers["deser-weaponize"])

    p = sub.add_parser("reverse-shell", help="反弹Shell生成器")
    p.add_argument("--lhost", default="LHOST")
    p.add_argument("--lport", type=int, default=4444)
    p.add_argument("--encode", default="raw", choices=["raw", "url", "b64", "ps_b64"])
    p.set_defaults(func=dispatchers["reverse-shell"])

    p = sub.add_parser("param-mine", help="参数挖掘")
    p.add_argument("target")
    p.add_argument("--threads", type=int, default=5)
    p.set_defaults(func=cmd_param_mine)

    # ---- Fuzz / audit ----
    p = sub.add_parser("crawl", help="网页爬虫")
    p.add_argument("target")
    p.add_argument("--depth", type=int, default=2)
    p.add_argument("--max-pages", type=int, default=30)
    p.set_defaults(func=dispatchers["crawl"])

    p = sub.add_parser("fuzz", help="自定义 Payload 模糊测试")
    p.add_argument("url")
    p.add_argument("--param", default="id")
    p.add_argument("--payloads", default="", help="逗号分隔的自定义 Payload")
    p.set_defaults(func=cmd_fuzz)

    p = sub.add_parser("payload-mutate", help="Payload变异")
    p.add_argument("--payload", default="")
    p.add_argument("--param", default="")
    p.set_defaults(func=cmd_payload_mutate)

    p = sub.add_parser("fuzz-engine", help="高级语法模糊测试(grammar-based)")
    p.add_argument("url")
    p.add_argument("--param", default="id")
    p.add_argument("--vuln-type", default="", help="sql/ssrf/lfi/xss/ssti/cmdi")
    p.add_argument("--count", type=int, default=20, help="payload数量")
    p.set_defaults(func=cmd_fuzz_engine)

    p = sub.add_parser("code-audit", help="源代码审计(静态分析)")
    p.add_argument("path", help="源码目录或文件路径")
    p.add_argument("--threads", type=int, default=4)
    p.set_defaults(func=cmd_code_audit)

    p = sub.add_parser("binary-scan", help="二进制文件分析(PE/ELF)")
    p.add_argument("path", help="文件或目录路径")
    p.add_argument("--threads", type=int, default=4)
    p.set_defaults(func=cmd_binary_scan)

    p = sub.add_parser("mobile-scan", help="移动应用安全扫描(APK/IPA)")
    p.add_argument("path", help="APK或IPA文件路径")
    p.set_defaults(func=cmd_mobile_scan)

    # ---- List / unauth / leak / weakpass / batch ----
    p = sub.add_parser("doctor", help="环境与能力自检（依赖/Kali/浏览器/OOB/目录）")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("list", help="列出所有可用工具")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("manifest", help="输出机器可读的命令/参数清单 (Claude/Agent 集成)")
    p.set_defaults(func=cmd_manifest)

    p = sub.add_parser("wordgen", help="生成/合并弱口令与定制字典（仅授权测试用）")
    p.add_argument("--keywords", default="", help="种子词，逗号分隔（公司/产品/用户名/拼音）")
    p.add_argument(
        "--years",
        action="append",
        default=[],
        help="年份（可多次指定，如 --years 2024 --years 2025）",
    )
    p.add_argument("--max-suffix", type=int, default=99, help="数字后缀上限（0-N，默认 99）")
    p.add_argument("--no-leet", action="store_true", help="不生成 leet 变体（@ $ 3 1 0 ...）")
    p.add_argument("--domains", default="", help="企业邮箱域名，逗号分隔，生成 user@domain")
    p.add_argument(
        "--bundled",
        default="",
        help="合并内置字典，逗号分隔（top_users/top_passwords/top_passwords_cn）",
    )
    p.add_argument("--list-bundled", action="store_true", help="列出内置字典及总条数")
    p.add_argument("--merge", default="", help="合并去重多个文件，逗号分隔")
    p.add_argument("--out", default="", help="输出文件路径（可选）")
    p.set_defaults(func=cmd_wordgen)

    p = sub.add_parser("unauth", help="未授权中间件检测(Redis/ES/Mongo/MySQL/Postgres)")
    p.add_argument("--host", default="", help="单目标 host 或 host:port")
    p.add_argument(
        "--hosts", default="", dest="hosts_file", help="IP列表文件(每行一个 host 或 host:port)"
    )
    p.add_argument("--service", default="redis,es,mongo,mysql,pg", help="检测服务(逗号分隔)")
    p.add_argument("--threads", type=int, default=30)
    p.set_defaults(func=cmd_unauth)

    p = sub.add_parser("leak-scan", help="信息泄露专项扫描(.git/.env/备份/Swagger/actuator)")
    p.add_argument("url")
    p.add_argument("--paths", default="", help="自定义路径列表(逗号分隔, 默认全量)")
    p.set_defaults(func=cmd_leak_scan)

    p = sub.add_parser("weakpass", help="业务系统弱口令/默认凭据检测(低频差分)")
    p.add_argument("url", help="登录页或系统根 URL")
    p.add_argument("--delay", type=float, default=0.3, help="每次尝试间隔秒数(防封)")
    p.add_argument("--max-attempts", type=int, default=0, help="最多尝试组数(0=全部)")
    p.add_argument("--api-url", default="", help="JSON API 登录端点(SPA/Odoo 等, 跳过表单解析)")
    p.add_argument("--user-field", default="username", help="API 用户名字段")
    p.add_argument("--pass-field", default="password", help="API 密码字段")
    p.set_defaults(func=dispatchers["weakpass"])

    p = sub.add_parser("batch-recon", help="批量资产发现(端口+Web指纹+高价值排序)")
    p.add_argument("hosts_file", help="IP/域名列表文件(每行一个)")
    p.add_argument("--ports", default="", help="端口列表(逗号分隔)")
    p.add_argument("--threads", type=int, default=100)
    p.add_argument("--unauth", action="store_true", help="对发现的数据库/中间件端口联动未授权检测")
    p.set_defaults(func=cmd_batch_recon)

    p = sub.add_parser("intranet", help="内网测绘(网段/主机发现→端口→服务指纹→Web探测, 内网测试用)")
    p.add_argument(
        "targets",
        nargs="*",
        default=[],
        help="目标: IP / CIDR / IP范围(192.168.1.1-20) / 主机名, 可多个; 缺省用本机网段",
    )
    p.add_argument("--targets-file", default="", help="目标列表文件(每行一个 IP/CIDR/范围/主机名)")
    p.add_argument(
        "--ports", default="", help="自定义端口: 22,80,445 或 8000-8100 (优先于 --preset)"
    )
    p.add_argument(
        "--preset",
        default="common",
        choices=["common", "top", "web", "db", "ad"],
        help="端口预设: common/top/web/db/ad",
    )
    p.add_argument("--no-discovery", action="store_true", help="跳过存活探测, 直接扫所有目标")
    p.add_argument("--no-icmp", action="store_true", help="存活探测时跳过 ICMP ping")
    p.add_argument("--no-tcp-discovery", action="store_true", help="存活探测时跳过 TCP 探测")
    p.add_argument("--no-arp", action="store_true", help="跳过 ARP 表辅助发现")
    p.add_argument("--no-banner", action="store_true", help="跳过服务指纹/banner 抓取")
    p.add_argument("--no-web", action="store_true", help="跳过 Web 探测")
    p.add_argument(
        "--follow",
        action="store_true",
        help="对发现的未授权候选服务自动运行 unauth 只读二次验证",
    )
    p.add_argument("--threads", type=int, default=200, help="并发线程数")
    p.add_argument("--connect-timeout", type=float, default=1.0, help="端口连接/指纹超时秒数")
    p.add_argument("--web-timeout", type=float, default=3.0, help="Web 探测超时秒数")
    p.add_argument("--max-hosts", type=int, default=1024, help="展开后最大主机数上限")
    p.set_defaults(func=cmd_intranet)

    # ---- kali sub-command ----
    pk = sub.add_parser("kali", help="Kali Linux 工具调用 (需配置 --kali-host/--kali-local)")
    ksub = pk.add_subparsers(dest="kali_command", required=True)

    pke = ksub.add_parser("exec", help="在 Kali 上执行任意命令")
    pke.add_argument("cmd", help="要执行的命令")
    pke.add_argument("--kali-timeout", type=int, default=120)
    pke.set_defaults(func=cmd_kali)

    ksub.add_parser("connect", help="测试 Kali 连接并检测工具").set_defaults(
        func=cmd_kali, kali_command="connect"
    )
    ksub.add_parser("list-tools", help="列出 Kali 上可用的工具").set_defaults(
        func=cmd_kali, kali_command="list-tools"
    )

    pks = ksub.add_parser("sqlmap", help="sqlmap SQL 注入检测与利用")
    pks.add_argument("url")
    pks.add_argument("--param", default="id")
    pks.add_argument("--dbms", default="")
    pks.add_argument("--dump", action="store_true")
    pks.set_defaults(func=cmd_kali, kali_command="sqlmap")

    pkn = ksub.add_parser("nmap", help="nmap 端口扫描")
    pkn.add_argument("target")
    pkn.add_argument("--ports", default="")
    pkn.add_argument("--full", action="store_true", help="全面扫描 (-sV -sC)")
    pkn.set_defaults(func=cmd_kali, kali_command="nmap")

    pkf = ksub.add_parser("ffuf", help="ffuf 目录/文件枚举")
    pkf.add_argument("url")
    pkf.add_argument("--wordlist", default="")
    pkf.add_argument("--extensions", default="")
    pkf.add_argument("--threads", type=int, default=50)
    pkf.set_defaults(func=cmd_kali, kali_command="ffuf")

    pkg = ksub.add_parser("gobuster", help="gobuster 目录爆破")
    pkg.add_argument("url")
    pkg.add_argument("--wordlist", default="")
    pkg.add_argument("--extensions", default="php,txt,zip,bak,html")
    pkg.add_argument("--threads", type=int, default=30)
    pkg.set_defaults(func=cmd_kali, kali_command="gobuster")

    pknuc = ksub.add_parser("nuclei", help="nuclei 漏洞模板扫描")
    pknuc.add_argument("url")
    pknuc.add_argument("--severity", default="medium,high,critical")
    pknuc.set_defaults(func=cmd_kali, kali_command="nuclei")

    pknik = ksub.add_parser("nikto", help="nikto Web 服务器扫描")
    pknik.add_argument("url")
    pknik.add_argument("--max-time", type=int, default=60)
    pknik.set_defaults(func=cmd_kali, kali_command="nikto")

    pkh = ksub.add_parser("hydra", help="hydra 暴力破解")
    pkh.add_argument("target")
    pkh.add_argument("--service", default="ssh")
    pkh.add_argument("--user", default="")
    pkh.add_argument("--threads", type=int, default=4)
    pkh.add_argument("--port", type=int, default=0)
    pkh.set_defaults(func=cmd_kali, kali_command="hydra")

    pkw = ksub.add_parser("whatweb", help="whatweb 指纹识别")
    pkw.add_argument("target")
    pkw.set_defaults(func=cmd_kali, kali_command="whatweb")

    pkwp = ksub.add_parser("wpscan", help="wpscan WordPress 漏洞扫描")
    pkwp.add_argument("url")
    pkwp.add_argument("--enumerate", action="store_true", default=True)
    pkwp.set_defaults(func=cmd_kali, kali_command="wpscan")

    pkmsf = ksub.add_parser("msfconsole", help="metasploit 漏洞利用")
    pkmsf.add_argument("target")
    pkmsf.add_argument("--module", default="", help="MSF 模块路径")
    pkmsf.add_argument("--rport", type=int, default=80)
    pkmsf.add_argument("--ssl", action="store_true")
    pkmsf.add_argument("--payload", default="")
    pkmsf.add_argument("--lhost", default="")
    pkmsf.add_argument("--lport", type=int, default=4444)
    pkmsf.set_defaults(func=cmd_kali, kali_command="msfconsole")

    pkauto = ksub.add_parser("autoexploit", help="根据漏洞类型自动选择 Kali 工具利用")
    pkauto.add_argument("url")
    pkauto.add_argument(
        "vuln_type", choices=["sqli", "cmdi", "xss", "lfi", "ssrf", "http", "service", "wordpress"]
    )
    pkauto.add_argument("--param", default="")
    pkauto.add_argument("--dbms", default="")
    pkauto.add_argument("--service", default="")
    pkauto.add_argument("--user", default="")
    pkauto.set_defaults(func=cmd_kali, kali_command="autoexploit")

    # 全局参数在子命令后也能用 (argparse 默认只认子命令前的全局参数)。
    # default=SUPPRESS: 子命令未显式传参时不覆盖父解析器已设置的全局值。
    for _sp in sub.choices.values():
        for _args, _kw in _GLOBAL_ARG_SPECS:
            _kw = dict(_kw, default=argparse.SUPPRESS)
            try:
                _sp.add_argument(*_args, **_kw)
            except argparse.ArgumentError:
                pass  # 子命令已定义同名参数(如 quickscan --timeout)，保留其本地定义

    return parser


def _validate_target(target: str, name: str = "target") -> None:
    """接受完整 URL 或裸主机名/IP，兼容 portscan/recon 的两种写法。"""
    if "://" in target:
        _validate_url(target, name)
        return
    parsed = _urlparse.urlparse("//" + target)
    if not target or not parsed.hostname or any(ch.isspace() for ch in target):
        raise ValueError("Invalid %s (expected URL, hostname or IP): %s" % (name, target))


def validate_args(args) -> None:
    """Validate parsed args: URLs, ports, wordlists; initialize Kali."""
    from tools.kali_executor import init_kali, init_kali_local
    from tools.kali_executor import is_available as kali_avail

    url_cmds = {
        "dirfuzz",
        "fuzz",
        "fuzz-engine",
        "sqlcheck",
        "xsscheck",
        "cmdi",
        "ssti",
        "ssrf",
        "nosqli",
        "lfi",
        "sqli-blind",
        "sqli-oob",
        "auth-bypass",
        "jwt",
        "graphql",
        "deser",
        "proto-pollution",
        "cors",
        "xss-validate",
        "waf",
        "waf-heavy",
        "poja",
        "bizlogic",
        "chain",
        "sqli-weaponize",
        "sqli-second-order",
        "jwt-exploit",
        "ssrf-pwn",
        "ssrf-lateral",
        "deser-weaponize",
        "xxe",
        "graphql-abuse",
        "jwt-attack",
        "verify",
        "smuggler",
        "webshell",
        "csrf",
        "leak-scan",
        "race",
        "race-profile",
        "workflow-trace",
        "deviation",
        "constraint",
        "bizlogic-v2",
        "xss-verify",
        "auth-default-creds",
        "auth-cookie-tamper",
        "auth-header-injection",
        "auth-method-bypass",
        "auth-mass-assignment",
        "chain-sqli-lfi",
        "chain-sqli-auth",
        "chain-ssrf-lfi",
        "smuggle",
    }
    if args.command in url_cmds:
        u = getattr(args, "url", "") or ""
        if u:
            try:
                _validate_url(u)
            except ValueError as e:
                raise InvalidArgumentError(str(e)) from e
    target_cmds = (
        "portscan",
        "param-mine",
        "crawl",
        "deepscan",
        "autohunt",
        "auto",
        "recon",
        "quickscan",
    )
    if args.command in target_cmds:
        t = getattr(args, "target", "") or ""
        try:
            _validate_target(t, "target")
        except ValueError as e:
            raise InvalidArgumentError(str(e)) from e
    if args.command == "portscan" and args.ports:
        for p in args.ports.split(","):
            p = p.strip()
            if not p.isdigit() or not (1 <= int(p) <= 65535):
                raise InvalidArgumentError("Invalid port number: %s" % p)
    if args.command == "dirfuzz" and args.wordlist and not os.path.isfile(args.wordlist):
        raise InvalidArgumentError("Wordlist file not found: %s" % args.wordlist)
    if args.command == "intranet":
        from tools.intranet import expand_ports, validate_target_specs

        tokens = list(getattr(args, "targets", []) or [])
        targets_file = getattr(args, "targets_file", "") or ""
        if targets_file:
            if not os.path.isfile(targets_file):
                raise InvalidArgumentError("Targets file not found: %s" % targets_file)
            try:
                with open(targets_file, encoding="utf-8") as handle:
                    for line in handle:
                        line = line.split("#", 1)[0].strip()
                        if line:
                            tokens.append(line)
            except OSError as e:
                raise InvalidArgumentError("Cannot read targets file: %s" % e) from e
        try:
            validate_target_specs(tokens, max_hosts=getattr(args, "max_hosts", 1024))
            expand_ports(getattr(args, "ports", ""), getattr(args, "preset", "common"))
        except ValueError as e:
            raise InvalidArgumentError(str(e)) from e

    if args.kali_local:
        init_kali_local()
        logger.info("Kali initialized in local mode")
    elif args.kali_host:
        init_kali(
            host=args.kali_host,
            port=args.kali_port,
            user=args.kali_user,
            password=args.kali_pass,
            key_file=args.kali_key,
        )
        if kali_avail():
            logger.info("Kali connected: %s@%s:%d", args.kali_user, args.kali_host, args.kali_port)
        else:
            logger.warning("Kali connection failed, check credentials")
