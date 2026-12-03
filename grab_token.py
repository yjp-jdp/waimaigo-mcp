# -*- coding: utf-8 -*-
"""抓 token 的 mitmproxy 插件 —— 打开小程序，token 自动落到 ~/.waimaigo/token.json

用法（在本目录下）：
    mitmdump -s grab_token.py --listen-port 8080

然后把电脑/手机的代理指到 127.0.0.1:8080（手机要先装并信任 mitmproxy 的 CA），
在微信里把「校园外卖购」小程序重新打开、随便点一下首页。
看到控制台打印「✅ 抓到 token」就成功了，Ctrl+C 退出。

只认 *.shengzekeji.cn 的请求，别的流量只记一行、不落库。
"""
from __future__ import annotations

import base64
import json
import os
import re
import time
from pathlib import Path

from mitmproxy import http

HOME = Path(os.environ.get("WAIMAIGO_HOME", str(Path.home() / ".waimaigo")))
TOKEN_FILE = HOME / "token.json"
CAPTURE_LOG = HOME / "capture.log"
HOST_KEY = "shengzekeji"

JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")

# 已经写好过就不重复刷屏
_done = False


def _claims(token: str) -> dict:
    try:
        body = token.split(".")[1]
        body += "=" * (-len(body) % 4)
        return json.loads(base64.urlsafe_b64decode(body))
    except Exception:
        return {}


def _save(token: str) -> bool:
    global _done
    claims = _claims(token)
    if claims.get("iss") != "waimaigo":
        return False
    if int(claims.get("exp") or 0) < time.time():
        print("⚠️  抓到的是过期 token，忽略", flush=True)
        return False
    HOME.mkdir(parents=True, exist_ok=True)
    TOKEN_FILE.write_text(
        json.dumps({"token": token, "saved_at": int(time.time())}, ensure_ascii=False),
        "utf-8",
    )
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except Exception:
        pass
    if not _done:
        _done = True
        exp = time.strftime("%Y-%m-%d %H:%M", time.localtime(int(claims.get("exp") or 0)))
        print("=" * 60, flush=True)
        print("✅ 抓到 token，已写入 " + str(TOKEN_FILE), flush=True)
        print("   用户 user_id = %s，有效期到 %s" % (claims.get("user_id"), exp), flush=True)
        print("   现在可以 Ctrl+C 退出，回去让 agent 调 login_status 就能用了", flush=True)
        print("=" * 60, flush=True)
    return True


def request(flow: http.HTTPFlow) -> None:
    try:
        if HOST_KEY not in flow.request.pretty_host:
            return
        auth = flow.request.headers.get("Authorization", "") or ""
        hit = JWT.search(auth)
        if hit:
            _save(hit.group(0))
        # 其它文本里也可能带 token（比如 query 或 body）
        for blob in (flow.request.pretty_url, flow.request.get_text(strict=False) or ""):
            hit = JWT.search(blob or "")
            if hit:
                _save(hit.group(0))
    except Exception as e:  # 抓包插件绝不能因为异常把流量搞挂
        print("ERR request: %r" % (e,), flush=True)


def response(flow: http.HTTPFlow) -> None:
    try:
        if HOST_KEY not in flow.request.pretty_host:
            return
        HOME.mkdir(parents=True, exist_ok=True)
        with CAPTURE_LOG.open("a", encoding="utf-8") as f:
            f.write("%s %s %s\n" % (flow.request.method, flow.response.status_code,
                                    flow.request.pretty_url))
        # 登录接口的返回里也有 token
        text = flow.response.get_text(strict=False) or ""
        hit = JWT.search(text)
        if hit:
            _save(hit.group(0))
    except Exception as e:
        print("ERR response: %r" % (e,), flush=True)
