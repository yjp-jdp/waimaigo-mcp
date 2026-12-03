# -*- coding: utf-8 -*-
"""校园外卖购 (waimaigo) MCP Server

把逆向出来的接口包成 MCP 工具，覆盖完整链路：
  登录态 → 选食堂 → 选店 → 看菜单 → 报价 → 下单 → 查单 → 支付/取消

运行（stdio）：
  mcp-venv/Scripts/python.exe waimaigo_mcp/server.py
"""
from __future__ import annotations

import base64
import json
import os
import random
import re
import ssl
import string
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from gmssl import sm2
from mcp.server.fastmcp import FastMCP

BASE = "https://waimaigo.shengzekeji.cn"
REFERER = "https://servicewechat.com/wxc160ec9bc06331c6/272/page-frame.html"

SM2_PUB = (
    "048a2b3755d46daffbac3e0d8c91b6f66eb2ebe40d0c9bee87906d2e7d0066e54bc386953f9cfd86ced40253cde7343"
    "0090063dd88980d1a4758d9b921e7c7506c"
)

DEFAULT_REGION = "98"  # 三水校区

CANTEENS = {
    "第一食堂": "29", "一饭": "29",
    "第二食堂": "21", "二饭": "21",
    "第三食堂": "23", "三饭": "23",
    "第四食堂": "30", "四饭": "30",
    "正德广场": "32",
    "沁湖轩农庄": "31",
    "公寓": "41", "生活专区": "41",
}

HOME = Path(os.environ.get("WAIMAIGO_HOME", str(Path.home() / ".waimaigo")))
TOKEN_FILE = HOME / "token.json"


def _load_sm2_private_key() -> str:
    """从环境变量或本地文件读取 SM2 私钥。

    本仓库**不包含任何服务端密钥**。要用签名/加密接口，请自行提供：
      1) 环境变量 WAIMAIGO_SM2_KEY=<hex>
      2) 文件 ~/.waimaigo/sm2.txt（整文件就是 hex 串）
      3) 文件 ~/.waimaigo/sm2.json 里的 {"privateKey": "<hex>"}
    是否拥有合法使用权、以及使用后果，由使用者自行判断和承担。
    """
    key = (os.environ.get("WAIMAIGO_SM2_KEY") or "").strip()
    if key:
        return key
    for name in ("sm2.txt", "sm2.key"):
        p = HOME / name
        if p.exists():
            return p.read_text(encoding="utf-8").strip()
    p = HOME / "sm2.json"
    if p.exists():
        try:
            return str(json.loads(p.read_text(encoding="utf-8")).get("privateKey", "")).strip()
        except Exception:
            return ""
    return ""


SM2_PRIV = _load_sm2_private_key()


def _require_sm2():
    if not SM2_PRIV:
        raise RuntimeError(
            "缺少 SM2 私钥：本仓库不包含任何服务端密钥。\n"
            "请通过环境变量 WAIMAIGO_SM2_KEY，或文件 ~/.waimaigo/sm2.txt 提供你自己的密钥。"
        )

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE

mcp = FastMCP("waimaigo")


# ---------------------------------------------------------------- 登录态

def _decode_jwt(token: str) -> dict:
    """不验签，只读载荷（user_id / exp）。"""
    try:
        body = token.split(".")[1]
        body += "=" * (-len(body) % 4)
        return json.loads(base64.urlsafe_b64decode(body))
    except Exception:
        return {}


def _load_token() -> str:
    env = os.environ.get("WAIMAIGO_TOKEN", "").strip()
    if env:
        return env
    if TOKEN_FILE.exists():
        try:
            return json.loads(TOKEN_FILE.read_text("utf-8")).get("token", "")
        except Exception:
            return ""
    return ""


TOKEN = _load_token()


def _save_token(token: str) -> None:
    global TOKEN
    TOKEN = token.strip()
    HOME.mkdir(parents=True, exist_ok=True)
    TOKEN_FILE.write_text(
        json.dumps({"token": TOKEN, "saved_at": int(time.time())}, ensure_ascii=False),
        "utf-8",
    )
    try:
        os.chmod(TOKEN_FILE, 0o600)
    except Exception:
        pass


# ---------------------------------------------------------------- SM2

def _sm2_decrypt(hexstr: str) -> str:
    _require_sm2()
    c = sm2.CryptSM2(public_key=SM2_PUB[2:], private_key=SM2_PRIV, mode=1)
    return c.decrypt(bytes.fromhex(hexstr)).decode("utf-8")


def _sm2_encrypt(text: str) -> str:
    _require_sm2()
    c = sm2.CryptSM2(public_key=SM2_PUB[2:], private_key=SM2_PRIV, mode=1)
    h = c.encrypt(text.encode("utf-8")).hex()
    for cand in ((h[2:] if h.startswith("04") else h), h):
        try:
            if _sm2_decrypt(cand) == text:
                return cand
        except Exception:
            pass
    return h


# ---------------------------------------------------------------- HTTP

def _norm(v: Any) -> Any:
    if isinstance(v, bool):
        return "1" if v else "2"
    if isinstance(v, (int, float)):
        return str(int(v)) if float(v).is_integer() else repr(v)
    if v is None:
        return ""
    if isinstance(v, list):
        return [_norm(x) for x in v]
    if isinstance(v, dict):
        return {k: _norm(v[k]) for k in sorted(v.keys())}
    return v


def _signed(params: dict) -> dict:
    """补 api_norce_str / api_timestamp（服务端未强制 api_sign）。"""
    p = dict(params)
    p["api_norce_str"] = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(32))
    p["api_timestamp"] = str(int(time.time()))
    return _norm(p)


def _call(method: str, path: str, params: dict | None = None, timeout: int = 25) -> dict:
    if not TOKEN:
        raise RuntimeError("还没登录：没有 token。先调用 login_use_token 写入一个 JWT。")
    url = BASE + path
    body = None
    if method.upper() == "GET" and params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    elif params is not None:
        body = json.dumps(params, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, method=method.upper())
    req.add_header("Authorization", TOKEN)
    req.add_header("Content-Type", "application/json")
    req.add_header("Referer", REFERER)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_SSL) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "ignore")[:400]
        if e.code in (401, 403):
            raise RuntimeError(f"登录态失效（HTTP {e.code}），请更新 token：{detail}") from None
        raise RuntimeError(f"HTTP {e.code}: {detail}") from None


def _call_sm(path: str, params: dict | None = None) -> dict:
    """SM2 加密通道（getMemberInfo / getAddressList 等）。"""
    payload = {"encrypt_data": _sm2_encrypt(json.dumps(_signed(params or {}), separators=(",", ":"), ensure_ascii=False))}
    r = _call("POST", path, payload)
    if isinstance(r, dict) and "encrypt_data" in r:
        return json.loads(_sm2_decrypt(r["encrypt_data"]))
    return r


def _data(r: dict) -> Any:
    if isinstance(r, dict) and r.get("code") not in (10000, "10000", None):
        raise RuntimeError(f"接口返回错误 {r.get('code')}: {r.get('msg')}")
    return r.get("data") if isinstance(r, dict) else r


# ---------------------------------------------------------------- 内部查询

def _goods_index(business_id: str, region: str = DEFAULT_REGION):
    d = _data(_call("GET", "/index/getGoodsList", {"business_id": str(business_id), "two_region_id": region})) or {}
    idx = {}
    for g in d.get("goods") or []:
        for s in g.get("g_specifications") or []:
            idx[(int(g["g_id"]), int(s["gs_id"]))] = (g, s)
    return d, idx


def _canteen_id(name_or_id: str) -> str:
    s = str(name_or_id).strip()
    if s.isdigit():
        return s
    return CANTEENS.get(s, s)


def _find_order_id(d: Any) -> Any:
    """createOrder 的返回层级不定（有时多包一层 order），递归找 o_id。"""
    if isinstance(d, dict):
        for k in ("o_id", "order_id", "o_order_sn"):
            if d.get(k):
                return d[k]
        for v in d.values():
            found = _find_order_id(v)
            if found:
                return found
    elif isinstance(d, list):
        for v in d:
            found = _find_order_id(v)
            if found:
                return found
    return None


def _build_goods(business_id: str, items: list[dict], region: str = DEFAULT_REGION) -> tuple[list[dict], float]:
    _, idx = _goods_index(business_id, region)
    out, sub = [], 0.0
    for it in items:
        key = (int(it["g_id"]), int(it["gs_id"]))
        if key not in idx:
            raise RuntimeError(f"商品不存在或不属于这家店：g_id={key[0]} gs_id={key[1]}")
        g, s = idx[key]
        qty = int(it.get("number", 1))
        price = float(s.get("g_price") or 0)
        sub += price * qty
        out.append({
            "g_id": int(g["g_id"]),
            "g_canhe": g.get("g_canhe") or 0,
            "g_name": g.get("g_name") or "",
            "g_price": price,
            "gs_id": int(s["gs_id"]),
            "g_attr_list": [],
            "number": qty,
            "is_seckill": 0,
            "is_one_yuan_seckill": 0,
            "is_goods_discount": 0,
        })
    return out, sub


# ================================================================ 工具

@mcp.tool()
def login_status() -> dict:
    """查看当前登录态：token 是否还在有效期内、对应哪个用户、余额多少。

    返回字段：valid(token 能否用)、user_id、mobile、balance、expires_at、expires_in_days。
    """
    if not TOKEN:
        return {"valid": False, "reason": "没有 token，先调用 login_use_token"}
    claims = _decode_jwt(TOKEN)
    exp = int(claims.get("exp") or 0)
    info: dict = {"valid": True, "user_id": claims.get("user_id"), "client_type": claims.get("client_type")}
    if exp:
        info["expires_at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(exp))
        info["expires_in_days"] = round((exp - time.time()) / 86400, 1)
        if exp < time.time():
            info["valid"] = False
            info["reason"] = "token 已过期，需要重新抓一个"
            return info
    try:
        d = _data(_call_sm("/index/getMemberInfo", {}))
        info.update({
            "mobile": d.get("m_phone") or d.get("member_phone"),
            "balance": d.get("m_balance"),
            "grade": d.get("g_name"),
            "has_payment_password": bool(d.get("is_set_payment_password")),
        })
    except Exception as e:
        info["valid"] = False
        info["reason"] = str(e)
    return info


@mcp.tool()
def login_use_token(token: str) -> dict:
    """写入一个微信小程序 JWT 作为登录凭证（会存到 ~/.waimaigo/token.json 并立即校验）。

    token 从小程序请求头 Authorization 里取（或抓包 / 开发者工具 Network）。
    写入后立刻验证，返回校验结果。
    """
    _save_token(token)
    return login_status()


@mcp.tool()
def login_by_oauth2_code(code: str, unionid: str = "") -> dict:
    """用小程序 wx.login 拿到的 code 换 token（需要真机/开发者工具里现取的 code）。

    正常外部脚本拿不到 code，这个工具是给「能拿到 code」的场景兜底用的。
    """
    r = _call_sm("/index/getTokenByOauth2Code", {
        "code": code, "referrer_id": "", "from": "WECHAT_MINI", "unionid": unionid,
    })
    d = _data(r) or {}
    tok = d.get("token")
    if not tok:
        raise RuntimeError(f"没换到 token：{json.dumps(d, ensure_ascii=False)[:300]}")
    _save_token(tok)
    return login_status()



_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
HERE = Path(__file__).resolve().parent


@mcp.tool()
def login_guide() -> dict:
    """【先调这个】要不要登录、怎么拿到 token、拿到之后怎么用 —— 一次说清。

    返回 step：ready（已登录可用）/ need_token（还没登录，按 next_steps 做）。
    """
    st = login_status()
    if st.get("valid"):
        return {
            "step": "ready",
            "status": st,
            "next": "已经登录，直接 list_canteens / list_stores / get_menu / quote / create_order。",
        }
    grab = str(HERE / "grab_token.py")
    return {
        "step": "need_token",
        "status": st,
        "why": "这个小程序只有一种登录方式（微信 wx.login 的 code 换 token），外部拿不到 code，"
               "所以只能把小程序已经拿到的那串 token（JWT）取出来复用。",
        "next_steps": [
            {
                "route": "A. 一键抓包（推荐，电脑微信里点一下就行）",
                "steps": [
                    "1) 装抓包工具：pip install mitmproxy",
                    "2) 一条命令起抓包：mitmdump -s " + grab + " --listen-port 8080",
                    "3) 把系统代理指向 127.0.0.1:8080（或手机 WiFi 代理指向电脑 IP:8080，并安装信任 mitmproxy 的证书）",
                    "4) 在微信里打开「校园外卖购」小程序，随便点一下首页",
                    "5) 看到「✅ 抓到 token」就成功了，token 已自动写到 ~/.waimaigo/token.json",
                ],
            },
            {
                "route": "B. 已经抓过包 / 有现成文本（HAR、日志、curl、浏览器 Network 复制）",
                "steps": ["把那一坨文本整段传给 login_import_text(text=...)，会自动把 JWT 挑出来并写进去"],
            },
            {
                "route": "C. 直接把 token 抄下来",
                "steps": [
                    "拿到 Authorization 头里 eyJ 开头的长串，传给 login_use_token(token=...)",
                ],
            },
        ],
        "note": "token 有效期约 13 天（当前这类是到 2026-11-10 前后），过期后重抓一次即可。"
                "存的位置：" + str(TOKEN_FILE),
    }


@mcp.tool()
def login_import_text(text: str) -> dict:
    """从一坨文本里自动挑出 token 并写入 —— HAR、抓包日志、curl、浏览器 Network 复制都行。

    只要文本里含一个有效的 waimaigo JWT（iss=waimaigo、未过期）就能认出来。
    """
    cands = []
    for m in _JWT_RE.finditer(text or ""):
        tok = m.group(0)
        claims = _decode_jwt(tok)
        if claims.get("iss") != "waimaigo":
            continue
        if int(claims.get("exp") or 0) < time.time():
            cands.append({"token": tok[:24] + "...", "status": "expired"})
            continue
        _save_token(tok)
        return {"step": "ready", "status": login_status()}
    if cands:
        return {"step": "failed", "reason": "找到 waimaigo 的 token 但都过期了，请重新抓一次", "found": cands}
    return {
        "step": "failed",
        "reason": "这段文本里没找到有效的 waimaigo token（要 eyJ 开头、iss=waimaigo、未过期）",
        "hint": "先调 login_guide 看抓包步骤，或直接 login_use_token 贴 token",
    }


@mcp.tool()
def list_canteens(two_region_id: str = DEFAULT_REGION) -> dict:
    """列出校区里的食堂（第三食堂 = 三饭）。用于把「三饭」映射成 canteen_id。"""
    cats = _data(_call("GET", "/index/getBusinessCategoryList",
                       {"two_region_id": str(two_region_id), "canteen_id": "0"})) or []
    seen: dict[str, str] = {}
    for c in cats:
        rows = _data(_call("GET", "/index/getCanteenList",
                           {"two_region_id": str(two_region_id),
                            "business_category_id": str(c.get("id"))})) or []
        for ct in rows:
            seen[str(ct.get("ct_id"))] = ct.get("ct_name")
    return {
        "canteens": [{"canteen_id": k, "name": v} for k, v in sorted(seen.items(), key=lambda x: x[1] or "")],
        "alias": CANTEENS,
    }


@mcp.tool()
def list_stores(canteen: str = "三饭", keyword: str = "", two_region_id: str = DEFAULT_REGION) -> dict:
    """列出某食堂（或整个校区）的店铺，可按关键字过滤。

    canteen：食堂名（三饭/第三食堂/一饭…）或直接给 canteen_id；
             填 "all" 表示整个校区不分食堂。
    每个店带：business_id、名字、评分、月售、是否营业中。
    """
    cid = _canteen_id(canteen)
    if cid.lower() == "all":
        rows = _data(_call("POST", "/index/getBusinessList",
                           {"two_region_id": str(two_region_id), "page": "1", "list_rows": "200"})) or []
    else:
        rows = _data(_call("POST", "/index/getBusinessList",
                           {"canteen_id": cid, "two_region_id": str(two_region_id),
                            "page": "1", "list_rows": "100"})) or []
    kw = (keyword or "").strip()
    out = []
    for s in rows:
        name = str(s.get("b_business_name") or "")
        if kw and kw not in name:
            continue
        out.append({
            "business_id": s.get("b_id"),
            "name": name,
            "score": s.get("avg_score"),
            "month_sale": s.get("month_sale_num"),
            "open": str(s.get("b_rest")) == "1",
            "min_price": s.get("b_minprice"),
            "delivery_fee": s.get("b_distribution"),
        })
    return {"canteen_id": cid, "count": len(out), "stores": out}


@mcp.tool()
def get_menu(business_id: str, keyword: str = "", two_region_id: str = DEFAULT_REGION) -> dict:
    """看某家店的菜单：分类 → 商品 → 规格(gs_id)与单价。

    下单要用的就是 g_id + gs_id 这一对。
    """
    d, _ = _goods_index(business_id, two_region_id)
    kw = (keyword or "").strip()
    menus = []
    for c in d.get("goods_class") or []:
        items = []
        for g in d.get("goods") or []:
            if g.get("gc_id") != c.get("gc_id"):
                continue
            if kw and kw not in str(g.get("g_name") or ""):
                continue
            items.append({
                "g_id": g.get("g_id"),
                "name": g.get("g_name"),
                "specs": [{"gs_id": s.get("gs_id"), "spec": s.get("g_content"),
                           "price": float(s.get("g_price") or 0)}
                          for s in (g.get("g_specifications") or [])],
            })
        if items:
            menus.append({"category": c.get("gc_name"), "goods": items})
    return {"business_id": business_id, "menus": menus}


@mcp.tool()
def list_addresses() -> dict:
    """列出收货地址（a_id 下单时要用）。"""
    rows = _data(_call_sm("/index/getAddressList", {"type": 1})) or []
    out = [{
        "a_id": a.get("a_id"),
        "contact": a.get("a_receiver"),
        "phone": a.get("a_phone"),
        "address": " ".join(str(x) for x in [a.get("three_region_name"), a.get("a_details")] if x),
        "is_default": a.get("a_is_default"),
    } for a in rows]
    return {"count": len(out), "addresses": out}


@mcp.tool()
def quote(business_id: str, items: list[dict], address_id: str = "", two_region_id: str = DEFAULT_REGION) -> dict:
    """精确报价（不产生订单）。

    items 形如 [{"g_id": 388412, "gs_id": 590790, "number": 1}]。
    返回：商品小计、餐盒费、商家配送费、平台配送费、合计、是否够起送价。
    """
    gs, sub = _build_goods(business_id, items, two_region_id)
    info = _data(_call("POST", "/index/getBusinessInfo", {"business_id": str(business_id)})) or {}
    qty = sum(g["number"] for g in gs)
    box = float(info.get("b_lunchbox") or 0) * qty
    mfee = float(info.get("b_distribution") or 0)
    pfee = 0.0
    if address_id:
        try:
            f = _data(_call("POST", "/index/calculateOrderDistributionFeeByUser", {
                "address_id": str(address_id), "business_id": str(business_id),
                "order_amount": "%.2f" % sub, "user_select_delivery_destination": "",
            })) or {}
            pfee = float(f.get("platform_distribution_fee_by_user") or 0)
        except Exception:
            pfee = 0.0
    min_price = float(info.get("b_minprice") or 0)
    total = round(sub + box + mfee + pfee, 2)
    return {
        "store": info.get("b_business_name"),
        "open": str(info.get("b_rest")) == "1",
        "goods": [{"name": g["g_name"], "gs_id": g["gs_id"], "number": g["number"],
                   "price": g["g_price"], "subtotal": round(g["g_price"] * g["number"], 2)} for g in gs],
        "goods_subtotal": round(sub, 2),
        "lunchbox_fee": round(box, 2),
        "delivery_fee_merchant": round(mfee, 2),
        "delivery_fee_platform": round(pfee, 2),
        "total": total,
        "min_price": min_price,
        "meets_min_price": sub >= min_price,
    }


@mcp.tool()
def create_order(business_id: str, items: list[dict], address_id: str = "", remark: str = "",
                 phone: str = "", two_region_id: str = DEFAULT_REGION, confirm: bool = False) -> dict:
    """下单。默认 confirm=False 只干跑（算钱 + 回显请求体，不产生订单）。

    confirm=True 才真的提交，会生成真实订单并返回 order_id。
    下单前建议先 quote 一次核对；authorization 用当前登录 token。
    """
    gs, sub = _build_goods(business_id, items, two_region_id)
    if not address_id:
        addrs = _data(_call_sm("/index/getAddressList", {"type": 1})) or []
        if not addrs:
            raise RuntimeError("没有收货地址，先用 list_addresses 看，或在小程序里加一个")
        address_id = str(addrs[0].get("a_id"))
    body = {
        "address_id": str(address_id),
        "goods": json.dumps(gs, ensure_ascii=False, separators=(",", ":")),
        "remark": remark,
        "want_delivery_time": "",
        "want_delivery_time_is_booking": 2,
        "user_discount_coupon_id": "",
        "use_balance": "",
        "delivery_type": 0,
        "user_select_delivery_destination": "",
        "phone": phone,
        "use_new_customer_discount": "2",
        "remark_image": "",
    }
    preview = {"dry_run": True, "goods_subtotal": round(sub, 2), "address_id": str(address_id),
               "goods": [{k: g[k] for k in ("g_id", "gs_id", "g_name", "g_price", "number")} for g in gs]}
    if not confirm:
        preview["request_body"] = body
        preview["hint"] = "确认无误后带 confirm=True 再调一次才会真正下单"
        return preview
    r = _call("POST", "/index/createOrder", body)
    d = _data(r)
    preview.pop("request_body", None)
    preview["dry_run"] = False
    preview["order"] = d
    preview["order_id"] = _find_order_id(d)
    return preview


@mcp.tool()
def list_orders(page: int = 1, rows: int = 10, status: str = "") -> dict:
    """查我的订单列表（新的在前）。status 可留空表示全部。"""
    params: dict = {"page": str(page), "list_rows": str(rows)}
    if status:
        params["o_status"] = str(status)
    d = _data(_call("POST", "/index/getOrderInfoList", _signed(params)))
    rows_out = []
    if isinstance(d, dict):
        raw = d.get("list") or d.get("data") or []
    else:
        raw = d or []
    for o in raw:
        rows_out.append({
            "order_id": o.get("o_id"),
            "store": o.get("b_business_name"),
            "amount": o.get("total_amount"),
            "status": o.get("o_status"),
            "goods": [{"name": g.get("g_name"), "number": g.get("number"),
                       "price": g.get("g_price")} for g in (o.get("o_goods") or [])],
        })
    return {"total": (d or {}).get("total"), "count": len(rows_out), "orders": rows_out}


@mcp.tool()
def get_order(order_id: str) -> dict:
    """看单个订单详情（状态、金额、商品、配送）。"""
    try:
        return {"order": _data(_call("POST", "/index/getOrderInfo", _signed({"o_id": str(order_id)})))}
    except Exception:
        return {"order": _data(_call("POST", "/index/getOrderInfo", _signed({"order_id": str(order_id)})))}


@mcp.tool()
def pay_order(order_id: str) -> dict:
    """发起支付（服务端 doPay）。

    余额支付需要先设支付密码；微信支付需要回小程序里 wx.requestPayment 才能完成。
    这里返回服务端给的支付参数 / 或提示必须在小程序内付款。
    """
    r = _call("POST", "/index/doPay", _signed({"order_id": str(order_id)}))
    d = _data(r)
    if isinstance(d, str):
        try:
            d = json.loads(d)
        except Exception:
            pass
    out: dict = {"order_id": order_id, "pay_params": d}
    if isinstance(d, dict) and d.get("appId"):
        out["ready"] = True
        out["note"] = (
            "已拿到微信 JSAPI 支付参数（appId/timeStamp/nonceStr/package/paySign）。"
            "wx.requestPayment 只能在微信小程序里调用，外部脚本无法完成最后一步；"
            "参数 2 小时内有效，可在小程序订单列表里继续支付。"
        )
    else:
        out["ready"] = False
        out["note"] = "服务端没给微信支付参数，可能是余额支付/需要先设支付密码，看 server_response。"
    return out


@mcp.tool()
def query_pay_status(order_id: str, order_type: str = "0") -> dict:
    """查订单支付状态（order_type=0 普通外卖订单）。"""
    return {"result": _data(_call("GET", "/index/queryPayStatus",
                                  _signed({"order_id": str(order_id), "order_type": str(order_type)})))}


@mcp.tool()
def cancel_order(order_id: str) -> dict:
    """取消订单。"""
    return {"result": _data(_call("POST", "/index/cancelOrder", _signed({"order_id": str(order_id)})))}


if __name__ == "__main__":
    mcp.run()
