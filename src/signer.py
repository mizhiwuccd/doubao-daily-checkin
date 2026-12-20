"""把「裸发签到接口」重写为「复刻豆包活动页的签名请求」。

背景（2026-12 社区实测结论）：
    POST /alice/ug/campaign/landing/checkin 不是普通的 Cookie 鉴权接口。
    官方活动页 https://www.doubao.com/pc/agent-explore 发出的请求会被字节安全 SDK
    (bdms.js 1.0.1.20-alpha.08) 自动追加两个查询参数：msToken 与 a_bogus。
    同一份 Cookie、同样的头与请求体，缺少签名时服务端一律返回
    {"code":710010702,"msg":"系统错误"}（HTTP 200）。带签名则 code=0 / checked_in=true。

本模块做四件事，全部只用标准库：
    1. 按真实活动页的顺序拼出公共查询串（aid=497858、web_id、tea_uuid 等）；
    2. 取 msToken：优先用配置的 DOUBAO_MS_TOKEN，否则先请求活动详情接口，
       从响应头 x-ms-token 拿服务端下发的匿名令牌（104 位够用）；
    3. 取 web_id：优先用配置的 DOUBAO_WEB_ID，否则像页面一样向 mcs 注册，
       再不行由 Cookie 里的 sessionid 确定性派生一个 19 位数字（每账号固定）；
    4. 用 src/abogus.py 对「实际要发出的 query（含 msToken，不含 a_bogus）
       + 实际请求体 + 实际 User-Agent」算 a_bogus，追加到查询串最后。

铁律（社区抓包结论）：
    - 签名输入必须与实际发出的三个字符串逐字一致，任何一处不一致都会验签失败；
    - UA 必须带 SamanthaDoubao/<版本> 与 SamanExplorer；头里要有 agw-js-conv: str；
    - 只发一次、失败不重试：失败的领取尝试可能让账号被短暂锁定（数十分钟到数小时），
      期间连官方客户端点击也会失败；
    - 已签到的账号对任何请求（无签名 / 错签名 / 正确签名）都直接回幂等成功，
      **只有未签到的账号才能真正验证签名是否被认可**。

签名算法版权：src/abogus.py 改编自 Evil0ctal/Douyin_TikTok_Download_API
(Apache-2.0)，由 LAVARONG/DoubaoWork2API 定位到豆包站点标识，详见该文件头部注释。
"""

from __future__ import annotations

import hashlib
import json
import random
import time
import uuid
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit, urlunsplit

from . import http, logger
from .abogus import ABogus, AID as WEB_AID
from .config import Config

GROUP = "pc_incentive_task_mvp_v3"
BASE = "https://www.doubao.com"
ACTIVITY_URL = BASE + "/pc/agent-explore?enter_method=fixed_entry"
DETAIL_URL = BASE + "/alice/ug/campaign/v3/detail/"
MCS_WEBID_URL = "https://mcs.doubao.com/webid"
TEA_APP_ID = 582478

# 网页版自己的版本号（服务端不校验，实测网页用 5.76.40 也能签到成功）
WEB_VERSION = "5.76.40"
PC_VERSION = "2.38.7"
VERSION_CODE = "20800"

# 与 abogus.py 里豆包网页端固定标识一致
SIGNED_UA_DEFAULT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 "
    f"SamanthaDoubao/{PC_VERSION} SamanExplorer"
)

# 活动页 fetch 的浏览器风格头（标准库 urllib 无法复刻 Chromium 的头顺序，只能补齐集合）
BROWSER_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "zh-CN,zh;q=0.9",
    "Accept-Encoding": "gzip, deflate",   # http.py 的 _decode 能处理这两种压缩
    "sec-ch-ua": '"Chromium";v="131", "Not.A/Brand";v="8"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "sec-fetch-mode": "cors",
    "sec-fetch-dest": "empty",
    "priority": "u=1, i",
}


class SignError(Exception):
    """签名请求构造失败（不是签到失败，退出码按配置错误处理）。"""


@dataclass
class SignPlan:
    """一次「已签好名、可以直接发出」的请求。"""
    url: str
    headers: dict = field(default_factory=dict)
    body: str = ""
    query: str = ""            # 不含 a_bogus 的查询串（用于离线核对签名）
    bogus: str = ""
    ms_token: str = ""
    web_id: str = ""
    web_id_source: str = ""
    token_source: str = ""
    detail_ok: bool = False
    already_checked_in: bool = False

    def describe(self) -> dict:
        return {
            "web_id": self.web_id_source,
            "msToken": self.token_source,
            "a_bogus_len": len(self.bogus),
            "query_len": len(self.query),
        }


def enc(value) -> str:
    """与 JS encodeURIComponent 一致；签名输入与实际发送的查询串必须是同一套编码。"""
    return quote(str(value), safe="-_.!~*'()")


def _header(headers: dict, name: str) -> str:
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return str(value)
    return ""


def _set_header(headers: dict, name: str, value: str) -> None:
    for key in list(headers):
        if key.lower() == name.lower():
            del headers[key]
    headers[name] = value


def signed_user_agent(config: Config, headers: dict) -> str:
    """取活动页风格的 UA：配置优先，缺客户端标识就补齐，且必须与签名用的 UA 同一个。"""
    ua = config.signed_ua or _header(headers, "User-Agent") or SIGNED_UA_DEFAULT
    if "SamanthaDoubao" not in ua:
        ua = ua.rstrip() + f" SamanthaDoubao/{PC_VERSION}"
    if "SamanExplorer" not in ua:
        ua = ua.rstrip() + " SamanExplorer"
    return ua


def _session_headers(config: Config, ua: str) -> dict:
    """活动页 fetch 同源请求的头集合。"""
    headers = dict(config.headers)
    _set_header(headers, "User-Agent", ua)
    _set_header(headers, "Content-Type", "application/json")
    _set_header(headers, "agw-js-conv", "str")
    if not _header(headers, "Origin"):
        _set_header(headers, "Origin", BASE)
    if not _header(headers, "Referer"):
        _set_header(headers, "Referer", ACTIVITY_URL)
    _set_header(headers, "sec-fetch-site", "same-origin")
    for key, value in BROWSER_HEADERS.items():
        if not _header(headers, key):
            _set_header(headers, key, value)
    return headers


def _cookie_value(cookie: str, name: str) -> str:
    for pair in cookie.split(";"):
        eq = pair.find("=")
        if eq <= 0:
            continue
        if pair[:eq].strip() == name:
            return pair[eq + 1:].strip()
    return ""


def _derive_web_id(cookie: str) -> str:
    """由 sessionid 确定性派生 19 位数字设备号：同一账号永远同一套，避免「每设备每天一次」配额。"""
    seed = _cookie_value(cookie, "sessionid") or _cookie_value(cookie, "ttwid") or "doubao-anon"
    digits = ""
    counter = 0
    while len(digits) < 19:
        digest = hashlib.sha256(f"dbweb:{seed}:{counter}".encode("utf-8")).digest()
        digits += "".join(str(byte % 10) for byte in digest)
        counter += 1
    return digits[:19]


def resolve_web_id(config: Config, ua: str, headers: dict) -> tuple[str, str]:
    """返回 (web_id, 来源)。三级：配置 > mcs 注册 > Cookie 派生。"""
    if config.web_id:
        return config.web_id, "config"

    body = json.dumps(
        {"app_id": TEA_APP_ID, "url": ACTIVITY_URL, "user_agent": ua,
         "referer": "", "user_unique_id": ""},
        separators=(",", ":"),
    )
    try:
        response = http.request(
            method="POST",
            url=MCS_WEBID_URL,
            headers=dict(headers),
            body=body,
            timeout=config.timeout,
        )
        wid = str((json.loads(response.text) or {}).get("web_id") or "")
        if wid:
            return wid, "mcs"
        logger.warn(f"注册 web_id 未返回有效值（HTTP {response.status}），回退到 Cookie 派生")
    except (ConnectionError, ValueError, TypeError) as exc:
        logger.warn(f"注册 web_id 失败（{exc}），回退到 Cookie 派生")

    return _derive_web_id(config.cookie), "derived"


def probe_already(text: str, plan: SignPlan) -> None:
    """从活动详情响应里只读判断今日是否已签到（该接口不校验签名，可以安全调用）。"""
    try:
        detail = json.loads(text) or {}
        tasks = (detail.get("data") or {}).get("tasks") or []
        for task in tasks:
            if isinstance(task, dict) and task.get("campaign_code") == "daily_signin":
                state = task.get("daily_checkin") or {}
                if isinstance(state, dict) and state.get("checked_in_today") is True:
                    plan.already_checked_in = True
                break
    except (ValueError, TypeError, AttributeError):
        pass


def resolve_ms_token(config: Config, query: str, headers: dict, plan: SignPlan) -> str:
    """返回 msToken（可能为空串，空串时签名里也不带，属于对照路径）。"""
    if config.ms_token:
        plan.token_source = f"config({len(config.ms_token)}位)"
        # 仍做一次只读状态查询，避免已签到的日子重复发领取请求
        try:
            response = http.request(
                method="POST", url=f"{DETAIL_URL}?{query}", headers=headers,
                body=json.dumps({"campaign_group_code": GROUP}, separators=(",", ":")),
                timeout=config.timeout,
            )
            plan.detail_ok = response.ok
            probe_already(response.text, plan)
        except ConnectionError as exc:
            logger.warn(f"活动状态查询失败（{exc}），继续领取流程")
        return config.ms_token

    detail_body = json.dumps({"campaign_group_code": GROUP}, separators=(",", ":"))
    try:
        response = http.request(
            method="POST",
            url=f"{DETAIL_URL}?{query}",
            headers=headers,
            body=detail_body,
            timeout=config.timeout,
        )
        plan.detail_ok = response.ok
        token = _header(response.headers, "x-ms-token")

        # 只读判断今日是否已签到：已签就不再发领取请求（定时兜底不会重复写）
        probe_already(response.text, plan)

        if token:
            plan.token_source = f"x-ms-token({len(token)}位)"
            return token
        logger.warn(f"活动详情未返回 x-ms-token（HTTP {response.status}），本次不带 msToken")
        plan.token_source = "无"
    except ConnectionError as exc:
        logger.warn(f"活动详情请求失败（{exc}），本次不带 msToken")
        plan.token_source = "无"
    return ""


def build_query(config: Config, web_id: str) -> str:
    """复刻真实 Chrome 在活动页点「立即签到」时的查询参数名称与顺序。"""
    params = [
        ("version_code", config.version_code or VERSION_CODE),
        ("language", "zh"),
        ("device_platform", "web"),
        ("doubao_device_platform", "web"),
        ("aid", str(WEB_AID)),
        ("os", ""),
        ("real_aid", str(WEB_AID)),
        ("pkg_type", "release_version"),
        ("device_id", config.device_id or ""),
        ("pc_version", config.pc_version or PC_VERSION),
        ("doubao_pc_version", config.web_version or WEB_VERSION),
        ("web_id", web_id),
        ("tea_uuid", web_id),
        ("region", ""),
        ("sys_region", ""),
        ("samantha_web", "1"),
        ("web_platform", "desktop"),
        ("use-olympus-account", "1"),
        ("web_tab_id", str(uuid.uuid4())),
        ("runtime_version", config.web_version or WEB_VERSION),
        ("runtime", "web"),
    ]
    return "&".join(f"{key}={enc(value)}" for key, value in params)


def build(config: Config) -> SignPlan:
    """构造一次完整的签名签到请求；不发送领取请求本身（由 client.run 发）。"""
    if not config.body:
        raise SignError("DOUBAO_CHECKIN_BODY 不能为空，签名模式需要请求体参与 a_bogus 计算")
    try:
        json.loads(config.body)
    except json.JSONDecodeError as exc:
        raise SignError(f"DOUBAO_CHECKIN_BODY 不是合法 JSON：{exc}") from exc

    ua = signed_user_agent(config, config.headers)
    headers = _session_headers(config, ua)

    plan = SignPlan(url="", headers=headers, body=config.body)
    web_id, source = resolve_web_id(config, ua, headers)
    plan.web_id, plan.web_id_source = web_id, source

    query = build_query(config, web_id)
    plan.query = query

    ms_token = resolve_ms_token(config, query, headers, plan)
    plan.ms_token = ms_token
    if ms_token:
        query += f"&msToken={enc(ms_token)}"

    # 真人从打开活动页到点「立即签到」总要几秒；测试时可把 sign_delay 设为 0
    if config.sign_delay > 0 and plan.detail_ok:
        delay = config.sign_delay + random.uniform(0.0, 1.0)
        logger.info(f"模拟页面停留 {delay:.1f}s 后领取")
        time.sleep(delay)

    # 关键：签名的 query 与实际发送的 query 逐字一致（只差末尾的 &a_bogus=...）
    bogus = ABogus(ua).get_value(query, body=config.body)
    plan.bogus = bogus
    plan.query = query

    parts = urlsplit(config.url)
    base = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    plan.url = f"{base}?{query}&a_bogus={enc(bogus)}"
    return plan
