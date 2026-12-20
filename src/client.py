"""签到请求的核心实现（带客户端签名版）。

设计原则：
1. 接口地址、请求体仍可配置，但签名模式下由 signer 复刻活动页请求，
   不再允许「Cookie + URL 裸发」；DOUBAO_SIGN_MODE=0 可退回旧路径做对照。
2. 幂等优先 —— 「已签到 / 幂等成功」视为成功，不会因为 Actions 触发两次就报错。
3. 失败必留证 —— 打印响应片段（脱敏），方便回来改判定规则。
4. 签名模式只发一次，绝不重试（失败的领取尝试可能让账号被短暂锁定）。
"""

from __future__ import annotations

import json
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any

from . import http, logger, signer
from .config import Config

# 业务状态
SUCCESS = "SUCCESS"
ALREADY = "ALREADY"
AUTH_FAILED = "AUTH_FAILED"
RISK = "RISK"
FAILED = "FAILED"

# 豆包网关业务码
CODE_OK = 0
CODE_NO_CAMPAIGN = 710010702      # 系统错误：通常是签名/风控校验没过，或当前无可领活动
CODE_LOGIN_EXPIRED = 710012001    # 登录已过期，需要重新抓 Cookie


@dataclass
class CheckinResult:
    status: str
    message: str
    http_status: int = 0
    amount: str = ""
    body_snippet: str = ""
    elapsed: float = 0.0
    attempts: int = 1
    raw: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """SUCCESS 和 ALREADY 都算这一天过完了。"""
        return self.status in (SUCCESS, ALREADY)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "ok": self.ok,
            "message": self.message,
            "http_status": self.http_status,
            "amount": self.amount,
            "elapsed": round(self.elapsed, 2),
            "attempts": self.attempts,
            "body_snippet": self.body_snippet,
        }


_UNICODE_ESCAPE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _normalize(text: str) -> str:
    """把 JSON 里转义的中文还原成真字符。"""
    if "\\u" not in text:
        return text
    return _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)


def _wire(text: str) -> dict | None:
    try:
        value = json.loads(text)
        return value if isinstance(value, dict) else None
    except (json.JSONDecodeError, TypeError):
        return None


def _dig(data: Any, path: str) -> Any:
    """极简 JSON 取值：a.b.c / a.0.b"""
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return None
        else:
            return None
    return current


def _check_json_path(body: Any, rules: list[str]) -> bool | None:
    """按 "path=value" 规则校验，返回 None 表示规则不适用/无法解析。"""
    if not rules:
        return None
    for rule in rules:
        if "=" not in rule:
            continue
        path, _, expected = rule.partition("=")
        actual = _dig(body, path.strip())
        if actual is None:
            continue
        if str(actual).strip().lower() == expected.strip().lower():
            return True
    return False


def _extract_amount(text: str) -> str:
    """从响应里尽量抠出「+200 额度」这类数字，纯锦上添花。"""
    wire = _wire(text)
    if wire:
        data = wire.get("data") or {}
        if isinstance(data, dict):
            for key in ("reward_amount", "amount", "credit", "quota", "reward"):
                value = data.get(key)
                if isinstance(value, (int, float)):
                    return str(int(value))
    patterns = [
        r"[+＋]\s*(\d+)\s*(?:活动)?额度",
        r"(?:获得|领取|赠送)[^\d]{0,6}(\d+)\s*(?:活动)?额度",
        r"\"(?:amount|credit|quota|reward)\"\s*:\s*(\d+)",
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match:
            return match.group(1)
    return ""


class CheckinClient:
    def __init__(self, config: Config) -> None:
        self.config = config

    def _classify(self, http_status: int, text: str) -> tuple[str, str]:
        """判定优先级：已签到关键词 → JSON 规则 → 业务码 → 成功/风控/鉴权关键词 → 2xx 兜底。"""
        lowered = text.lower()

        for keyword in self.config.already_keywords:
            if keyword.lower() in lowered:
                return ALREADY, f"今日已签到（命中关键词：{keyword}）"

        wire = _wire(text)
        if self.config.success_json_path and wire is not None:
            verdict = _check_json_path(wire, self.config.success_json_path)
            if verdict is True:
                return SUCCESS, "签到成功（JSON 规则命中）"

        # —— 结构化业务码：HTTP 200 不等于业务成功 ——
        if wire is not None:
            code = wire.get("code", wire.get("status_code"))
            if isinstance(code, str):
                try:
                    code = int(code)
                except ValueError:
                    code = None
            if isinstance(code, (int, float)):
                code = int(code)
                msg = str(wire.get("msg") or wire.get("message") or "")
                data = wire.get("data")
                data = data if isinstance(data, dict) else {}

                if code == CODE_LOGIN_EXPIRED:
                    return AUTH_FAILED, f"Cookie 可能已失效（code={code} msg={msg}）"
                if code != CODE_OK:
                    hint = ""
                    if code == CODE_NO_CAMPAIGN:
                        hint = "（多为验签未过 / 当前无可领活动；检查 a_bogus 版本与 msToken）"
                    return FAILED, f"接口返回业务错误 code={code} msg={msg}{hint}"

                if data.get("checked_in") is True:
                    if data.get("idempotent") is True:
                        return ALREADY, "今日已签到（服务端幂等回执）"
                    amount = data.get("reward_amount")
                    days = data.get("continuous_days")
                    extra = []
                    if isinstance(amount, (int, float)):
                        extra.append(f"+{int(amount)} 额度")
                    if isinstance(days, (int, float)):
                        extra.append(f"连续 {int(days)} 天")
                    suffix = f"（{' / '.join(extra)}）" if extra else ""
                    return SUCCESS, f"签到成功（业务码 code=0，checked_in=true）{suffix}"
                return SUCCESS, "签到成功（业务码 code=0）"

        for keyword in self.config.success_keywords:
            if keyword.lower() in lowered:
                return SUCCESS, f"签到成功（命中关键词：{keyword}）"

        for keyword in self.config.risk_keywords:
            if keyword.lower() in lowered:
                return RISK, f"疑似触发风控/人机验证（命中关键词：{keyword}）"

        for keyword in self.config.auth_keywords:
            if keyword.lower() in lowered:
                return AUTH_FAILED, f"Cookie 可能已失效（命中关键词：{keyword}）"

        # 只有「非 JSON 响应」才允许 2xx 兜底，避免把错误 JSON 当成功
        if wire is None and 200 <= http_status < 300:
            return SUCCESS, "签到请求返回 2xx（响应非 JSON，按成功处理）"

        return FAILED, f"签到失败，HTTP {http_status}"

    def _should_retry(self, status: str, http_status: int) -> bool:
        if self.config.sign_mode:
            return False
        if status in (SUCCESS, ALREADY, AUTH_FAILED):
            return False
        return not (400 <= http_status < 500 and http_status not in (408, 429))

    def run(self) -> CheckinResult:
        started = time.time()
        attempts = self.config.retries

        if self.config.sign_mode:
            try:
                plan = signer.build(self.config)
            except signer.SignError as exc:
                return CheckinResult(status=FAILED, message=f"签名请求构造失败：{exc}", elapsed=time.time() - started)

            info = plan.describe()
            logger.info(
                "已构造签名请求",
                web_id=info["web_id"], msToken=info["msToken"], a_bogus=f"{info['a_bogus_len']}位",
            )
            if plan.already_checked_in:
                logger.info("活动详情显示今日已签到，跳过领取请求")
                return CheckinResult(
                    status=ALREADY,
                    message="今日已签到（活动详情只读判断，未发领取请求）",
                    elapsed=time.time() - started,
                )
            logger.info("发起签到请求（签名模式，单次不重试）", url=plan.url.split("?")[0])
            try:
                return self._send(plan.url, plan.headers, plan.body, started)
            except ConnectionError as exc:
                return CheckinResult(
                    status=FAILED, message=f"网络请求异常：{exc}", elapsed=time.time() - started,
                )

        last: CheckinResult | None = None
        for attempt in range(1, attempts + 1):
            logger.info(f"发起签到请求（第 {attempt}/{attempts} 次）", url=self.config.url)
            try:
                result = self._send(self.config.url, self.config.headers, self.config.body or None, started, attempt)
            except ConnectionError as exc:
                last = CheckinResult(status=FAILED, message=f"网络请求异常：{exc}", attempts=attempt)
                logger.warn(last.message)
                if attempt < attempts:
                    self._sleep(attempt)
                continue
            last = result
            if not self._should_retry(result.status, result.http_status):
                break
            if attempt < attempts:
                logger.warn(f"{result.message}，准备重试")
                self._sleep(attempt)
        assert last is not None
        last.elapsed = time.time() - started
        return last

    def _send(self, url: str, headers: dict, body: str | bytes | None, started: float, attempt: int = 1) -> CheckinResult:
        response = http.request(
            method=self.config.method,
            url=url,
            headers=headers,
            body=body,
            timeout=self.config.timeout,
        )
        text = _normalize(response.text or "")
        snippet = text[:800].replace("\n", " ")
        status, message = self._classify(response.status, text)
        logger.debug(f"HTTP {response.status} → {status}", body=snippet[:200])
        return CheckinResult(
            status=status,
            message=message,
            http_status=response.status,
            amount=_extract_amount(text),
            body_snippet=snippet,
            attempts=attempt,
            elapsed=time.time() - started,
        )

    def _sleep(self, attempt: int) -> None:
        delay = self.config.retry_backoff * attempt + random.uniform(0, 1.5)
        logger.info(f"等待 {delay:.1f}s 后重试")
        time.sleep(delay)

    def close(self) -> None:  # 兼容旧调用
        return None
