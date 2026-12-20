"""豆包网页端请求签名 a_bogus（字节安全 SDK bdms.js 在请求上自动加的参数）的纯 Python 实现。

算法改编自开源项目 Evil0ctal/Douyin_TikTok_Download_API（Apache License 2.0，
src/dtk/signing/native/abogus.py，对抖音 bdms.js 1.0.1.19-fix.01 的逆向）。
2026-12-06 实测豆包页面用的 bdms.js 1.0.1.20-alpha.08 与它是同一套算法：
用该开源项目的解码逻辑拆开豆包页面真实发出的 8 个签名，魔数、版本块、校验和、
aid、毫秒时钟、query / body / User-Agent 三条摘要全部对得上；只有站点标识不同
（豆包网页：page_id=26930、aid=497858）。详见 docs/2612/07脚本签名a_bogus.md。

签名的输入：即将发送的 query 字符串（不含 a_bogus，原样、含百分号编码，msToken 要已在里面）、
请求体字符串（原样；GET 为空）、User-Agent（必须与请求头一致）。输出每次不同（含随机噪声），
服务端解开后核对摘要和时间。
"""
import hashlib
import struct
import time
from random import Random

__all__ = ["ABogus", "DEFAULT_BROWSER_INFO", "PAGE_ID", "AID"]

# 两套字母表：s4 编码最终签名，s3 编码进入第三条摘要的 User-Agent
ALPHABETS = {
    "s3": "ckdp1h4ZKsUB80/Mfvw36XIgR25+WQAlEi7NLboqYTOPuzmFjJnryx9HVGDaStCe",
    "s4": "Dkdpgh2ZmsQB80/MfvV36XI1R45-WUAlEixNLwoqYTOPuzKFjJnry79HbGcaStCe",
}
SALT = "dhzx"  # 哈希前附加在 query 与 body 末尾的盐
HEADER_MAGIC = (3, 82)  # 签名头部的两个明文字节
SDK_VERSION = (1, 0, 1, 0)  # "1.0.1.20-alpha.08" 解析后的版本块（与 1.0.1.19-fix.01 相同）
PAYLOAD_KEY = 0xD3  # 载荷的单字节密钥（非标准 RC4）
FORTNIGHT_EPOCH_MS = 1_721_836_800_000  # 2024-07-24T16:00:00Z，某字段自此以双周计数

# 豆包网页端（www.doubao.com，网页版活动页）的固定标识；aid 要与 query 里的 aid 一致
PAGE_ID = 26930
AID = 497858

NOISE_MASKS = (0x91, 0x42, 0x2C)
DATA_MASKS = (0x6E, 0xBD, 0xD3)
# 五十个标量字段在载荷中的固定排列顺序
FIELD_ORDER = (
    "L34", "L44", "L56", "L61", "L73", "L29", "L70", "L45", "L35", "L49",
    "L38", "L66", "L51", "L68", "L28", "L48", "L64", "L47", "L30", "L71",
    "L26", "L55", "L31", "L69", "L59", "L40", "L62", "L63", "L27", "L72",
    "L41", "L74", "L57", "L52", "L42", "L39", "L33", "L67", "L53", "L43",
    "L65", "L46", "L36", "L24", "L60", "L32", "L79", "L80", "L84", "L85",
)  # fmt: skip
# 三条摘要链（query / body / user_agent）各写三个字节：(槽位, 直接取的两个摘要下标, 哨兵三元组)
DIGEST_CHAINS = {
    "query": (("L48", "L49", "L51"), (9, 18), (3, 11, 12)),
    "body": (("L52", "L53", "L55"), (10, 19), (4, 8, 9)),
    "user_agent": (("L56", "L57", "L59"), (11, 21), (5, 12, 13)),
}
ENV_FLAGS = 1  # 浏览器环境探针（未被篡改的正常值，真实页面解出来就是这几个）
DETECT_FLAGS = 14
NR_FLAGS = 0x01  # 豆包页面 8 个真实签名解出来都是 1（抖音页面是 0x21）
NR_TAG = (0, 0, 0, 0)
TRIPWIRE_LOCKED = 3
CALL_BUCKET = 6  # 本页签名次数分桶：6 表示少于 140 次

# 桌面 Chrome 1080p 屏幕的几何信息：内窗宽|高、外窗宽|高、可用区宽|高、屏幕宽|高、平台
DEFAULT_BROWSER_INFO = "1920|947|1920|1032|1920|1032|1920|1080|Win32"

# 头部第二个噪声字节按浏览器家族分桶取值
_HEADER_NOISE_BANDS = {"chrome": 0, "firefox": 40, "safari": 81, "edge": 125, "huawei": 170, "other": 210}
_TRIPWIRE_SET = 0xB2
_TRIPWIRE_FREE = 0x4D


# ---------- SM3（优先用 OpenSSL 自带的，没有就用纯 Python） ----------

def _rotl(x, n):
    n %= 32
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _sm3_py(data):
    iv = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E]
    ln = len(data)
    data = data + b"\x80" + b"\x00" * ((55 - ln) % 64) + struct.pack(">Q", ln * 8)
    v = list(iv)
    for off in range(0, len(data), 64):
        w = list(struct.unpack(">16I", data[off:off + 64]))
        for j in range(16, 68):
            x = w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)
            w.append(x ^ _rotl(x, 15) ^ _rotl(x, 23) ^ _rotl(w[j - 13], 7) ^ w[j - 6])
        a, b, c, d, e, f, g, h = v
        for j in range(64):
            t = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl((_rotl(a, 12) + e + _rotl(t, j)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rotl(a, 12)
            if j < 16:
                ff, gg = a ^ b ^ c, e ^ f ^ g
            else:
                ff, gg = (a & b) | (a & c) | (b & c), (e & f) | (~e & g)
            tt1 = (ff + d + ss2 + (w[j] ^ w[j + 4])) & 0xFFFFFFFF
            tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
            d, c, b, a = c, _rotl(b, 9), a, tt1
            h, g, f, e = g, _rotl(f, 19), e, tt2 ^ _rotl(tt2, 9) ^ _rotl(tt2, 17)
        v = [x ^ y for x, y in zip(v, [a, b, c, d, e, f, g, h])]
    return struct.pack(">8I", *v)


def sm3_to_array(data):
    """SM3 摘要，返回 32 个整数；输入 str（UTF-8）/ bytes / 整数列表"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    elif not isinstance(data, (bytes, bytearray)):
        data = bytes(data)
    try:
        return list(hashlib.new("sm3", data).digest())
    except ValueError:  # 这个 Python 的 OpenSSL 没带 SM3
        return list(_sm3_py(data))


# ---------- SDK 里的密码学小件 ----------

def rc4(key, data):
    """SDK 的 RC4，并非标准 RC4：S 盒降序初始化，密钥调度里有乘法"""
    box = [0] * 256
    for i in range(256):
        box[255 - i] = i
    j = 0
    for i in range(256):
        j = (j * box[i] + j + key[i % len(key)]) % 256
        box[i], box[j] = box[j], box[i]
    out = bytearray(len(data))
    i = j = 0
    for index, byte in enumerate(data):
        i = (i + 1) % 256
        j = (j + box[i]) % 256
        box[i], box[j] = box[j], box[i]
        out[index] = byte ^ box[(box[i] + box[j]) % 256]
    return bytes(out)


def encode_base64(data, alphabet="s4"):
    """SDK 字母表上的 base64，"=" 填充"""
    table = ALPHABETS[alphabet]
    out = []
    for offset in range(0, len(data), 3):
        chunk = data[offset:offset + 3]
        block = int.from_bytes(chunk + b"\x00" * (3 - len(chunk)), "big")
        out.extend(table[(block >> shift) & 0x3F] for shift in (18, 12, 6, 0)[:len(chunk) + 1])
    out.append("=" * ((4 - len(out) % 4) % 4))
    return "".join(out)


def js_bytes(text):
    """按 JS charCodeAt 规则转字节：低于 U+0100 一个字节，否则两个大端字节（汉字两字节而不是 UTF-8 的三字节）"""
    out = bytearray()
    units = text.encode("utf-16-le")
    for index in range(0, len(units), 2):
        code = units[index] | (units[index + 1] << 8)
        if code & 0xFF00:
            out.append(code >> 8)
        out.append(code & 0xFF)
    return bytes(out)


def _le_bytes(value, count):
    return [(value >> (8 * index)) & 0xFF for index in range(count)]


def _canary(digest, offset, sentinel, fallback):
    for byte in digest[offset:]:
        if byte != sentinel:
            return byte
    return fallback


def _digest_of(text):
    return sm3_to_array(sm3_to_array(text + SALT))


def _user_agent_digest(user_agent):
    """第三条链：RC4 加密 User-Agent → s3 字母表 base64 → 一次 SM3"""
    key = bytes((ENV_FLAGS // 256, ENV_FLAGS % 256, DETECT_FLAGS % 256))
    sealed = rc4(key, bytes(b & 0xFF for b in js_bytes(user_agent.strip())))
    return sm3_to_array(encode_base64(sealed, "s3"))


def _chain_bytes(chain, digest):
    _, (first, second), canary = chain
    return digest[first], digest[second], _canary(digest, *canary)


# ---------- 噪声字节（其中三个其实是环境报告，不能用均匀随机） ----------

def _family_of(user_agent):
    ua = user_agent.lower()
    for name in ("edg", "huawei", "firefox", "chrome", "safari"):
        if name in ua:
            return {"edg": "edge"}.get(name, name)
    return "other"


def _header_noise(user_agent, rng):
    base = _HEADER_NOISE_BANDS.get(_family_of(user_agent), _HEADER_NOISE_BANDS["other"])
    return (base + int(rng.random() * 40)) & 0xFF


def _probe_noise(rng):
    value = int(rng.random() * 240)
    return value + value % 2 + 1 if value > 109 else value


def _tripwire_noise(rng):
    return (int(rng.random() * 255) & _TRIPWIRE_FREE) | _TRIPWIRE_SET


def _mask_pair(pair, rng, low=None, high=None):
    """把两个字节摊到四个字节上，另一半填噪声"""
    noise = int(rng.random() * 65535)
    low = noise & 0xFF if low is None else low & 0xFF
    high = (noise >> 8) & 0xFF if high is None else high & 0xFF
    return [
        (low & 0xAA) | (pair[0] & 0x55),
        (low & 0x55) | (pair[0] & 0xAA),
        (high & 0xAA) | (pair[1] & 0x55),
        (high & 0x55) | (pair[1] & 0xAA),
    ]


def _expand_noise(body, rng):
    """每三个数据字节混一个噪声字节成四个字节，第四个字节收集前三个让出的比特"""
    out = bytearray()
    for offset in range(0, len(body), 3):
        group = body[offset:offset + 3]
        if len(group) < 3:  # 载荷长度恒为 3 的倍数，仅为对齐 SDK 的尾部分支而保留
            out.append(group[0])
            if len(group) > 1 and group[1]:
                out.append(group[1])
            continue
        noise = int(rng.random() * 1000) & 0xFF
        out.extend((noise & mask) | (byte & data) for mask, data, byte in zip(NOISE_MASKS, DATA_MASKS, group))
        out.append((group[0] & NOISE_MASKS[0]) | (group[1] & NOISE_MASKS[1]) | (group[2] & NOISE_MASKS[2]))
    return bytes(out)


class ABogus:
    """为单一浏览器身份计算 a_bogus。user_agent 必须与请求实际发送的 User-Agent 一致"""

    def __init__(self, user_agent, *, browser_info=DEFAULT_BROWSER_INFO, page_id=PAGE_ID, aid=AID, rng=None):
        self.user_agent = user_agent
        self.browser_info = browser_info
        self.page_id = page_id
        self.aid = aid
        self._rng = rng or Random()

    def _fields(self, query, body, now_ms):
        digests = {"query": _digest_of(query), "body": _digest_of(body), "user_agent": _user_agent_digest(self.user_agent)}
        ink = now_ms - 1
        fortnights = (now_ms - FORTNIGHT_EPOCH_MS) // (1000 * 60 * 60 * 24 * 14)
        info_bytes = js_bytes(self.browser_info)
        tail_bytes = js_bytes(f"{(now_ms + 3) & 0xFF},")
        fields = {
            "L24": 41, "L26": fortnights, "L27": CALL_BUCKET, "L28": 3,
            "L35": ENV_FLAGS & 0xFF, "L36": (ENV_FLAGS // 256) & 0xFF,
            "L38": NR_FLAGS & 0xFF, "L39": (NR_FLAGS >> 8) & 0xFF, "L66": TRIPWIRE_LOCKED,
            "L79": len(info_bytes) & 0xFF, "L80": (len(info_bytes) >> 8) & 0xFF,
            "L84": len(tail_bytes) & 0xFF, "L85": (len(tail_bytes) >> 8) & 0xFF,
        }
        for index, byte in enumerate(_le_bytes(now_ms, 6)):
            fields[f"L{29 + index}"] = byte
        for index, byte in enumerate(_le_bytes(DETECT_FLAGS, 4)):
            fields[f"L{44 + index}"] = byte
        for index, byte in enumerate(NR_TAG):
            fields[f"L{40 + index}"] = byte
        for index, byte in enumerate(_le_bytes(ink, 6)):
            fields[f"L{60 + index}"] = byte
        for index, byte in enumerate(_le_bytes(self.page_id, 4)):
            fields[f"L{67 + index}"] = byte
        for index, byte in enumerate(_le_bytes(self.aid, 4)):
            fields[f"L{71 + index}"] = byte
        for name, chain in DIGEST_CHAINS.items():
            for slot, value in zip(chain[0], _chain_bytes(chain, digests[name])):
                fields[slot] = value
        return fields

    def get_value(self, query, *, body="", now_ms=None):
        """算一次请求的 a_bogus（未做百分号编码）。

        query：即将发送的 query 字符串，不含 a_bogus 本身，原样（含百分号编码，msToken 已在里面）；
        body：POST 请求体字符串，原样（签名时是什么、实际发送就必须是什么），GET 留空"""
        now = now_ms if now_ms is not None else int(time.time() * 1000)
        fields = self._fields(query, body, now)
        version = _mask_pair(SDK_VERSION[:2], self._rng) + _mask_pair(
            SDK_VERSION[2:], self._rng, low=_probe_noise(self._rng), high=_tripwire_noise(self._rng))
        checksum = 0  # 校验和只覆盖版本块与五十个标量
        for byte in version:
            checksum ^= byte
        for name in FIELD_ORDER:
            checksum ^= fields[name]
        body_bytes = bytes(fields[name] for name in FIELD_ORDER)
        body_bytes += js_bytes(self.browser_info)
        body_bytes += js_bytes(f"{(now + 3) & 0xFF},")
        body_bytes += bytes((checksum,))
        header = bytes(_mask_pair(HEADER_MAGIC, self._rng, high=_header_noise(self.user_agent, self._rng)))
        frame = _expand_noise(body_bytes, self._rng)
        sealed = rc4(bytes((PAYLOAD_KEY,)), bytes(version) + frame)
        return encode_base64(header + sealed, "s4")
