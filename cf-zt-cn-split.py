import requests
import os
import re

CF_API_TOKEN = os.getenv("CF_API_TOKEN")
ACCOUNT_ID   = os.getenv("CF_ACCOUNT_ID")
PROFILE_ID   = os.getenv("CF_PROFILE_ID", "")
MODE         = os.getenv("MODE", "exclude")  # exclude=CN直连 | include=只有CN走WARP
ALLOWED_MODES = {"exclude", "include"}

if not all([CF_API_TOKEN, ACCOUNT_ID]):
    raise ValueError("缺少环境变量！请在 GitHub Secrets 设置 CF_API_TOKEN、CF_ACCOUNT_ID")

if MODE not in ALLOWED_MODES:
    raise ValueError(f"非法 MODE: {MODE}，只允许 {'/'.join(sorted(ALLOWED_MODES))}")

HEADERS = {
    "Authorization": f"Bearer {CF_API_TOKEN}",
    "Content-Type": "application/json"
}

MAX_RULES       = 4000
TARGET_DOMAIN_N = 0  # 期望域名条数，剩余配额给 IP

# 合法域名正则：只保留标准域名格式，过滤脏数据
VALID_DOMAIN_RE = re.compile(r'^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$')

# 域名：Loyalsoldier 精选直连域名
DOMAIN_URL = "https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt"

# IP：GeoIP2-CN
IP_URL = "https://raw.githubusercontent.com/soffchen/GeoIP2-CN/release/CN-ip-cidr.txt"

# 常驻排除网段（每次同步强制保留，不会被覆盖）
# 包含你指定的 68.153.0.0/16 和 192.168.0.0/16，以及局域网/回环/保留段
# 注意：不要加入 172.16.0.0/12，WARP 隧道自身可能使用该段
LAN_ENTRIES = [
    {"address": "68.153.0.0/16",      "description": "Custom Exclude"},
    {"address": "192.168.0.0/16",     "description": "LAN Reserved"},
    {"address": "10.0.0.0/8",         "description": "LAN Reserved"},
    {"address": "127.0.0.0/8",        "description": "Loopback"},
    {"address": "169.254.0.0/16",     "description": "Link Local"},
    {"address": "224.0.0.0/4",        "description": "Multicast"},
    {"address": "240.0.0.0/4",        "description": "Reserved"},
    {"address": "255.255.255.255/32", "description": "Broadcast"},
    {"address": "fe80::/10",          "description": "IPv6 Link Local"},
    {"address": "fc00::/7",           "description": "IPv6 Unique Local"},
    {"address": "::1/128",            "description": "IPv6 Loopback"},
    {"address": "ff00::/8",           "description": "IPv6 Multicast"},
]


def get_cn_cidrs():
    """从GeoIP2-CN 拉取聚合的 CN CIDR 列表"""
    r = requests.get(IP_URL, timeout=30)
    r.raise_for_status()
    cidrs = [line.strip() for line in r.text.splitlines() if line.strip() and not line.startswith('#')]
    print(f"   IP 数据源获取到 {len(cidrs)} 条 CIDR")
    return cidrs


def get_cn_domains():
    """从 Loyalsoldier/surge-rules 拉取精选 CN 直连域名列表，过滤非法格式"""
    r = requests.get(DOMAIN_URL, timeout=30)
    r.raise_for_status()
    domains = []
    for line in r.text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('DOMAIN-SUFFIX,'):
            line = line.replace('DOMAIN-SUFFIX,', '').strip()
        line = line.lstrip('.')
        if line and VALID_DOMAIN_RE.match(line):
            domains.append(f"*.{line}")
    unique = list(set(domains))
    print(f"   域名数据源获取到 {len(unique)} 条域名（已过滤非法格式）")
    return unique


def update_split_tunnels(cidrs, domains):
    # 仅在排除模式下常驻这些网段；include 模式下列表表示“只走隧道的目标”，不需要放
    lan_entries = list(LAN_ENTRIES) if MODE == "exclude" else []
    lan_set = {e["address"] for e in lan_entries}

    remaining_quota = max(0, MAX_RULES - len(lan_entries))

    # 动态分配配额：域名取 TARGET_DOMAIN_N 条，剩余给 IP
    max_domains = min(TARGET_DOMAIN_N, len(domains), remaining_quota)
    max_ips     = min(remaining_quota - max_domains, len(cidrs))

    # 固定保留网段放最前，确保不会被截断；域名与 CN IP 依次在后
    domain_entries = [{"host":    d,    "description": "CN Domain"} for d    in domains[:max_domains]]
    ip_entries     = [
        {"address": cidr, "description": "CN IP"}
        for cidr in cidrs
        if cidr not in lan_set
    ][:max_ips]

    routes = lan_entries + domain_entries + ip_entries

    print(f"   常驻保留：{len(lan_entries)} 条 | 域名规则：{len(domain_entries)} 条 | CN IP 规则：{len(ip_entries)} 条 | 合计：{len(routes)} 条")

    if len(routes) > MAX_RULES:
        print(f"⚠️  规则总数超出限制，已截断至 {MAX_RULES} 条")
        routes = routes[:MAX_RULES]

    if PROFILE_ID:
        url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/devices/policy/{PROFILE_ID}/{MODE}"
    else:
        url = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/devices/policy/{MODE}"

    resp = requests.put(url, json=routes, headers=HEADERS, timeout=(10, 60))

    ok = resp.status_code in (200, 204)
    body = {}
    if resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            ok = False
        if body.get("success") is False:
            ok = False

    if ok:
        print(f"✅ 同步成功！{len(routes)} 条路由 | Mode: {MODE}")
    else:
        print(f"❌ 失败 {resp.status_code}: Cloudflare API 请求未成功")
        if body.get("errors"):
            print(f"   错误详情：{body.get('errors')}")
        resp.raise_for_status()
        raise SystemExit(1)


if __name__ == "__main__":
    print("🔄 拉取最新 CN geo 数据...")
    cidrs   = get_cn_cidrs()
    domains = get_cn_domains()
    update_split_tunnels(cidrs, domains)
