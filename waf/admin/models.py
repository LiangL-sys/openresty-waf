import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "waf.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # 让查询结果可以用 row["name"] 访问
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            target TEXT NOT NULL,
            pattern TEXT NOT NULL,
            desc TEXT DEFAULT '',
            enabled INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS whitelist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS attack_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            uri TEXT DEFAULT '',
            user_agent TEXT DEFAULT '',
            matched TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        
        CREATE TABLE IF NOT EXISTS ip_geo (
            ip TEXT PRIMARY KEY,
            country TEXT,
            region TEXT,
            city TEXT,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    """)
    conn.commit()
    conn.close()

# ========== 规则操作 ==========

def get_rules():
    conn = get_db()
    rows = conn.execute("SELECT * FROM rules ORDER BY id DESC").fetchall()
    conn.close()
    return rows


def add_rule(name, target, pattern, desc=""):
    conn = get_db()
    conn.execute(
        "INSERT INTO rules (name, target, pattern, desc) VALUES (?, ?, ?, ?)",
        (name, target, pattern, desc)
    )
    conn.commit()
    conn.close()


def delete_rule(rule_id):
    conn = get_db()
    conn.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
    conn.commit()
    conn.close()


# ========== 白名单操作 ==========

def get_whitelist():
    conn = get_db()
    rows = conn.execute("SELECT * FROM whitelist ORDER BY id DESC").fetchall()
    conn.close()
    return rows


def add_whitelist(wl_type, value):
    conn = get_db()
    conn.execute(
        "INSERT INTO whitelist (type, value) VALUES (?, ?)",
        (wl_type, value)
    )
    conn.commit()
    conn.close()


def delete_whitelist(wl_id):
    conn = get_db()
    conn.execute("DELETE FROM whitelist WHERE id = ?", (wl_id,))
    conn.commit()
    conn.close()


# ========== 日志操作 ==========

def get_logs(page=1, per_page=20, ip_filter=None, rule_filter=None):
    conn = get_db()
    where = "WHERE 1=1"
    params = []
    if ip_filter:
        where += " AND client_ip LIKE ?"
        params.append(f"%{ip_filter}%")
    if rule_filter:
        where += " AND rule_name = ?"
        params.append(rule_filter)

    count = conn.execute(f"SELECT COUNT(*) FROM attack_logs {where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM attack_logs {where} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page]
    ).fetchall()
    conn.close()
    return rows, count


def add_log(rule_name, client_ip, uri, user_agent, matched):
    conn = get_db()
    conn.execute(
        "INSERT INTO attack_logs (rule_name, client_ip, uri, user_agent, matched) VALUES (?, ?, ?, ?, ?)",
        (rule_name, client_ip, uri, user_agent, matched)
    )
    conn.commit()
    conn.close()


import redis
import json

# 连 Redis（本地无密码）
r = redis.Redis(host="127.0.0.1", port=6379, decode_responses=True)


def sync_rules_to_redis():
    rows = get_rules()
    enabled = [{"name": row["name"], "target": row["target"], "pattern": row["pattern"], "desc": row["desc"]}
               for row in rows if row["enabled"]]
    r.set("waf:rules", json.dumps(enabled, ensure_ascii=False))


def sync_whitelist_to_redis():
    rows = get_whitelist()
    data = [{"type": row["type"], "value": row["value"]} for row in rows]
    r.set("waf:whitelist", json.dumps(data, ensure_ascii=False))


def set_waf_enabled(enabled):
    r.set("waf:enabled", "1" if enabled else "0")


def set_waf_mode(mode):
    r.set("waf:mode", mode)


def get_waf_status():
    return {
        "enabled": r.get("waf:enabled") or "1",
        "mode": r.get("waf:mode") or "block",
    }


def init_redis():
    if not r.get("waf:enabled"):
        r.set("waf:enabled", "1")
    if not r.get("waf:mode"):
        r.set("waf:mode", "block")
    sync_rules_to_redis()
    sync_whitelist_to_redis()


def consume_attack_logs():
    """从 Redis 拉取攻击日志写入 SQLite"""
    while True:
        log_json = r.lpop("waf:attack_logs")
        if not log_json:
            break
        log = json.loads(log_json)
        add_log(
            rule_name=log["rule_name"],
            client_ip=log["client_ip"],
            uri=log["uri"],
            user_agent=log.get("user_agent", ""),
            matched=log.get("matched", ""),
        )


# ========== CC 防护配置 ==========

def sync_cc_to_redis(enabled, threshold, window):
    r.set("waf:cc_enabled", "1" if enabled else "0")
    r.set("waf:cc_threshold", str(threshold))
    r.set("waf:cc_window", str(window))


def get_cc_status():
    return {
        "enabled": r.get("waf:cc_enabled") or "1",
        "threshold": int(r.get("waf:cc_threshold") or 100),
        "window": int(r.get("waf:cc_window") or 10),
    }

def get_cc_blocked_count():
    return r.llen("waf:attack_logs")
    
def get_ip_geo(ip):
    # 先查缓存
    conn = get_db()
    row = conn.execute("SELECT country, region, city FROM ip_geo WHERE ip = ?", (ip,)).fetchone()
    conn.close()
    if row:
        return {"country": row["country"] or "", "region": row["region"] or "", "city": row["city"] or ""}

    # 调 ip-api
    try:
        import urllib.request, json
        resp = urllib.request.urlopen(f"http://ip-api.com/json/{ip}?lang=zh-CN", timeout=3)
        data = json.loads(resp.read())
        if data.get("status") == "success":
            country = data.get("country", "")
            region = data.get("regionName", "")
            city = data.get("city", "")
            conn = get_db()
            conn.execute("INSERT OR REPLACE INTO ip_geo (ip, country, region, city, updated_at) VALUES (?,?,?,?,datetime('now'))",
                         (ip, country, region, city))
            conn.commit()
            conn.close()
            return {"country": country, "region": region, "city": city}
    except Exception:
        pass
    return {"country": "", "region": "", "city": ""}


def get_ip_geo_batch(ips):
    result = {}
    for ip in set(ips):
        result[ip] = get_ip_geo(ip)
    return result