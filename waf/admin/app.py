from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from functools import wraps
from models import (
    init_db, init_redis, get_rules, get_whitelist, get_logs, consume_attack_logs,
    add_rule, delete_rule, add_whitelist, delete_whitelist, get_db,
    sync_rules_to_redis, sync_whitelist_to_redis,
    set_waf_enabled, set_waf_mode, get_waf_status,sync_cc_to_redis, get_cc_status,get_cc_blocked_count,get_ip_geo_batch,
)

app = Flask(__name__)
app.secret_key = "waf-2026-make-this-random-string"

ADMIN_PASSWORD = "admin123"


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login_page"))
        return f(*args, **kwargs)
    return decorated


with app.app_context():
    init_db()
    init_redis()


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        pwd = request.form.get("password", "")
        if pwd == ADMIN_PASSWORD:
            session["logged_in"] = True
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="密码错误")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))


@app.route("/")
@login_required
def index():
    return render_template("dashboard.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/rules")
@login_required
def rules_page():
    return render_template("rules.html")


@app.route("/whitelist")
@login_required
def whitelist_page():
    return render_template("whitelist.html")


@app.route("/logs")
@login_required
def logs_page():
    return render_template("logs.html")

@app.route("/screen")
@login_required
def screen_page():
    return render_template("screen.html")
# ===== 状态 API =====

@app.get("/api/status")
@login_required
def api_status():
    consume_attack_logs()
    rules_count = len(get_rules())
    today_logs, _ = get_logs(page=1, per_page=1000)
    status = get_waf_status()
    return jsonify({
        "enabled": status["enabled"] == "1",
        "mode": status["mode"],
        "rules_count": rules_count,
        "today_blocks": len(today_logs),
        "cc": get_cc_status(),
        "cc_blocked": get_cc_blocked_count(),
    })


@app.post("/api/toggle")
@login_required
def api_toggle():
    data = request.get_json()
    set_waf_enabled(data["enabled"])
    return jsonify({"ok": True})


@app.post("/api/mode")
@login_required
def api_mode():
    data = request.get_json()
    set_waf_mode(data["mode"])
    return jsonify({"ok": True})


@app.post("/api/cc/toggle")
@login_required
def api_cc_toggle():
    data = request.get_json()
    status = get_cc_status()
    sync_cc_to_redis(data["enabled"], status["threshold"], status["window"])
    return jsonify({"ok": True})


@app.post("/api/cc/settings")
@login_required
def api_cc_settings():
    data = request.get_json()
    sync_cc_to_redis(
        data.get("enabled", True),
        data["threshold"],
        data["window"]
    )
    return jsonify({"ok": True})


@app.post("/api/geo/batch")
@login_required
def api_geo_batch():
    ips = request.get_json().get("ips", [])
    return jsonify(get_ip_geo_batch(ips))
# ===== 规则 API =====

@app.get("/api/rules")
@login_required
def api_rules():
    return jsonify([dict(r) for r in get_rules()])


@app.post("/api/rules")
@login_required
def api_add_rule():
    data = request.get_json()
    add_rule(data["name"], data["target"], data["pattern"], data.get("desc", ""))
    sync_rules_to_redis()
    return jsonify({"ok": True})


@app.put("/api/rules/<int:rule_id>")
@login_required
def api_edit_rule(rule_id):
    data = request.get_json()
    conn = get_db()
    conn.execute(
        "UPDATE rules SET name=?, target=?, pattern=?, desc=? WHERE id=?",
        (data["name"], data["target"], data["pattern"], data.get("desc", ""), rule_id)
    )
    conn.commit()
    conn.close()
    sync_rules_to_redis()
    return jsonify({"ok": True})


@app.delete("/api/rules/<int:rule_id>")
@login_required
def api_delete_rule(rule_id):
    delete_rule(rule_id)
    sync_rules_to_redis()
    return jsonify({"ok": True})


# ===== 白名单 API =====

@app.get("/api/whitelist")
@login_required
def api_whitelist():
    return jsonify([dict(r) for r in get_whitelist()])


@app.post("/api/whitelist")
@login_required
def api_add_whitelist():
    data = request.get_json()
    add_whitelist(data["type"], data["value"])
    sync_whitelist_to_redis()
    return jsonify({"ok": True})


@app.delete("/api/whitelist/<int:wl_id>")
@login_required
def api_delete_whitelist(wl_id):
    delete_whitelist(wl_id)
    sync_whitelist_to_redis()
    return jsonify({"ok": True})


# ===== 日志 API =====

@app.get("/api/logs")
@login_required
def api_logs():
    page = request.args.get("page", 1, type=int)
    ip = request.args.get("ip", "")
    rule = request.args.get("rule", "")
    rows, total = get_logs(page=page, ip_filter=ip or None, rule_filter=rule or None)
    return jsonify({
        "logs": [dict(r) for r in rows],
        "total": total,
    })
    

if __name__ == "__main__":
    app.run(debug=False, host="0.0.0.0", port=5000)
