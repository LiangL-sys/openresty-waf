-- ============================================================
-- waf.lua — OpenResty Web Application Firewall
-- 部署: access_by_lua_file lua/waf.lua;
-- ============================================================

-- ============================================================
-- [1] 配置区 — 从 Redis 读取

local redis = require "resty.redis"
local cjson = require "cjson.safe"

local function redis_connect()
    local red = redis:new()
    red:set_timeout(100)          -- 100ms 超时
    local ok, err = red:connect("127.0.0.1", 6379)
    if not ok then
        ngx.log(ngx.ERR, "WAF: Redis 连接失败: ", err)
        return nil
    end
    return red
end

local function redis_get(red, key)
    local val, err = red:get(key)
    if err then
        ngx.log(ngx.ERR, "WAF: Redis GET ", key, " 失败: ", err)
    end
    return val
end

local red = redis_connect()

-- 读 WAF 开关
local WAF_ENABLED = true
if red then
    local val = redis_get(red, "waf:enabled")
    if val == "0" then WAF_ENABLED = false end
end

-- 读 WAF 模式
local WAF_MODE = "block"
if red then
    local val = redis_get(red, "waf:mode")
    if val then WAF_MODE = val end
end

-- 读 CC 防护配置
local CC_ENABLED = true
local CC_THRESHOLD = 100     -- 窗口内最大请求数
local CC_WINDOW = 10          -- 时间窗口（秒）
if red then
    local cc_enabled = redis_get(red, "waf:cc_enabled")
    if cc_enabled == "0" then CC_ENABLED = false end
    local cc_threshold = redis_get(red, "waf:cc_threshold")
    if cc_threshold then CC_THRESHOLD = tonumber(cc_threshold) end
    local cc_window = redis_get(red, "waf:cc_window")
    if cc_window then CC_WINDOW = tonumber(cc_window) end
end

-- 日志配置
local LOG_DIR    = "/tmp/waf_logs/"
local LOG_FILE   = LOG_DIR .. "waf_attack.log"
os.execute("mkdir -p " .. LOG_DIR)

-- 共享内存（CC 频率统计）
local waf_dict = ngx.shared.waf_dict

-- ============================================================
-- [2] 白名单区 — 从 Redis 读取
-- ============================================================
local IP_WHITELIST = {}
local URI_WHITELIST = {}

if red then
    local wl_json = redis_get(red, "waf:whitelist")
    if wl_json then
        local wl = cjson.decode(wl_json)
        if type(wl) == "table" then
            for _, item in ipairs(wl) do
                if item.type == "ip" then
                    IP_WHITELIST[#IP_WHITELIST + 1] = item.value
                elseif item.type == "uri" then
                    URI_WHITELIST[#URI_WHITELIST + 1] = item.value
                end
            end
        end
    end
end

-- ============================================================
-- [3] 规则库 — 从 Redis 读取
-- target 可选: "uri" | "args" | "header" | "cookie" | "body" | "ua" | "all"
-- ============================================================
local RULES = {}

if red then
    local rules_json = redis_get(red, "waf:rules")
    if rules_json then
        local decoded = cjson.decode(rules_json)
        if type(decoded) == "table" then
            RULES = decoded
        end
    end
end

-- Redis 连不上时的本地兜底规则
if #RULES == 0 then
    RULES = {
        { name = "sql_union_select",       target = "args", pattern = [[union\s+select]],          desc = "SQL联合查询" },
        { name = "sql_or_digit",           target = "args", pattern = [[\sor\s+\d+\s*=\s*\d+]],   desc = "SQL永真数字" },
        { name = "sql_or_string",          target = "args", pattern = [[\sor\s+['\"][^'\"]+['\"]\s*=\s*['\"]\w+['\"]?]], desc = "SQL永真字符串" },
        { name = "sql_sleep",              target = "args", pattern = [[sleep\s*\(\s*\d+\s*\)]],  desc = "SQL盲注延时" },
        { name = "xss_script_tag",         target = "args", pattern = [[<script[>\s]],            desc = "XSS script标签" },
        { name = "xss_onevent",            target = "args", pattern = [[on\w+\s*=\s*]],           desc = "XSS事件注入" },
        { name = "cmd_cat_etc",            target = "args", pattern = [[cat\s+/etc/]],            desc = "读取系统文件" },
        { name = "cmd_wget_curl",          target = "args", pattern = [[(wget|curl)\s+http]],     desc = "命令下载文件" },
        { name = "path_dotdot",            target = "uri",  pattern = [[\.\./]],                  desc = "目录穿越" },
        { name = "path_etc_passwd",        target = "uri",  pattern = [[/etc/passwd]],            desc = "读取passwd" },
        { name = "scanner_sqlmap",         target = "ua",   pattern = [[sqlmap]],                 desc = "sqlmap扫描器" },
        { name = "scanner_nikto",          target = "ua",   pattern = [[nikto]],                  desc = "nikto扫描器" },
        { name = "generic_eval",           target = "all",  pattern = [[eval\s*\(]],              desc = "代码执行" },
    }
end

-- ============================================================
-- [4] 工具函数
-- ============================================================

-- HTML 转义
local function escape_html(s)
    s = string.gsub(s, "&", "&amp;")
    s = string.gsub(s, "<", "&lt;")
    s = string.gsub(s, ">", "&gt;")
    s = string.gsub(s, '"', "&quot;")
    s = string.gsub(s, "'", "&#39;")
    return s
end

-- 写入攻击日志到文件
local function write_log(msg)
    local f = io.open(LOG_FILE, "a")
    if f then
        f:write(os.date("%Y-%m-%d %H:%M:%S") .. " " .. msg .. "\n")
        f:close()
    end
end

-- 将 args table 的 key=value 拼成一个字符串，value 先 URL 解码
local function flatten_args(args)
    if type(args) ~= "table" then return "" end
    local parts = {}
    for k, v in pairs(args) do
        local val = v
        if type(v) == "string" then
            val = ngx.unescape_uri(v)  -- URL 解码，防止 %27 绕过
        end
        parts[#parts + 1] = k .. "=" .. tostring(val)
    end
    return table.concat(parts, "&")
end

-- CC 频率检查：同一 IP 在时间窗口内请求数超过阈值返回 true
local function cc_check(client_ip)
    if not waf_dict then return false end
    local now = ngx.time()
    local key = "cc:" .. client_ip
    local count = waf_dict:get(key)
    if not count then
        waf_dict:set(key, 1, CC_WINDOW)
        return false
    end
    local new_count = waf_dict:incr(key, 1)
    if new_count and new_count > CC_THRESHOLD then
        return true
    end
    return false
end

-- ============================================================
-- [5] 请求解析
-- ============================================================

-- 提取请求各维度数据，返回一个 table
local function parse_request()
    local req = {}

    -- URI
    req.uri = ngx.var.uri

    -- GET 参数 (扁平化为字符串)
    local get_args = ngx.req.get_uri_args()
    req.get_args_str = flatten_args(get_args)

    -- Header
    local headers = ngx.req.get_headers()
    req.headers = headers
    req.user_agent = headers["user-agent"] or ""
    req.host = headers["host"] or ""

    -- 所有 header 值拼接
    local header_parts = {}
    for k, v in pairs(headers) do
        header_parts[#header_parts + 1] = k .. ":" .. tostring(v)
    end
    req.headers_str = table.concat(header_parts, "\n")

    -- Cookie
    req.cookie = ngx.var.http_cookie or ""

    -- POST Body
    ngx.req.read_body()
    local body_data = ngx.req.get_body_data()
    req.body = body_data or ""

    -- POST 参数（如有表单提交）
    local post_args = ngx.req.get_post_args()
    if post_args then
        local post_parts = {}
        for k, v in pairs(post_args) do
            local val = v
            if type(v) == "string" then
                val = ngx.unescape_uri(v)
            end
            post_parts[#post_parts + 1] = k .. "=" .. tostring(val)
        end
        req.post_args_str = table.concat(post_parts, "&")
    else
        req.post_args_str = ""
    end

    -- 客户端 IP
    req.client_ip = ngx.var.remote_addr

    return req
end

-- ============================================================
-- [6] 检测函数
-- ============================================================

-- 根据 target 获取对应的待检测字符串
local function get_target_data(req, target)
    if target == "uri" then
        return req.uri
    elseif target == "args" then
        return req.get_args_str .. " " .. req.post_args_str
    elseif target == "header" then
        return req.headers_str
    elseif target == "cookie" then
        return req.cookie
    elseif target == "body" then
        return req.body
    elseif target == "ua" then
        return req.user_agent
    elseif target == "all" then
        -- 拼接所有维度
        return req.uri .. " "
            .. req.get_args_str .. " "
            .. req.post_args_str .. " "
            .. req.headers_str .. " "
            .. req.cookie .. " "
            .. req.body
    end
    return ""
end

-- 核心检测: 遍历规则库，对每条规则用 ngx.re.find 做正则匹配
-- 返回第一个命中的规则和匹配到的片段，未命中返回 nil
local function detect_attack(req)
    for _, rule in ipairs(RULES) do
        local data = get_target_data(req, rule.target)
        if data ~= "" then
            local from, to = ngx.re.find(data, rule.pattern, "jo")
            if from then
                return rule, data:sub(from, to)
            end
        end
    end
    return nil
end

-- ============================================================
-- [7] 拦截处理
-- ============================================================

local function handle_attack(rule, matched, req)
    -- 构造日志消息
    local log_msg = string.format(
        "[%s] IP=%s URI=%s UA=%s HIT=%s MATCHED=\"%s\"",
        rule.name, req.client_ip, req.uri, req.user_agent, rule.desc, matched
    )

    -- 用 ngx API 写 error log
    ngx.log(ngx.ERR, "WAF blocked: ", log_msg)

    -- 写入独立攻击日志
    write_log(log_msg)

    -- 写入 Redis 攻击日志队列（Flask 后台消费）
    if red then
        local log_entry = cjson.encode({
            rule_name = rule.name,
            client_ip = req.client_ip,
            uri = req.uri,
            user_agent = req.user_agent,
            matched = matched,
            time = os.date("%Y-%m-%d %H:%M:%S"),
        })
        red:lpush("waf:attack_logs", log_entry)
    end

    -- "block" 模式下阻断，返回美观的拦截页面
    if WAF_MODE == "block" then
        local now = os.date("%Y-%m-%d %H:%M:%S")
        local safe_uri = escape_html(req.uri or "/")
        local safe_ua = escape_html(req.user_agent or "")
        local safe_matched = escape_html(matched or "")
        local safe_desc = escape_html(rule.desc or rule.name)

        ngx.status = 403
        ngx.header["Content-Type"] = "text/html; charset=utf-8"
        ngx.say([[
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>403 - 请求已被拦截</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#0f1923;color:#cdd6e0;display:flex;justify-content:center;align-items:center;min-height:100vh;padding:20px}
.card{background:#1a2733;border:1px solid #31424e;border-radius:16px;padding:40px 48px;max-width:600px;width:100%}
.icon{width:56px;height:56px;background:rgba(239,83,80,0.12);border-radius:50%;display:flex;align-items:center;justify-content:center;margin-bottom:20px;font-size:28px}
h2{font-size:22px;font-weight:600;margin-bottom:8px;color:#e6edf5}
.subtitle{color:#6b7d8e;font-size:14px;margin-bottom:28px}
.info-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:28px}
.info-item{background:#0f1923;border-radius:8px;padding:14px 16px}
.info-item .label{font-size:11px;color:#6b7d8e;text-transform:uppercase;letter-spacing:0.5px;margin-bottom:4px}
.info-item .value{font-size:14px;color:#cdd6e0;word-break:break-all}
.info-item.full{grid-column:1/-1}
.badge{display:inline-block;padding:2px 10px;border-radius:12px;font-size:12px;font-weight:600;background:rgba(239,83,80,0.15);color:#ef5350}
.note{margin-top:28px;padding:14px 18px;background:rgba(79,195,247,0.06);border:1px solid rgba(79,195,247,0.15);border-radius:10px;color:#8899aa;font-size:13px;display:flex;align-items:flex-start;gap:10px;line-height:1.6}
.note .dot{display:inline-block;width:6px;height:6px;background:#4fc3f7;border-radius:50%;margin-top:7px;flex-shrink:0}
</style>
</head>
<body>
<div class="card">
    <div class="icon">&#128737;</div>
    <h2>请求已被 WAF 拦截</h2>
    <p class="subtitle">您的请求包含可疑内容，已被 Web 应用防火墙阻止</p>
    <div class="info-grid">
        <div class="info-item">
            <div class="label">拦截时间</div>
            <div class="value">]] .. now .. [[</div>
        </div>
        <div class="info-item">
            <div class="label">攻击类型</div>
            <div class="value"><span class="badge">]] .. safe_desc .. [[</span></div>
        </div>
        <div class="info-item">
            <div class="label">来源 IP</div>
            <div class="value">]] .. (req.client_ip or "-") .. [[</div>
        </div>
        <div class="info-item">
            <div class="label">请求路径</div>
            <div class="value">]] .. safe_uri .. [[</div>
        </div>
        <div class="info-item full">
            <div class="label">命中特征</div>
            <div class="value" style="font-family:monospace;color:#ef5350;">]] .. safe_matched .. [[</div>
        </div>
        <div class="info-item full">
            <div class="label">User-Agent</div>
            <div class="value" style="font-size:12px;color:#6b7d8e;">]] .. safe_ua .. [[</div>
        </div>
    </div>
    <div class="note">
        <span class="dot"></span>
        如果您认为此请求属于误拦，请联系管理员并提供以上信息，以便我们排查并优化规则。
    </div>
</div>
</body>
</html>]])
        ngx.exit(ngx.HTTP_FORBIDDEN)
    end
end

-- ============================================================
-- [8] 主流程
-- ============================================================

-- WAF 总开关
if not WAF_ENABLED then
    return
end

-- 解析请求
local req = parse_request()

-- IP 白名单检查
local in_whitelist = false
for _, ip in ipairs(IP_WHITELIST) do
    if ip == req.client_ip then
        in_whitelist = true
        break
    end
end
if in_whitelist then
    return
end

-- URI 白名单检查
for _, prefix in ipairs(URI_WHITELIST) do
    if string.sub(req.uri, 1, #prefix) == prefix then
        return
    end
end

-- CC 频率检查
if CC_ENABLED and cc_check(req.client_ip) then
    ngx.status = ngx.HTTP_TOO_MANY_REQUESTS  -- 429
    ngx.header["Content-Type"] = "text/html; charset=utf-8"
    ngx.say([[
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>429 - 请求过于频繁</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#0f1923;color:#cdd6e0;display:flex;justify-content:center;align-items:center;min-height:100vh;padding:20px}
.card{background:#1a2733;border:1px solid #31424e;border-radius:16px;padding:40px 48px;max-width:540px;width:100%;text-align:center}
.icon{font-size:48px;margin-bottom:16px}
h2{font-size:22px;font-weight:600;margin-bottom:8px;color:#e6edf5}
p{color:#6b7d8e;font-size:14px;line-height:1.8}
.highlight{color:#ffb74d;font-weight:600}
.note{margin-top:20px;padding:14px 18px;background:rgba(79,195,247,0.06);border:1px solid rgba(79,195,247,0.15);border-radius:10px;color:#8899aa;font-size:13px;line-height:1.6}
</style>
</head>
<body>
<div class="card">
    <div class="icon">&#128683;</div>
    <h2>请求过于频繁</h2>
    <p>您的 IP <span class="highlight">]] .. (req.client_ip or "unknown") .. [[</span></p>
    <p>在 <span class="highlight">]] .. CC_WINDOW .. [[ 秒</span>内发送了超过 <span class="highlight">]] .. CC_THRESHOLD .. [[ 次</span>请求</p>
    <div class="note">请稍后再试。如确需高频访问，请联系管理员调整限制。</div>
</div>
</body>
</html>]])
    ngx.exit(ngx.HTTP_TOO_MANY_REQUESTS)
end

-- 执行检测
local rule, matched = detect_attack(req)
if rule then
    handle_attack(rule, matched, req)
end

-- 归还 Redis 连接到连接池
if red then
    red:set_keepalive(1000, 20)
end

-- 未命中任何规则，正常放行
