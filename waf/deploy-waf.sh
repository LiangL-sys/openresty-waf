#!/bin/bash
# ============================================================
# WAF 一键部署脚本
# 用法: chmod +x deploy-waf.sh && sudo ./deploy-waf.sh
# ============================================================
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}============================================${NC}"
echo -e "${CYAN}   WAF 一键部署脚本${NC}"
echo -e "${CYAN}============================================${NC}"
echo ""

# ---- 询问配置 ----
read -p "后端服务器地址 (例: 192.168.1.100:8080): " BACKEND
read -p "WAF 管理员密码 (默认 admin123): " ADMIN_PWD
ADMIN_PWD=${ADMIN_PWD:-admin123}
read -p "是否安装 Flask 管理后台? (y/n, 默认 y): " INSTALL_ADMIN
INSTALL_ADMIN=${INSTALL_ADMIN:-y}

echo ""
echo -e "${GREEN}后端: $BACKEND${NC}"
echo -e "${GREEN}管理密码: $ADMIN_PWD${NC}"
echo -e "${GREEN}管理后台: $INSTALL_ADMIN${NC}"
echo ""

read -p "确认开始部署? (y/n): " CONFIRM
if [ "$CONFIRM" != "y" ]; then echo "取消"; exit 0; fi

# ---- 安装系统依赖 ----
echo -e "${CYAN}[1/5] 安装系统依赖...${NC}"
yum install -y epel-release 2>/dev/null || true
yum install -y openresty redis python3 python3-pip 2>/dev/null || true
systemctl enable --now redis

# ---- 部署 WAF 核心 ----
echo -e "${CYAN}[2/5] 部署 WAF 核心...${NC}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# 确保目录存在
mkdir -p /usr/local/openresty/nginx/lua

# 如果脚本同级目录有 waf.lua 就复制，否则用内置版本
if [ -f "$SCRIPT_DIR/lua/waf.lua" ]; then
    cp "$SCRIPT_DIR/lua/waf.lua" /usr/local/openresty/nginx/lua/waf.lua
else
    echo -e "${RED}错误: 未找到 lua/waf.lua，请将脚本放在 WAF 项目根目录${NC}"
    exit 1
fi

# ---- 生成 nginx 配置 ----
echo -e "${CYAN}[3/5] 生成 nginx 配置...${NC}"

BACKEND_IP=$(echo "$BACKEND" | cut -d: -f1)
BACKEND_PORT=$(echo "$BACKEND" | cut -d: -f2)

cat > /usr/local/openresty/nginx/conf/nginx.conf << NGINXEOF
worker_processes auto;
error_log logs/error.log info;
pid logs/nginx.pid;

events {
    worker_connections 2048;
}

http {
    include mime.types;
    default_type application/octet-stream;

    # 日志格式（带 WAF 标记）
    log_format waf '\$remote_addr - \$remote_user [\$time_local] '
                   '"\$request" \$status \$body_bytes_sent '
                   '"\$http_referer" "\$http_user_agent"';

    access_log logs/access.log waf;

    sendfile on;
    keepalive_timeout 65;
    client_max_body_size 20m;

    server {
        listen 80;
        server_name _;

        # ===== WAF 接入点 =====
        access_by_lua_file lua/waf.lua;

        # 代理到真实后端
        location / {
            proxy_pass http://${BACKEND_IP}:${BACKEND_PORT};
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_connect_timeout 5s;
            proxy_read_timeout 30s;
        }
    }
}
NGINXEOF

# ---- 部署 Flask 后台（可选） ----
if [ "$INSTALL_ADMIN" = "y" ]; then
    echo -e "${CYAN}[4/5] 部署 Flask 管理后台...${NC}"
    pip3 install flask redis 2>/dev/null

    # 复制 admin 目录
    if [ -d "$SCRIPT_DIR/admin" ]; then
        cp -r "$SCRIPT_DIR/admin" /usr/local/openresty/nginx/app
    else
        echo -e "${RED}错误: 未找到 admin/ 目录${NC}"
        exit 1
    fi

    # 写入密码到 app.py
    sed -i "s/ADMIN_PASSWORD = .*/ADMIN_PASSWORD = \"$ADMIN_PWD\"/" /usr/local/openresty/nginx/app/app.py

    # 创建 systemd 服务
    cat > /etc/systemd/system/waf-admin.service << SYSTEMDEOF
[Unit]
Description=WAF Flask Admin
After=network.target redis

[Service]
Type=simple
User=root
WorkingDirectory=/usr/local/openresty/nginx/app
Environment=FLASK_APP=app.py
ExecStart=python3 -m flask run --host=127.0.0.1 --port=5000
Restart=always

[Install]
WantedBy=multi-user.target
SYSTEMDEOF

    systemctl daemon-reload
    systemctl enable --now waf-admin
    echo -e "${GREEN}管理后台已启动: http://WAF服务器IP:5000${NC}"
fi

# ---- 启动 OpenResty ----
echo -e "${CYAN}[5/5] 启动 WAF...${NC}"

# 初始化 Redis 默认值
redis-cli set waf:enabled 1 2>/dev/null
redis-cli set waf:mode block 2>/dev/null

systemctl enable openresty 2>/dev/null || true
openresty -t && openresty -s reload 2>/dev/null || openresty

echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}   WAF 部署完成！${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "  WAF 入口:    http://\$(hostname -I | awk '{print \$1}')"
echo -e "  后端地址:    $BACKEND"
echo -e "  管理后台:    http://\$(hostname -I | awk '{print \$1}'):5000"
echo -e "  管理密码:    $ADMIN_PWD"
echo ""
