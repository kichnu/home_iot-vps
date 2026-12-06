# IoT Gateway

Flask-based authentication proxy for IoT devices accessible through WireGuard VPN.

## Requirements

- Python 3.10+
- Nginx (SSL termination, device proxy)
- WireGuard (VPN tunnel to IoT devices)

## Installation

```bash
# Clone repository
git clone <repo-url> /opt/home-iot
cd /opt/home-iot

# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Create data directories
mkdir -p data/database data/logs
```

## Configuration

Create `.env` file:

```bash
cp .env.example .env
nano .env
```

Required variables:
```
WATER_SYSTEM_ADMIN_PASSWORD=<secure_password>
WATER_SYSTEM_SECRET_KEY=<random_64_char_hex>
```

Optional:
```
WATER_SYSTEM_SESSION_TIMEOUT=30
WATER_SYSTEM_MAX_FAILED_ATTEMPTS=8
WATER_SYSTEM_LOCKOUT_DURATION=1
```

Generate secret key:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

## Systemd Service

The app runs on Flask's built-in threaded server, bound to `127.0.0.1` only; Nginx is the single
public entry point. Gunicorn is not used: there is one admin user, and `flask-limiter` keeps its
counters in process memory, so a single process is required anyway.

Create `/etc/systemd/system/home-iot.service`:

```ini
[Unit]
Description=IoT Gateway (Flask auth proxy)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=<user>
Group=<user>
WorkingDirectory=/opt/home-iot
EnvironmentFile=/opt/home-iot/.env
ExecStart=/opt/home-iot/.venv/bin/python /opt/home-iot/app.py
Restart=on-failure
RestartSec=5

# Hardening
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/home-iot/data

[Install]
WantedBy=multi-user.target
```

`.env` must be readable only by the service user (`chmod 600`).

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now home-iot
journalctl -u home-iot -f
```

## Nginx Configuration

Sketch of `/etc/nginx/sites-available/home-iot` (TLS lines are added by `certbot --nginx`):

```nginx
server {
    server_name app.example.com;

    # Flask app: login, dashboard, session/health/WebAuthn APIs
    location / {
        proxy_pass http://127.0.0.1:5001;
        proxy_set_header Host $http_host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Session check used by auth_request (exempt from rate limiting in Flask)
    location = /api/auth-check {
        internal;
        proxy_pass http://127.0.0.1:5001/api/auth-check;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Cookie $http_cookie;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
    }

    # Expired session: browser navigation goes to the login page, but background
    # requests (fetch/XHR polling from device dashboards) get a plain 401.
    # Redirecting them would make every poll load /login and exhaust its rate limit.
    location @login_redirect {
        if ($http_sec_fetch_mode ~ ^(cors|no-cors|same-origin|websocket)$) {
            return 401;
        }
        return 302 /login?next=$request_uri;
    }

    # One block per device (WireGuard -> LAN), keep in sync with device_config.py
    location /device/my_device/ {
        include snippets/home-iot-device.conf;
        proxy_pass http://192.168.10.X:80/;
    }

    location @device_offline {
        default_type text/html;
        return 503 '<!DOCTYPE html><html><body><h1>Device offline</h1><a href="/dashboard">Back</a></body></html>';
    }

    access_log /var/log/nginx/home-iot.access.log;
    error_log /var/log/nginx/home-iot.error.log;
}
```

Shared device settings in `/etc/nginx/snippets/home-iot-device.conf`. Every device location must
include it, because it carries the `auth_request` check:

```nginx
auth_request /api/auth-check;
error_page 401 = @login_redirect;

proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_http_version 1.1;

proxy_connect_timeout 10s;
proxy_send_timeout 30s;
proxy_read_timeout 30s;

proxy_intercept_errors on;
error_page 502 503 504 = @device_offline;
```

Do not add a generic `location /api/` or unauthenticated `/device/*/health` locations: all `/api/*`
paths belong to the Flask app (`location /`), and device health is checked by the app directly.
Security headers (`nosniff`, `X-Frame-Options`, `Referrer-Policy`) are set by Flask, not Nginx.

Set `server_tokens off;` in `/etc/nginx/nginx.conf`.

```bash
sudo nginx -t && sudo systemctl reload nginx
```

## Adding Devices

Edit `device_config.py`:

```python
DEVICE_TYPES = {
    'my_device': {
        'name': 'My Device',
        'description': 'Device description',
        'icon': '',
        'color': '#3498db'
    }
}

DEVICE_NETWORK_CONFIG = {
    'my_device': {
        'lan_ip': '192.168.10.X',
        'lan_port': 80,
        'proxy_path': '/device/my_device',
        'has_local_dashboard': True
    }
}
```

## Endpoints

| Endpoint | Description |
|----------|-------------|
| `/login` | Login page |
| `/dashboard` | Device dashboard |
| `/logout` | End session |
| `/health` | Health check |
| `/api/auth-check` | Nginx auth_request |
| `/api/session-info` | Session details |
| `/api/device-health/<type>` | Device connectivity |
