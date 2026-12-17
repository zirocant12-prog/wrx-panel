import hashlib
import hmac
import os
import random
import re
import string
from datetime import datetime, timedelta
import requests
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

FIREBASE_URL = os.environ.get("FIREBASE_URL", "https://wrx-login-ed767-default-rtdb.firebaseio.com")
TAMPER_SECRET = os.environ.get("TAMPER_SECRET", "WRX_CODM_ANTI_TAMPER_SECRET_2026_NDWRX")


def generate_wrx_key():
    letters = "".join(random.choices(string.ascii_uppercase, k=2))
    digits = "".join(random.choices(string.digits, k=4))
    return f"WRX-CODM-{letters}{digits}"


def format_dt(dt_obj):
    return dt_obj.strftime("%m/%d/%Y %I:%M %p")


def sanitize_firebase_key(val: str) -> str:
    cleaned = re.sub(r"[.$#\[\]/\s]+", "_", (val or "").strip())
    return cleaned[:64] if cleaned else "unknown_user"


def sign_payload(message: str) -> str:
    return hmac.new(
        TAMPER_SECRET.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def record_activity(action: str, detail: str = ""):
    try:
        now = datetime.now()
        entry = {
            "action": str(action or "Action"),
            "detail": str(detail or ""),
            "at": format_dt(now),
            "ts": int(now.timestamp() * 1000),
        }
        requests.post(f"{FIREBASE_URL}/activity_logs.json", json=entry, timeout=8)
    except Exception:
        pass


def get_recent_logs(limit: int = 25):
    try:
        res = requests.get(f"{FIREBASE_URL}/activity_logs.json", timeout=8)
        raw = res.json() if res.status_code == 200 and res.json() else {}
        items = []
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(v, dict):
                    items.append({
                        "id": k,
                        "action": v.get("action") or "",
                        "detail": v.get("detail") or "",
                        "at": v.get("at") or "",
                        "ts": int(v.get("ts") or 0),
                    })
        items.sort(key=lambda x: x.get("ts", 0), reverse=True)
        return items[:limit]
    except Exception:
        return []


def normalize_key_record(raw_key: str, item: dict) -> dict:
    if not isinstance(item, dict):
        item = {}
    users_raw = item.get("users")
    users_dict = users_raw if isinstance(users_raw, dict) else {}

    clean_users = {}
    for uk, uv in users_dict.items():
        if isinstance(uv, dict):
            try:
                kicked_at = int(uv.get("kicked_at") or 0)
            except (TypeError, ValueError):
                kicked_at = 0

            try:
                last_seen_ts = int(uv.get("last_seen_timestamp") or 0)
            except (TypeError, ValueError):
                last_seen_ts = 0

            clean_users[uk] = {
                "user": uv.get("user") or uk,
                "device_id": uv.get("device_id") or "",
                "pkg": uv.get("pkg") or "",
                "status": uv.get("status") or "active",
                "kicked_at": kicked_at,
                "message": uv.get("message") or "",
                "message_id": uv.get("message_id") or "",
                "is_broadcast": bool(uv.get("is_broadcast", False)),
                "last_seen": uv.get("last_seen") or "",
                "last_seen_timestamp": last_seen_ts,
            }

    try:
        max_users = int(item.get("max_users", 1))
        if max_users < 1:
            max_users = 1
    except (TypeError, ValueError):
        max_users = 1

    try:
        exp_ts = int(item.get("expires_timestamp") or 0)
    except (TypeError, ValueError):
        exp_ts = 0

    return {
        "key": item.get("key") or raw_key,
        "label": str(item.get("label") or ""),
        "status": item.get("status", "active"),
        "created_at": item.get("created_at", ""),
        "expires_at": item.get("expires_at", ""),
        "expires_timestamp": exp_ts,
        "max_users": max_users,
        "users": clean_users,
    }


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WRX PANEL</title>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #040507;
            --surface: rgba(13, 16, 22, 0.9);
            --surface-2: rgba(255, 255, 255, 0.035);
            --surface-3: rgba(255, 255, 255, 0.065);
            --line: rgba(255, 255, 255, 0.1);
            --line-strong: rgba(255, 255, 255, 0.26);
            --ink: #f8fafc;
            --ink-dim: #cbd5e1;
            --ink-muted: #7c879c;
            --emerald: #34d399;
            --rose: #fb7185;
            --amber: #fbbf24;
            --sky: #38bdf8;
            --spring: cubic-bezier(0.22, 1, 0.36, 1);
            --snap: cubic-bezier(0.16, 1, 0.3, 1);
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Plus Jakarta Sans', sans-serif;
        }

        body {
            background: var(--bg);
            color: var(--ink);
            min-height: 100vh;
            padding: 22px 14px 72px;
            background-image:
                radial-gradient(ellipse 70% 42% at 50% -6%, rgba(255, 255, 255, 0.09), transparent 70%),
                radial-gradient(circle at 8% 78%, rgba(56, 189, 248, 0.045), transparent 38%),
                radial-gradient(circle at 92% 84%, rgba(255, 255, 255, 0.04), transparent 40%);
        }

        .container {
            width: 100%;
            max-width: 1020px;
            margin: 0 auto;
            display: flex;
            flex-direction: column;
            gap: 16px;
        }

        @keyframes riseIn {
            0% {
                opacity: 0;
                transform: translateY(16px) scale(0.985);
            }
            100% {
                opacity: 1;
                transform: translateY(0) scale(1);
            }
        }

        @keyframes slideOpen {
            0% {
                opacity: 0;
                transform: translateY(-8px);
            }
            100% {
                opacity: 1;
                transform: translateY(0);
            }
        }

        @keyframes beat {
            0%, 100% { transform: scale(1); opacity: 1; }
            50% { transform: scale(1.32); opacity: 0.6; }
        }

        .header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            padding: 18px 20px;
            border-radius: 20px;
            background: linear-gradient(145deg, rgba(18, 22, 30, 0.94), rgba(9, 11, 16, 0.94));
            border: 1px solid var(--line);
            box-shadow: 0 18px 44px rgba(0, 0, 0, 0.5), inset 0 1px 0 rgba(255, 255, 255, 0.08);
            animation: riseIn 0.5s var(--spring) both;
        }

        .brand-left {
            min-width: 0;
            flex: 1;
        }

        .brand-title {
            font-size: 20px;
            font-weight: 800;
            letter-spacing: 2.5px;
            text-transform: uppercase;
            background: linear-gradient(95deg, #ffffff 0%, #e2e8f0 55%, #94a3b8 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            line-height: 1.15;
        }

        .brand-meta {
            font-size: 11.5px;
            color: var(--ink-muted);
            margin-top: 4px;
            font-family: 'JetBrains Mono', monospace;
        }

        .status-chip {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 7px 12px;
            border-radius: 999px;
            font-size: 11px;
            font-weight: 600;
            color: var(--ink-dim);
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--line);
            white-space: nowrap;
            flex-shrink: 0;
        }

        .pulse-dot {
            width: 7px;
            height: 7px;
            border-radius: 50%;
            background: var(--emerald);
            box-shadow: 0 0 10px var(--emerald);
            animation: beat 2s infinite ease-in-out;
        }

        .metrics-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 12px;
            animation: riseIn 0.55s var(--spring) both;
        }

        .metric-card {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: 18px;
            padding: 15px 16px;
            display: flex;
            flex-direction: column;
            gap: 6px;
            transition: transform 0.24s var(--spring), border-color 0.2s var(--snap);
        }

        .metric-card:hover {
            transform: translateY(-2px);
            border-color: var(--line-strong);
        }

        .metric-label {
            font-size: 10.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.85px;
            color: var(--ink-muted);
        }

        .metric-value {
            font-family: 'JetBrains Mono', monospace;
            font-size: 21px;
            font-weight: 700;
        }

        .c-ok { color: var(--emerald); }
        .c-sky { color: var(--sky); }
        .c-warn { color: var(--rose); }

        .panel {
            background: var(--surface);
            border: 1px solid var(--line);
            border-radius: 20px;
            padding: 20px;
            box-shadow: 0 16px 40px rgba(0, 0, 0, 0.35), inset 0 1px 0 rgba(255, 255, 255, 0.05);
            animation: riseIn 0.6s var(--spring) both;
        }

        .panel-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            margin-bottom: 14px;
            flex-wrap: wrap;
        }

        .panel-title {
            font-size: 15px;
            font-weight: 700;
            letter-spacing: 0.2px;
        }

        .panel-hint {
            font-size: 11.5px;
            color: var(--ink-muted);
            font-family: 'JetBrains Mono', monospace;
        }

        .head-btns {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }

        .broadcast-row {
            display: flex;
            gap: 10px;
            align-items: center;
            flex-wrap: wrap;
        }

        .field {
            display: flex;
            flex-direction: column;
            gap: 6px;
        }

        .field label {
            font-size: 10.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.8px;
            color: var(--ink-muted);
        }

        .control, .picker {
            width: 100%;
            height: 42px;
            padding: 0 13px;
            border-radius: 12px;
            border: 1px solid var(--line);
            background: rgba(4, 6, 9, 0.85);
            color: var(--ink);
            font-size: 13px;
            outline: none;
            color-scheme: dark;
            transition: border-color 0.2s var(--snap), box-shadow 0.2s var(--snap);
        }

        .control:focus, .picker:focus {
            border-color: var(--line-strong);
            box-shadow: 0 0 0 3px rgba(255, 255, 255, 0.07);
        }

        .broadcast-input {
            flex: 1;
            min-width: 220px;
        }

        .preset-bar {
            display: flex;
            align-items: center;
            gap: 7px;
            flex-wrap: wrap;
            margin-top: 12px;
        }

        .preset-tag {
            font-size: 10.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.7px;
            color: var(--ink-muted);
            margin-right: 2px;
        }

        .gen-grid {
            display: grid;
            grid-template-columns: repeat(6, minmax(0, 1fr));
            gap: 10px;
            align-items: end;
        }

        .bulk-batch-box {
            display: none;
            margin-top: 14px;
            padding: 14px;
            border-radius: 14px;
            background: rgba(4, 6, 9, 0.78);
            border: 1px solid var(--line-strong);
            animation: slideOpen 0.28s var(--spring) both;
        }

        .bulk-batch-box.show {
            display: block;
        }

        .bulk-batch-top {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            margin-bottom: 10px;
            flex-wrap: wrap;
        }

        .bulk-batch-title {
            font-size: 12px;
            font-weight: 700;
            color: var(--ink-dim);
        }

        .bulk-area {
            width: 100%;
            min-height: 110px;
            padding: 11px 12px;
            border-radius: 10px;
            border: 1px solid var(--line);
            background: rgba(0, 0, 0, 0.55);
            color: var(--ink);
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            line-height: 1.5;
            resize: vertical;
            outline: none;
        }

        .logs-drawer {
            display: none;
            margin-top: 12px;
            border-top: 1px solid var(--line);
            padding-top: 12px;
            flex-direction: column;
            gap: 8px;
        }

        .logs-drawer.open {
            display: flex;
            animation: slideOpen 0.28s var(--spring) both;
        }

        .log-item {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 10px;
            padding: 10px 12px;
            border-radius: 12px;
            background: rgba(4, 6, 9, 0.75);
            border: 1px solid var(--line);
            font-size: 12px;
        }

        .log-main {
            min-width: 0;
            flex: 1;
        }

        .log-action {
            font-weight: 700;
            color: var(--ink);
        }

        .log-detail {
            color: var(--ink-muted);
            font-size: 11px;
            margin-top: 2px;
            word-break: break-word;
        }

        .log-time {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10.5px;
            color: var(--ink-muted);
            white-space: nowrap;
        }

        .btn {
            height: 36px;
            padding: 0 13px;
            border-radius: 11px;
            border: 1px solid var(--line);
            background: rgba(255, 255, 255, 0.055);
            color: var(--ink);
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            transition: transform 0.2s var(--spring), background 0.18s var(--snap), border-color 0.18s var(--snap);
            white-space: nowrap;
        }

        .btn:hover {
            transform: translateY(-1.5px);
            background: rgba(255, 255, 255, 0.13);
            border-color: var(--line-strong);
        }

        .btn:active {
            transform: scale(0.96);
        }

        .btn-solid {
            height: 42px;
            background: #f8fafc;
            color: #050608;
            border-color: #f8fafc;
            font-weight: 700;
        }

        .btn-solid:hover {
            background: #ffffff;
        }

        .btn-amber {
            background: rgba(251, 191, 36, 0.12);
            border-color: rgba(251, 191, 36, 0.35);
            color: #fde68a;
        }

        .btn-sky {
            background: rgba(56, 189, 248, 0.12);
            border-color: rgba(56, 189, 248, 0.35);
            color: #bae6fd;
        }

        .btn-rose {
            background: rgba(251, 113, 133, 0.12);
            border-color: rgba(251, 113, 133, 0.35);
            color: #fecdd3;
        }

        .btn-xs {
            height: 28px;
            padding: 0 9px;
            font-size: 10.5px;
            border-radius: 8px;
        }

        .toolbar {
            display: grid;
            grid-template-columns: 1fr 200px auto;
            gap: 10px;
            margin-bottom: 14px;
            align-items: center;
        }

        .key-list {
            display: flex;
            flex-direction: column;
            gap: 12px;
        }

        .key-card {
            background: var(--surface-2);
            border: 1px solid var(--line);
            border-radius: 18px;
            padding: 16px;
            display: flex;
            flex-direction: column;
            gap: 12px;
            animation: riseIn 0.45s var(--spring) both;
            transition: border-color 0.2s var(--snap), background 0.2s var(--snap);
        }

        .key-card:hover {
            border-color: rgba(255, 255, 255, 0.22);
            background: var(--surface-3);
        }

        .key-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            flex-wrap: wrap;
        }

        .key-id-wrap {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }

        .key-code {
            font-family: 'JetBrains Mono', monospace;
            font-size: 14px;
            font-weight: 700;
            letter-spacing: 0.6px;
        }

        .note-strip {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }

        .note-input {
            flex: 1;
            min-width: 180px;
            height: 32px;
            padding: 0 10px;
            border-radius: 9px;
            border: 1px solid var(--line);
            background: rgba(4, 6, 9, 0.75);
            color: var(--ink);
            font-size: 12px;
            outline: none;
        }

        .note-input:focus {
            border-color: var(--line-strong);
        }

        .badge {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 4px 10px;
            border-radius: 999px;
            font-size: 10.5px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.6px;
        }

        .badge-ok {
            background: rgba(52, 211, 153, 0.13);
            color: var(--emerald);
            border: 1px solid rgba(52, 211, 153, 0.35);
        }

        .badge-online {
            background: rgba(56, 189, 248, 0.14);
            color: var(--sky);
            border: 1px solid rgba(56, 189, 248, 0.38);
        }

        .badge-idle {
            background: rgba(255, 255, 255, 0.06);
            color: var(--ink-muted);
            border: 1px solid var(--line);
        }

        .badge-bad {
            background: rgba(251, 113, 133, 0.14);
            color: var(--rose);
            border: 1px solid rgba(251, 113, 133, 0.35);
        }

        .badge-exp {
            background: rgba(255, 255, 255, 0.06);
            color: var(--ink-muted);
            border: 1px dashed var(--line);
        }

        .info-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
        }

        .info-box {
            background: rgba(4, 6, 9, 0.72);
            border: 1px solid var(--line);
            border-radius: 13px;
            padding: 12px 14px;
        }

        .info-label {
            font-size: 10px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.7px;
            color: var(--ink-muted);
            margin-bottom: 4px;
        }

        .info-val {
            font-size: 13px;
            font-weight: 600;
        }

        .mini-row {
            display: flex;
            align-items: center;
            gap: 6px;
            margin-top: 9px;
            flex-wrap: wrap;
        }

        .num-input {
            width: 70px;
            height: 28px;
            padding: 0 8px;
            border-radius: 8px;
            border: 1px solid var(--line);
            background: rgba(0, 0, 0, 0.55);
            color: var(--ink);
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            outline: none;
        }

        .key-btns {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }

        .drawer {
            display: none;
            border-top: 1px solid var(--line);
            padding-top: 12px;
            flex-direction: column;
            gap: 10px;
        }

        .drawer.open {
            display: flex;
            animation: slideOpen 0.28s var(--spring) both;
        }

        .drawer-bar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 8px;
            font-size: 12px;
            color: var(--ink-muted);
            flex-wrap: wrap;
        }

        .users-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 10px;
        }

        .user-card {
            background: rgba(4, 6, 9, 0.82);
            border: 1px solid var(--line);
            border-radius: 14px;
            padding: 13px;
            display: flex;
            flex-direction: column;
            gap: 9px;
        }

        .user-top {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 8px;
        }

        .user-title {
            font-family: 'JetBrains Mono', monospace;
            font-size: 13px;
            font-weight: 700;
            word-break: break-all;
        }

        .user-meta {
            font-size: 11px;
            color: var(--ink-muted);
            margin-top: 3px;
            line-height: 1.45;
            word-break: break-all;
        }

        .device-tags {
            display: flex;
            flex-wrap: wrap;
            gap: 5px;
            margin-top: 4px;
        }

        .spec-tag {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--ink-dim);
            background: rgba(255, 255, 255, 0.045);
            border: 1px solid var(--line);
            border-radius: 7px;
            padding: 2px 7px;
            word-break: break-all;
        }

        .msg-preview {
            font-size: 11.5px;
            color: #e2e8f0;
            background: rgba(255, 255, 255, 0.045);
            border: 1px solid var(--line);
            border-radius: 9px;
            padding: 7px 9px;
            word-break: break-word;
        }

        .send-row {
            display: flex;
            gap: 6px;
            align-items: center;
        }

        .msg-field {
            flex: 1;
            min-width: 0;
            height: 30px;
            padding: 0 9px;
            border-radius: 8px;
            border: 1px solid var(--line);
            background: rgba(255, 255, 255, 0.04);
            color: var(--ink);
            font-size: 11.5px;
            outline: none;
        }

        .action-strip {
            display: flex;
            gap: 6px;
            flex-wrap: wrap;
        }

        .empty-state {
            text-align: center;
            padding: 28px 14px;
            color: var(--ink-muted);
            font-size: 13px;
        }

        #toast {
            position: fixed;
            bottom: 24px;
            left: 50%;
            transform: translateX(-50%) translateY(80px) scale(0.95);
            background: #f8fafc;
            color: #040507;
            padding: 10px 18px;
            border-radius: 999px;
            font-size: 12.5px;
            font-weight: 700;
            opacity: 0;
            pointer-events: none;
            transition: transform 0.35s var(--spring), opacity 0.22s var(--snap);
            z-index: 250;
        }

        #toast.show {
            transform: translateX(-50%) translateY(0) scale(1);
            opacity: 1;
        }

        @media (max-width: 920px) {
            .gen-grid {
                grid-template-columns: repeat(3, minmax(0, 1fr));
            }
        }

        @media (max-width: 720px) {
            .gen-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
            .metrics-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }

        @media (max-width: 600px) {
            .gen-grid, .toolbar, .info-grid, .users-grid, .metrics-grid {
                grid-template-columns: 1fr;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div class="brand-left">
                <div class="brand-title">WRX PANEL</div>
                <div class="brand-meta">version 1.1 • made by wrx</div>
            </div>
            <div class="status-chip">
                <span class="pulse-dot"></span>
                <span>Live Sync</span>
            </div>
        </header>

        <section class="metrics-grid">
            <div class="metric-card">
                <span class="metric-label">Issued Keys</span>
                <span class="metric-value" id="mTotalKeys">0</span>
            </div>
            <div class="metric-card">
                <span class="metric-label">Online Now</span>
                <span class="metric-value c-sky" id="mOnlineNow">0</span>
            </div>
            <div class="metric-card">
                <span class="metric-label">Registered Users</span>
                <span class="metric-value c-ok" id="mTotalUsers">0</span>
            </div>
            <div class="metric-card">
                <span class="metric-label">Restricted Users</span>
                <span class="metric-value c-warn" id="mBlockedUsers">0</span>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <span class="panel-title">Maintenance & Broadcast Alert (EXIT Screen)</span>
                <div class="head-btns">
                    <button class="btn btn-xs" id="toggleLogsBtn" onclick="toggleLogsDrawer()">Activity Log ▾</button>
                    <button class="btn btn-xs btn-rose" onclick="clearAllMessages()">Reset All Alerts</button>
                </div>
            </div>
            <div class="broadcast-row">
                <input type="text" id="globalMsgInput" class="control broadcast-input" placeholder="Enter maintenance or notice message (shows EXIT button on user screen)...">
                <button class="btn btn-solid" onclick="sendGlobalBroadcast()">Push to All</button>
            </div>
            <div class="preset-bar">
                <span class="preset-tag">Presets:</span>
                <button class="btn btn-xs" onclick="usePreset('Server is under maintenance. Please exit and try again later.')">Maintenance Lock</button>
                <button class="btn btn-xs" onclick="usePreset('New build released! Please update your script to continue.')">Build Update</button>
                <button class="btn btn-xs" onclick="usePreset('Notice from admin: Your session is currently on hold.')">Session Notice</button>
            </div>

            <div class="logs-drawer" id="logsDrawer">
                <div class="drawer-bar">
                    <span><strong>Live Activity Log</strong> (Recent actions)</span>
                    <button class="btn btn-xs" onclick="loadLogs()">↻ Refresh Log</button>
                </div>
                <div id="logsList">
                    <div class="empty-state">No activity logs yet.</div>
                </div>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <span class="panel-title">Single & Bulk Key Generator</span>
                <span class="panel-hint">WRX-CODM-XXXXXX</span>
            </div>
            <div class="gen-grid">
                <div class="field">
                    <label>Expiry Schedule</label>
                    <input type="datetime-local" id="expDateTime" class="control" required>
                </div>
                <div class="field">
                    <label>Duration Preset</label>
                    <select id="quickPreset" class="picker" onchange="applyPreset()">
                        <option value="custom">Custom Schedule</option>
                        <option value="1h">+1 Hour</option>
                        <option value="1d">+1 Day</option>
                        <option value="7d">+7 Days</option>
                        <option value="30d">+30 Days</option>
                    </select>
                </div>
                <div class="field">
                    <label>Buyer / Key Label</label>
                    <input type="text" id="keyLabelInput" class="control" placeholder="e.g. VIP / Buyer">
                </div>
                <div class="field">
                    <label>Slot Limit / Key</label>
                    <input type="number" id="maxUsers" class="control" min="1" max="9999" value="5" required>
                </div>
                <div class="field">
                    <label>Quantity (Bulk)</label>
                    <input type="number" id="bulkQty" class="control" min="1" max="100" value="1" required>
                </div>
                <div class="field">
                    <button class="btn btn-solid" onclick="createKeys()">+ GENERATE</button>
                </div>
            </div>

            <div class="bulk-batch-box" id="bulkBatchBox">
                <div class="bulk-batch-top">
                    <span class="bulk-batch-title" id="bulkBatchTitle">Generated Keys Batch</span>
                    <div style="display:flex;gap:6px;">
                        <button class="btn btn-xs btn-solid" onclick="copyBatchKeys()">Copy All Keys</button>
                        <button class="btn btn-xs" onclick="closeBatchBox()">Hide</button>
                    </div>
                </div>
                <textarea id="bulkBatchArea" class="bulk-area" readonly></textarea>
            </div>
        </section>

        <section class="panel">
            <div class="panel-head">
                <span class="panel-title">Key Directory (<span id="keyCount">0</span>)</span>
                <div class="head-btns">
                    <button class="btn btn-xs btn-sky" onclick="copyAllExportKeys()">Export Text</button>
                    <button class="btn btn-xs btn-rose" onclick="purgeExpiredKeys()">Purge Expired</button>
                    <button class="btn" onclick="loadKeys()">↻ Sync Now</button>
                </div>
            </div>
            <div class="toolbar">
                <input type="text" id="searchInput" class="control" placeholder="Filter by key, label, user, device ID, or package..." oninput="renderKeys(cachedKeys)">
                <select id="statusFilter" class="picker" onchange="renderKeys(cachedKeys)">
                    <option value="all">All Keys</option>
                    <option value="online_users">Online Users Only</option>
                    <option value="active">Active Keys</option>
                    <option value="blocked">Disabled Keys</option>
                    <option value="expired">Expired Keys</option>
                </select>
                <button class="btn btn-xs" onclick="resetFilters()">Clear Filter</button>
            </div>
            <div class="key-list" id="keysList">
                <div class="empty-state">Syncing keys from database...</div>
            </div>
        </section>
    </div>

    <div id="toast">Updated</div>

    <script>
        let cachedKeys = [];
        let cachedLogs = [];
        let logsOpen = false;
        const openDrawers = new Set();

        function esc(v) {
            return String(v ?? '')
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function safeDomId(str) {
            return String(str ?? '').replace(/[^a-zA-Z0-9_-]/g, '_');
        }

        function toast(msg) {
            const el = document.getElementById('toast');
            el.textContent = msg;
            el.classList.add('show');
            clearTimeout(window.__wrxToastTimer);
            window.__wrxToastTimer = setTimeout(() => el.classList.remove('show'), 2300);
        }

        function usePreset(text) {
            const inp = document.getElementById('globalMsgInput');
            inp.value = text;
            inp.focus();
            toast('Preset inserted');
        }

        function resetFilters() {
            document.getElementById('searchInput').value = '';
            document.getElementById('statusFilter').value = 'all';
            renderKeys(cachedKeys);
        }

        function buildKeyShareText(item) {
            const expText = item.expires_at ? item.expires_at : 'N/A';
            return [
                `ʟɪᴄᴇɴsᴇ: ${item.key}`,
                `ᴇxᴘɪʀᴀᴛɪᴏɴ: ${expText}`,
                `ᴏᴡɴᴇʀ:@NDwrx`,
                `ᴍᴀᴅᴇ ᴋᴇʏ ʙʏ:@NDwrx`,
                ``,
                `ʙᴜʏ ʜᴇʀᴇ:@NDwrx`,
                ``,
                `ᴛᴇʟᴇɢʀᴀᴍ:https://t.me/jokerbuthoker`,
                ``,
                `ᴛᴀʀɢᴇᴛ ɢᴀᴍᴇ ᴄᴀʟʟ ᴏғ ᴅᴜᴛʏ`,
                `ᴠᴇʀsɪᴏɴ 1.6.59`,
                `sᴛᴀᴛᴜs sᴀғᴇ •`,
                `ʙʏᴘᴀss sᴛᴀᴛᴜs sᴜᴘᴇʀ sᴀғᴇ`,
                `Do not message me if you get banned because this is free.`
            ].join('\\n');
        }

        function copyKeyShareText(key) {
            const found = cachedKeys.find(k => k.key === key);
            if (!found) return;
            navigator.clipboard.writeText(buildKeyShareText(found));
            toast(`Copied format for ${key}`);
        }

        function copyAllExportKeys() {
            const list = getFilteredKeys(cachedKeys);
            if (!list.length) return toast('No keys to export');
            const out = list.map(item => buildKeyShareText(item)).join('\\n\\n--------------------\\n\\n');
            navigator.clipboard.writeText(out);
            toast(`Exported ${list.length} key(s) to clipboard`);
        }

        function toggleLogsDrawer() {
            logsOpen = !logsOpen;
            const drawer = document.getElementById('logsDrawer');
            const btn = document.getElementById('toggleLogsBtn');
            drawer.classList.toggle('open', logsOpen);
            btn.textContent = logsOpen ? 'Activity Log ▴' : 'Activity Log ▾';
            if (logsOpen) loadLogs();
        }

        function renderLogs(logs) {
            const box = document.getElementById('logsList');
            const arr = Array.isArray(logs) ? logs : [];
            if (!arr.length) {
                box.innerHTML = '<div class="empty-state">No recent activity logged yet.</div>';
                return;
            }
            box.innerHTML = arr.map(item => `
                <div class="log-item">
                    <div class="log-main">
                        <div class="log-action">${esc(item.action)}</div>
                        ${item.detail ? `<div class="log-detail">${esc(item.detail)}</div>` : ''}
                    </div>
                    <div class="log-time">${esc(item.at || '')}</div>
                </div>
            `).join('');
        }

        async function loadLogs() {
            try {
                const res = await fetch('/api/logs?_=' + Date.now(), { cache: 'no-store' });
                const data = await res.json();
                cachedLogs = Array.isArray(data.logs) ? data.logs : [];
                renderLogs(cachedLogs);
            } catch (e) {}
        }

        function isUserOnlineNow(uData, nowMs) {
            if (!uData) return false;
            const ts = Number(uData.last_seen_timestamp || 0);
            const kickedFlag = Number(uData.kicked_at || 0) > 0;
            return ts > 0 && (nowMs - ts) <= 20000 && uData.status !== 'blocked' && !kickedFlag;
        }

        function formatLastSeenBadge(lastSeenTs, nowMs, uData) {
            const ts = Number(lastSeenTs || 0);
            if (!ts) {
                return { label: 'Never Seen', cls: 'badge-idle', text: 'No ping yet' };
            }
            const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
            if (isUserOnlineNow(uData, nowMs)) {
                return { label: 'Online', cls: 'badge-online', text: `Active ${diffSec}s ago` };
            }
            if (diffSec < 60) {
                return { label: `${diffSec}s ago`, cls: 'badge-idle', text: `Seen ${diffSec}s ago` };
            }
            const diffMin = Math.floor(diffSec / 60);
            if (diffMin < 60) {
                return { label: `${diffMin}m ago`, cls: 'badge-idle', text: `Seen ${diffMin}m ago` };
            }
            const diffHr = Math.floor(diffMin / 60);
            return { label: `${diffHr}h ago`, cls: 'badge-idle', text: `Seen ${diffHr}h ago` };
        }

        function updateMetrics(keys) {
            const nowMs = Date.now();
            let totalUsers = 0;
            let onlineNow = 0;
            let blockedUsers = 0;

            (keys || []).forEach(k => {
                Object.values(k.users || {}).forEach(u => {
                    if (!u) return;
                    totalUsers += 1;
                    if (u.status === 'blocked') blockedUsers += 1;
                    if (isUserOnlineNow(u, nowMs)) {
                        onlineNow += 1;
                    }
                });
            });

            document.getElementById('mTotalKeys').textContent = (keys || []).length;
            document.getElementById('mOnlineNow').textContent = onlineNow;
            document.getElementById('mTotalUsers').textContent = totalUsers;
            document.getElementById('mBlockedUsers').textContent = blockedUsers;
        }

        function applyPreset() {
            const preset = document.getElementById('quickPreset').value;
            if (preset === 'custom') return;
            const d = new Date();
            if (preset === '1h') d.setHours(d.getHours() + 1);
            if (preset === '1d') d.setDate(d.getDate() + 1);
            if (preset === '7d') d.setDate(d.getDate() + 7);
            if (preset === '30d') d.setDate(d.getDate() + 30);

            const pad = n => String(n).padStart(2, '0');
            document.getElementById('expDateTime').value =
                `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
        }

        window.onload = () => {
            document.getElementById('quickPreset').value = '1d';
            applyPreset();
            loadKeys();
            setInterval(loadKeys, 8000);
        };

        function toggleDrawer(key) {
            if (openDrawers.has(key)) openDrawers.delete(key);
            else openDrawers.add(key);
            renderKeys(cachedKeys);
        }

        function getFilteredKeys(keys) {
            const q = (document.getElementById('searchInput')?.value || '').trim().toLowerCase();
            const filterVal = document.getElementById('statusFilter')?.value || 'all';
            const nowMs = Date.now();

            return (keys || []).filter(item => {
                const expired = item.expires_timestamp && nowMs > item.expires_timestamp;
                const state = item.status === 'blocked' ? 'blocked' : (expired ? 'expired' : 'active');
                const usersVals = Object.values(item.users || {});
                const hasOnlineUser = usersVals.some(u => isUserOnlineNow(u, nowMs));

                if (filterVal === 'online_users' && !hasOnlineUser) return false;
                if (filterVal !== 'all' && filterVal !== 'online_users' && state !== filterVal) return false;

                if (!q) return true;
                if (String(item.key || '').toLowerCase().includes(q)) return true;
                if (String(item.label || '').toLowerCase().includes(q)) return true;

                return usersVals.some(u =>
                    String(u?.user || '').toLowerCase().includes(q) ||
                    String(u?.device_id || '').toLowerCase().includes(q) ||
                    String(u?.pkg || '').toLowerCase().includes(q)
                );
            });
        }

        function renderKeys(keys) {
            const list = document.getElementById('keysList');
            updateMetrics(keys);

            const q = (document.getElementById('searchInput')?.value || '').trim().toLowerCase();
            const filterVal = document.getElementById('statusFilter')?.value || 'all';
            const nowMs = Date.now();
            const filtered = getFilteredKeys(keys);

            document.getElementById('keyCount').textContent = filtered.length;

            if (!filtered.length) {
                list.innerHTML = '<div class="empty-state">No keys match the current filter.</div>';
                return;
            }

            list.innerHTML = filtered.map(item => {
                const expired = item.expires_timestamp && nowMs > item.expires_timestamp;
                let statusBadge = `<span class="badge badge-ok">● Active</span>`;
                if (item.status === 'blocked') {
                    statusBadge = `<span class="badge badge-bad">✕ Disabled</span>`;
                } else if (expired) {
                    statusBadge = `<span class="badge badge-exp">◷ Expired</span>`;
                }

                const keyToggleBtn = item.status === 'blocked'
                    ? `<button class="btn" onclick="updateKeyStatus('${esc(item.key)}', 'active')">Enable Key</button>`
                    : `<button class="btn" onclick="updateKeyStatus('${esc(item.key)}', 'blocked')">Disable Key</button>`;

                const usersObj = item.users || {};
                const entries = Object.entries(usersObj).filter(([_uk, uv]) => {
                    if (filterVal === 'online_users') return isUserOnlineNow(uv, nowMs);
                    return true;
                });

                const totalBound = Object.keys(usersObj).length;
                const used = totalBound;
                const maxUsers = Number(item.max_users || 1);
                const isOpen = openDrawers.has(item.key) || (q.length > 0 && entries.length > 0) || filterVal === 'online_users';
                const keyDom = safeDomId(item.key);
                const noteInputId = `note_${keyDom}`;

                const usersHtml = entries.length === 0
                    ? `<div class="empty-state">No matching users under this key.</div>`
                    : `<div class="users-grid">
                        ${entries.map(([uKey, uData]) => {
                            const rawName = (uData && uData.user) || uKey;
                            const rawDev = (uData && uData.device_id) || '';
                            const rawPkg = (uData && uData.pkg) || '';
                            const uName = esc(rawName);
                            const uDev = rawDev ? esc(rawDev) : 'N/A';
                            const uPkg = rawPkg ? esc(rawPkg) : 'N/A';
                            const uStatus = (uData && uData.status) === 'blocked' ? 'blocked' : 'active';
                            const uMsg = (uData && uData.message) ? esc(uData.message) : '';
                            const uBroadcast = Boolean(uData && uData.is_broadcast);
                            const seenInfo = formatLastSeenBadge(uData && uData.last_seen_timestamp, nowMs, uData);
                            const kickedFlag = Number((uData && uData.kicked_at) || 0) > 0;
                            const msgInputId = `msg_${keyDom}_${safeDomId(uKey)}`;
                            const copyPayload = esc(`User: ${rawName} | Device ID: ${rawDev || 'N/A'} | PKG: ${rawPkg || 'N/A'} | Key: ${item.key}`);

                            const uStatusBadge = uStatus === 'blocked'
                                ? `<span class="badge badge-bad">Blocked</span>`
                                : (kickedFlag
                                    ? `<span class="badge badge-exp">Kicked</span>`
                                    : `<span class="badge ${seenInfo.cls}">${esc(seenInfo.label)}</span>`);

                            const kickActionBtn = kickedFlag
                                ? `<button class="btn btn-xs btn-sky" onclick="unkickUser('${esc(item.key)}', '${esc(uKey)}')">Unkick</button>`
                                : `<button class="btn btn-xs btn-amber" onclick="kickUser('${esc(item.key)}', '${esc(uKey)}')">Kick</button>`;

                            const uBlockBtn = uStatus === 'blocked'
                                ? `<button class="btn btn-xs" onclick="setUserStatus('${esc(item.key)}', '${esc(uKey)}', 'active')">Unblock</button>`
                                : `<button class="btn btn-xs" onclick="setUserStatus('${esc(item.key)}', '${esc(uKey)}', 'blocked')">Block</button>`;

                            return `
                            <div class="user-card">
                                <div class="user-top">
                                    <div>
                                        <div class="user-title">${uName}</div>
                                        <div class="user-meta">${esc(seenInfo.text)}</div>
                                        <div class="device-tags">
                                            <span class="spec-tag">DEV: ${uDev}</span>
                                            <span class="spec-tag">PKG: ${uPkg}</span>
                                        </div>
                                    </div>
                                    ${uStatusBadge}
                                </div>
                                ${uMsg ? `<div class="msg-preview">${uBroadcast ? '[EXIT ALERT] ' : '[NOTICE] '}${uMsg}</div>` : ''}
                                <div class="send-row">
                                    <input type="text" id="${msgInputId}" class="msg-field" placeholder="Message for this user..." value="${uMsg}">
                                    <button class="btn btn-xs btn-solid" onclick="sendUserMsg('${esc(item.key)}', '${esc(uKey)}', '${msgInputId}')">Send</button>
                                </div>
                                <div class="action-strip">
                                    <button class="btn btn-xs" onclick="copyText('${copyPayload}')">Copy Info</button>
                                    ${kickActionBtn}
                                    ${uBlockBtn}
                                    <button class="btn btn-xs btn-rose" onclick="removeUser('${esc(item.key)}', '${esc(uKey)}')">Remove</button>
                                </div>
                            </div>`;
                        }).join('')}
                    </div>`;

                return `
                <div class="key-card">
                    <div class="key-header">
                        <div class="key-id-wrap">
                            <span class="key-code">${esc(item.key)}</span>
                            <button class="btn btn-xs" onclick="copyText('${esc(item.key)}')">Copy</button>
                            <button class="btn btn-xs btn-sky" onclick="copyKeyShareText('${esc(item.key)}')">Copy Format</button>
                            ${statusBadge}
                        </div>
                        <div class="key-btns">
                            <button class="btn" onclick="toggleDrawer('${esc(item.key)}')">
                                Users (${used}/${maxUsers}) ${isOpen ? '▴' : '▾'}
                            </button>
                            ${keyToggleBtn}
                            <button class="btn btn-rose" onclick="deleteKey('${esc(item.key)}')">Delete</button>
                        </div>
                    </div>

                    <div class="note-strip">
                        <input type="text" id="${noteInputId}" class="note-input" placeholder="Key label / buyer note (e.g. VIP, Buyer name)..." value="${esc(item.label || '')}">
                        <button class="btn btn-xs" onclick="saveKeyLabel('${esc(item.key)}', '${noteInputId}')">Save Label</button>
                    </div>

                    <div class="info-grid">
                        <div class="info-box">
                            <div class="info-label">Expiration Date</div>
                            <div class="info-val">${esc(item.expires_at)}</div>
                            <div class="mini-row">
                                <button class="btn btn-xs" onclick="extendKey('${esc(item.key)}', '1h')">+1h</button>
                                <button class="btn btn-xs" onclick="extendKey('${esc(item.key)}', '1d')">+1d</button>
                                <button class="btn btn-xs" onclick="extendKey('${esc(item.key)}', '7d')">+7d</button>
                                <button class="btn btn-xs" onclick="extendKey('${esc(item.key)}', '30d')">+30d</button>
                            </div>
                        </div>
                        <div class="info-box">
                            <div class="info-label">Slot Occupancy</div>
                            <div class="info-val">${used} / ${maxUsers}</div>
                            <div class="mini-row">
                                <input type="number" id="max_${keyDom}" class="num-input" min="1" max="9999" value="${maxUsers}">
                                <button class="btn btn-xs" onclick="saveMaxUsers('${esc(item.key)}', 'max_${keyDom}')">Update Limit</button>
                            </div>
                        </div>
                    </div>

                    <div class="drawer ${isOpen ? 'open' : ''}">
                        <div class="drawer-bar">
                            <span>Bound users on <strong>${esc(item.key)}</strong></span>
                            <div style="display:flex;gap:6px;flex-wrap:wrap;">
                                <button class="btn btn-xs btn-amber" onclick="kickAllUsers('${esc(item.key)}')">Kick All</button>
                                <button class="btn btn-xs btn-rose" onclick="resetAllSlots('${esc(item.key)}')">Reset All Slots</button>
                            </div>
                        </div>
                        ${usersHtml}
                    </div>
                </div>`;
            }).join('');
        }

        async function loadKeys() {
            const res = await fetch('/api/keys?_=' + Date.now(), { cache: 'no-store' });
            const payload = await res.json();
            const rawKeys = payload && payload.keys ? payload.keys : payload;
            cachedKeys = Array.isArray(rawKeys) ? rawKeys.reverse() : Object.values(rawKeys || {}).reverse();
            renderKeys(cachedKeys);
            if (logsOpen) loadLogs();
        }

        async function createKeys() {
            const expRaw = document.getElementById('expDateTime').value;
            const label = (document.getElementById('keyLabelInput').value || '').trim();
            const maxUsers = parseInt(document.getElementById('maxUsers').value || '1', 10);
            const qty = parseInt(document.getElementById('bulkQty').value || '1', 10);

            if (!expRaw) return toast('Select an expiration date & time first.');
            if (isNaN(maxUsers) || maxUsers < 1) return toast('Slot limit must be at least 1.');
            if (isNaN(qty) || qty < 1 || qty > 100) return toast('Quantity must be 1 to 100.');

            const res = await fetch('/api/create-bulk', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ expires_raw: expRaw, label, max_users: maxUsers, quantity: qty })
            });
            const data = await res.json();
            if (data.success && Array.isArray(data.keys) && data.keys.length > 0) {
                if (data.keys.length > 1) {
                    document.getElementById('bulkBatchTitle').textContent = `Generated ${data.keys.length} Keys`;
                    document.getElementById('bulkBatchArea').value = data.keys.join('\\n');
                    document.getElementById('bulkBatchBox').classList.add('show');
                } else {
                    closeBatchBox();
                }
                toast(`Generated ${data.keys.length} key(s)`);
                await loadKeys();
            } else {
                toast(data.error || 'Failed generating key(s)');
            }
        }

        async function saveKeyLabel(key, inputId) {
            const label = (document.getElementById(inputId)?.value || '').trim();
            const res = await fetch('/api/key-label', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, label })
            });
            const out = await res.json();
            if (out.success) {
                toast('Key label saved');
                await loadKeys();
            } else {
                toast(out.error || 'Failed saving label');
            }
        }

        function copyBatchKeys() {
            const txt = document.getElementById('bulkBatchArea').value || '';
            if (!txt.trim()) return;
            navigator.clipboard.writeText(txt);
            toast('All generated keys copied');
        }

        function closeBatchBox() {
            document.getElementById('bulkBatchBox').classList.remove('show');
        }

        async function extendKey(key, duration) {
            const res = await fetch('/api/extend-key', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, duration })
            });
            const out = await res.json();
            if (out.success) {
                toast(`Added ${duration} to ${key}`);
                await loadKeys();
            } else {
                toast(out.error || 'Failed extending key');
            }
        }

        async function purgeExpiredKeys() {
            if (!confirm('Delete all expired keys now?')) return;
            const res = await fetch('/api/purge-expired', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'}
            });
            const out = await res.json();
            if (out.success) {
                toast(`Purged ${out.purged_count || 0} expired key(s)`);
                await loadKeys();
            } else {
                toast(out.error || 'Failed purging expired keys');
            }
        }

        async function updateKeyStatus(key, status) {
            await fetch('/api/status', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, status })
            });
            toast(status === 'blocked' ? 'Key disabled' : 'Key enabled');
            await loadKeys();
        }

        async function saveMaxUsers(key, inputId) {
            const maxUsers = parseInt(document.getElementById(inputId).value || '1', 10);
            if (isNaN(maxUsers) || maxUsers < 1) return toast('Invalid slot limit');
            await fetch('/api/max-users', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, max_users: maxUsers })
            });
            toast(`Slot limit set to ${maxUsers}`);
            await loadKeys();
        }

        async function setUserStatus(key, userKey, status) {
            await fetch('/api/user-status', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, user_key: userKey, status })
            });
            toast(status === 'blocked' ? 'User blocked' : 'User unblocked');
            await loadKeys();
        }

        async function kickUser(key, userKey) {
            const res = await fetch('/api/kick-user', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, user_key: userKey })
            });
            const out = await res.json();
            if (out.success) {
                toast('User kicked & locked out');
                await loadKeys();
            } else {
                toast(out.error || 'Failed kicking user');
            }
        }

        async function unkickUser(key, userKey) {
            const res = await fetch('/api/unkick-user', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, user_key: userKey })
            });
            const out = await res.json();
            if (out.success) {
                toast('Kick cleared — user allowed again');
                await loadKeys();
            } else {
                toast(out.error || 'Failed clearing kick');
            }
        }

        async function kickAllUsers(key) {
            if (!confirm(`Kick all users under ${key}?`)) return;
            const res = await fetch('/api/kick-all-users', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key })
            });
            const out = await res.json();
            if (out.success) {
                toast(`Kicked ${out.kicked_count || 0} user(s) on ${key}`);
                await loadKeys();
            } else {
                toast(out.error || 'Failed kicking all users');
            }
        }

        async function resetAllSlots(key) {
            if (!confirm(`Reset and remove all device slots on ${key}?`)) return;
            const res = await fetch('/api/reset-all-slots', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key })
            });
            const out = await res.json();
            if (out.success) {
                toast(`All slots reset on ${key}`);
                await loadKeys();
            } else {
                toast(out.error || 'Failed resetting slots');
            }
        }

        async function sendUserMsg(key, userKey, inputId) {
            const msgEl = document.getElementById(inputId);
            const message = (msgEl ? msgEl.value : '').trim();
            await fetch('/api/user-message', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, user_key: userKey, message, is_broadcast: false })
            });
            toast(message ? 'User message delivered' : 'User message cleared');
            await loadKeys();
        }

        async function sendGlobalBroadcast() {
            const inp = document.getElementById('globalMsgInput');
            const message = (inp.value || '').trim();
            if (!message) return toast('Write a maintenance/alert message first.');
            const res = await fetch('/api/broadcast-all', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ message })
            });
            const out = await res.json();
            if (out.success) {
                toast(`Alert pushed to ${out.updated_users || 0} user(s)`);
                await loadKeys();
            } else {
                toast(out.error || 'Broadcast failed');
            }
        }

        async function clearAllMessages() {
            const res = await fetch('/api/clear-all-messages', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'}
            });
            const out = await res.json();
            if (out.success) {
                document.getElementById('globalMsgInput').value = '';
                toast('All alerts cleared');
                await loadKeys();
            } else {
                toast(out.error || 'Failed clearing alerts');
            }
        }

        async function removeUser(key, userKey) {
            const res = await fetch('/api/remove-user', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key, user_key: userKey })
            });
            const out = await res.json();
            if (!out.success) {
                return toast(out.error || 'Failed removing user');
            }

            const targetKey = out.key || key;
            const removedKeys = new Set([userKey, out.removed_user_key].filter(Boolean));
            cachedKeys = cachedKeys.map(item => {
                if (item.key !== targetKey || !item.users) return item;
                const nextUsers = {};
                for (const [k, v] of Object.entries(item.users)) {
                    if (!removedKeys.has(k)) nextUsers[k] = v;
                }
                return { ...item, users: nextUsers };
            });
            renderKeys(cachedKeys);
            toast('User slot freed');
        }

        async function deleteKey(key) {
            if (!confirm(`Delete key ${key}?`)) return;
            await fetch('/api/delete', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({ key })
            });
            openDrawers.delete(key);
            toast('Key removed');
            await loadKeys();
        }

        function copyText(txt) {
            navigator.clipboard.writeText(txt);
            toast('Copied to clipboard');
        }
    </script>
</body>
</html>
"""


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/health")
@app.route("/ping")
def health_check():
    return jsonify({"ok": True, "service": "WRX PANEL", "version": "1.1"})


@app.route("/api/logs", methods=["GET"])
def api_logs():
    return jsonify({"logs": get_recent_logs(25)})


@app.route("/api/keys", methods=["GET"])
def get_keys():
    res = requests.get(f"{FIREBASE_URL}/keys.json", timeout=10)
    raw = res.json() if res.status_code == 200 and res.json() else {}
    if not isinstance(raw, dict):
        raw = {}
    normalized = {k: normalize_key_record(k, v) for k, v in raw.items()}
    return jsonify({"keys": normalized})


def _build_key_payload(expires_raw, max_users, label=""):
    try:
        dt_exp = datetime.strptime(expires_raw, "%Y-%m-%dT%H:%M")
    except Exception:
        dt_exp = datetime.now() + timedelta(days=1)

    try:
        slots = int(max_users)
        if slots < 1:
            slots = 1
    except (TypeError, ValueError):
        slots = 1

    new_key = generate_wrx_key()
    now = datetime.now()
    payload = {
        "key": new_key,
        "label": str(label or "").strip(),
        "status": "active",
        "created_at": format_dt(now),
        "expires_at": format_dt(dt_exp),
        "expires_timestamp": int(dt_exp.timestamp() * 1000),
        "max_users": slots,
        "users": {},
    }
    return new_key, payload


@app.route("/api/create", methods=["POST"])
def create_key():
    data = request.json or {}
    new_key, payload = _build_key_payload(
        data.get("expires_raw"),
        data.get("max_users", 1),
        data.get("label", ""),
    )
    requests.put(f"{FIREBASE_URL}/keys/{new_key}.json", json=payload, timeout=10)
    record_activity("Key Created", f"{new_key} • Exp: {payload['expires_at']} • Slots: {payload['max_users']}")
    return jsonify({"success": True, "key": new_key, "data": payload})


@app.route("/api/create-bulk", methods=["POST"])
def create_bulk_keys():
    data = request.json or {}
    expires_raw = data.get("expires_raw")
    label = data.get("label", "")
    max_users = data.get("max_users", 1)
    try:
        qty = int(data.get("quantity", 1))
        if qty < 1 or qty > 100:
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Quantity must be between 1 and 100"}), 400

    created_keys = []
    seen = set()
    attempts = 0
    while len(created_keys) < qty and attempts < qty * 5:
        attempts += 1
        new_key, payload = _build_key_payload(expires_raw, max_users, label)
        if new_key in seen:
            continue
        seen.add(new_key)
        requests.put(f"{FIREBASE_URL}/keys/{new_key}.json", json=payload, timeout=10)
        created_keys.append(new_key)

    record_activity("Bulk Keys Generated", f"{len(created_keys)} key(s) created")
    return jsonify({"success": True, "count": len(created_keys), "keys": created_keys})


@app.route("/api/key-label", methods=["POST"])
def update_key_label():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    label = str(data.get("label") or "").strip()
    if not key:
        return jsonify({"success": False, "error": "Missing key"}), 400
    requests.patch(f"{FIREBASE_URL}/keys/{key}.json", json={"label": label}, timeout=10)
    record_activity("Key Label Updated", f"{key} -> {label or '(none)'}")
    return jsonify({"success": True, "key": key, "label": label})


@app.route("/api/purge-expired", methods=["POST"])
def purge_expired_keys():
    res = requests.get(f"{FIREBASE_URL}/keys.json", timeout=10)
    raw = res.json() if res.status_code == 200 and isinstance(res.json(), dict) else {}
    now_ms = int(datetime.now().timestamp() * 1000)
    purged = []

    for k, item in raw.items():
        if not isinstance(item, dict):
            continue
        try:
            exp_ts = int(item.get("expires_timestamp") or 0)
        except (TypeError, ValueError):
            exp_ts = 0
        if exp_ts > 0 and now_ms > exp_ts:
            requests.delete(f"{FIREBASE_URL}/keys/{k}.json", timeout=10)
            purged.append(k)

    if purged:
        record_activity("Expired Keys Purged", f"Removed {len(purged)} expired key(s)")
    return jsonify({"success": True, "purged_count": len(purged), "purged_keys": purged})


@app.route("/api/extend-key", methods=["POST"])
def extend_key():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    duration = (data.get("duration") or "1d").strip()
    if not key:
        return jsonify({"success": False, "error": "Missing key"}), 400

    res = requests.get(f"{FIREBASE_URL}/keys/{key}.json", timeout=10)
    item = res.json() if res.status_code == 200 and isinstance(res.json(), dict) else None
    if not item:
        return jsonify({"success": False, "error": "Key not found"}), 404

    now = datetime.now()
    now_ms = int(now.timestamp() * 1000)
    try:
        cur_exp_ms = int(item.get("expires_timestamp") or 0)
    except (TypeError, ValueError):
        cur_exp_ms = 0

    base_dt = datetime.fromtimestamp(cur_exp_ms / 1000.0) if cur_exp_ms > now_ms else now

    delta_map = {
        "1h": timedelta(hours=1),
        "1d": timedelta(days=1),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    td = delta_map.get(duration, timedelta(days=1))
    new_dt = base_dt + td
    new_exp_ms = int(new_dt.timestamp() * 1000)
    new_exp_str = format_dt(new_dt)

    requests.patch(
        f"{FIREBASE_URL}/keys/{key}.json",
        json={"expires_at": new_exp_str, "expires_timestamp": new_exp_ms},
        timeout=10,
    )
    record_activity("Key Extended", f"{key} (+{duration}) -> {new_exp_str}")
    return jsonify({"success": True, "expires_at": new_exp_str, "expires_timestamp": new_exp_ms})


@app.route("/api/status", methods=["POST"])
def update_status():
    data = request.json or {}
    key = data.get("key")
    status = data.get("status")
    if not key or status not in ("active", "blocked"):
        return jsonify({"success": False, "error": "Invalid key or status"}), 400
    requests.patch(f"{FIREBASE_URL}/keys/{key}.json", json={"status": status}, timeout=10)
    record_activity("Key Status Changed", f"{key} -> {status}")
    return jsonify({"success": True, "status": status})


@app.route("/api/max-users", methods=["POST"])
def update_max_users():
    data = request.json or {}
    key = data.get("key")
    try:
        max_users = int(data.get("max_users", 1))
        if max_users < 1:
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"success": False, "error": "Invalid max_users"}), 400

    requests.patch(f"{FIREBASE_URL}/keys/{key}.json", json={"max_users": max_users}, timeout=10)
    record_activity("Slot Limit Updated", f"{key} -> {max_users} slots")
    return jsonify({"success": True, "max_users": max_users})


@app.route("/api/user-status", methods=["POST"])
def update_user_status():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    user_key = (data.get("user_key") or "").strip()
    status = (data.get("status") or "").strip()
    if not key or not user_key or status not in ("active", "blocked"):
        return jsonify({"success": False, "error": "Invalid payload"}), 400
    safe_user_key = sanitize_firebase_key(user_key)
    patch_body = {"status": status}
    if status == "active":
        patch_body["kicked_at"] = 0
    requests.patch(
        f"{FIREBASE_URL}/keys/{key}/users/{safe_user_key}.json",
        json=patch_body,
        timeout=10,
    )
    record_activity("User Status Changed", f"{safe_user_key} on {key} -> {status}")
    return jsonify({"success": True, "user_key": safe_user_key, "status": status})


@app.route("/api/kick-user", methods=["POST"])
def kick_user():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    user_key = (data.get("user_key") or "").strip()
    if not key or not user_key:
        return jsonify({"success": False, "error": "Missing key or user_key"}), 400
    safe_user_key = sanitize_firebase_key(user_key)
    kick_ts = int(datetime.now().timestamp() * 1000) + 60000
    requests.patch(
        f"{FIREBASE_URL}/keys/{key}/users/{safe_user_key}.json",
        json={"kicked_at": kick_ts},
        timeout=10,
    )
    record_activity("User Kicked", f"{safe_user_key} on {key}")
    return jsonify({"success": True, "user_key": safe_user_key, "kicked_at": kick_ts})


@app.route("/api/unkick-user", methods=["POST"])
def unkick_user():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    user_key = (data.get("user_key") or "").strip()
    if not key or not user_key:
        return jsonify({"success": False, "error": "Missing key or user_key"}), 400
    safe_user_key = sanitize_firebase_key(user_key)
    requests.patch(
        f"{FIREBASE_URL}/keys/{key}/users/{safe_user_key}.json",
        json={"kicked_at": 0},
        timeout=10,
    )
    record_activity("User Unkicked", f"{safe_user_key} on {key}")
    return jsonify({"success": True, "user_key": safe_user_key, "kicked_at": 0})


@app.route("/api/kick-all-users", methods=["POST"])
def kick_all_users():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    if not key:
        return jsonify({"success": False, "error": "Missing key"}), 400

    res = requests.get(f"{FIREBASE_URL}/keys/{key}/users.json", timeout=10)
    users = res.json() if res.status_code == 200 and isinstance(res.json(), dict) else {}
    kick_ts = int(datetime.now().timestamp() * 1000) + 60000
    kicked_count = 0

    for uk in users.keys():
        requests.patch(
            f"{FIREBASE_URL}/keys/{key}/users/{uk}.json",
            json={"kicked_at": kick_ts},
            timeout=10,
        )
        kicked_count += 1

    record_activity("All Users Kicked", f"{kicked_count} user(s) on {key}")
    return jsonify({"success": True, "key": key, "kicked_count": kicked_count})


@app.route("/api/reset-all-slots", methods=["POST"])
def reset_all_slots():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    if not key:
        return jsonify({"success": False, "error": "Missing key"}), 400

    requests.put(f"{FIREBASE_URL}/keys/{key}/users.json", json={}, timeout=10)
    record_activity("All Slots Reset", f"Cleared all bound users on {key}")
    return jsonify({"success": True, "key": key})


@app.route("/api/user-message", methods=["POST"])
def send_user_message():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    user_key = (data.get("user_key") or "").strip()
    message = str(data.get("message") or "").strip()
    is_broadcast = bool(data.get("is_broadcast", False))
    if not key or not user_key:
        return jsonify({"success": False, "error": "Missing key or user_key"}), 400
    safe_user_key = sanitize_firebase_key(user_key)
    msg_id = str(int(datetime.now().timestamp() * 1000)) if message else ""
    requests.patch(
        f"{FIREBASE_URL}/keys/{key}/users/{safe_user_key}.json",
        json={
            "message": message,
            "message_id": msg_id,
            "is_broadcast": bool(message and is_broadcast),
        },
        timeout=10,
    )
    record_activity("Direct Message", f"{safe_user_key} on {key}: {message or '(cleared)'}")
    return jsonify({"success": True, "message": message, "message_id": msg_id, "is_broadcast": is_broadcast})


@app.route("/api/broadcast-all", methods=["POST"])
def broadcast_all():
    data = request.json or {}
    message = str(data.get("message") or "").strip()
    if not message:
        return jsonify({"success": False, "error": "Message is required"}), 400

    res = requests.get(f"{FIREBASE_URL}/keys.json", timeout=10)
    raw = res.json() if res.status_code == 200 and isinstance(res.json(), dict) else {}
    msg_id = str(int(datetime.now().timestamp() * 1000))
    updated = 0

    for k, item in raw.items():
        if not isinstance(item, dict):
            continue
        users = item.get("users")
        if not isinstance(users, dict):
            continue
        for uk in users.keys():
            requests.patch(
                f"{FIREBASE_URL}/keys/{k}/users/{uk}.json",
                json={"message": message, "message_id": msg_id, "is_broadcast": True},
                timeout=10,
            )
            updated += 1

    record_activity("Global Broadcast", f"Sent to {updated} user(s): {message}")
    return jsonify({"success": True, "updated_users": updated, "message_id": msg_id})


@app.route("/api/clear-all-messages", methods=["POST"])
def clear_all_messages():
    res = requests.get(f"{FIREBASE_URL}/keys.json", timeout=10)
    raw = res.json() if res.status_code == 200 and isinstance(res.json(), dict) else {}
    cleared = 0

    for k, item in raw.items():
        if not isinstance(item, dict):
            continue
        users = item.get("users")
        if not isinstance(users, dict):
            continue
        for uk in users.keys():
            requests.patch(
                f"{FIREBASE_URL}/keys/{k}/users/{uk}.json",
                json={"message": "", "message_id": "", "is_broadcast": False},
                timeout=10,
            )
            cleared += 1

    record_activity("Alerts Cleared", f"Cleared messages for {cleared} user(s)")
    return jsonify({"success": True, "cleared_users": cleared})


@app.route("/api/remove-user", methods=["POST"])
def remove_user():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    user_key = (data.get("user_key") or "").strip()
    if not key or not user_key:
        return jsonify({"success": False, "error": "Missing key or user_key"}), 400

    get_res = requests.get(f"{FIREBASE_URL}/keys/{key}/users.json", timeout=10)
    users_node = get_res.json() if get_res.status_code == 200 and isinstance(get_res.json(), dict) else {}

    safe_user_key = sanitize_firebase_key(user_key)
    candidates = []
    for cand in (user_key, safe_user_key):
        if cand and cand not in candidates:
            candidates.append(cand)
    for uk, uv in users_node.items():
        if uk == user_key or uk == safe_user_key or (isinstance(uv, dict) and uv.get("device_id") == user_key):
            if uk not in candidates:
                candidates.append(uk)

    deleted_any = False
    for cand in candidates:
        del_res = requests.delete(f"{FIREBASE_URL}/keys/{key}/users/{cand}.json", timeout=10)
        if del_res.status_code in (200, 204):
            deleted_any = True

    if not deleted_any:
        return jsonify({"success": False, "error": "Failed to delete user in Firebase"}), 502

    record_activity("User Removed", f"{safe_user_key} removed from {key}")
    return jsonify({
        "success": True,
        "key": key,
        "removed_user_key": user_key,
        "sanitized_user_key": safe_user_key,
    })


@app.route("/api/delete", methods=["POST"])
def delete_key():
    data = request.json or {}
    key = data.get("key")
    requests.delete(f"{FIREBASE_URL}/keys/{key}.json", timeout=10)
    if key:
        record_activity("Key Deleted", str(key))
    return jsonify({"success": True})


@app.route("/api/verify", methods=["POST"])
def verify_key():
    data = request.json or {}
    key = (data.get("key") or "").strip()
    user_label = (data.get("user") or "").strip()
    device_id = (data.get("device_id") or "").strip()
    pkg = (data.get("pkg") or "").strip()
    try:
        session_start = int(data.get("session_start") or 0)
    except (TypeError, ValueError):
        session_start = 0

    if not key:
        return jsonify({"valid": False, "reason": "Key is required"}), 400
    if not user_label and not device_id:
        return jsonify({"valid": False, "reason": "User or device_id is required"}), 400

    res = requests.get(f"{FIREBASE_URL}/keys/{key}.json", timeout=10)
    raw_item = res.json() if res.status_code == 200 else None
    if not raw_item:
        return jsonify({"valid": False, "reason": "Key not found"}), 404

    record = normalize_key_record(key, raw_item)
    now = datetime.now()
    now_ms = int(now.timestamp() * 1000)

    if record["status"] == "blocked":
        return jsonify({"valid": False, "reason": "Key is disabled"})

    if record["expires_timestamp"] and now_ms > int(record["expires_timestamp"]):
        return jsonify({"valid": False, "reason": "Key has expired"})

    identifier = device_id if device_id else user_label
    safe_user_key = sanitize_firebase_key(identifier)
    users_dict = record["users"]

    existing_user = users_dict.get(safe_user_key) if isinstance(users_dict.get(safe_user_key), dict) else {}
    if existing_user.get("status") == "blocked":
        return jsonify({"valid": False, "reason": "Your account is blocked by admin"})

    try:
        kicked_at = int(existing_user.get("kicked_at") or 0)
    except (TypeError, ValueError):
        kicked_at = 0

    if kicked_at > 0 and (session_start <= 0 or kicked_at >= session_start - 15000):
        return jsonify({"valid": False, "reason": "You have been kicked by admin."})

    user_msg = existing_user.get("message") or ""
    user_msg_id = existing_user.get("message_id") or ""
    user_is_broadcast = bool(existing_user.get("is_broadcast", False))
    is_new_user = safe_user_key not in users_dict

    user_entry = {
        "user": user_label or identifier,
        "device_id": device_id,
        "pkg": pkg,
        "status": existing_user.get("status") or "active",
        "kicked_at": kicked_at,
        "message": user_msg,
        "message_id": user_msg_id,
        "is_broadcast": user_is_broadcast,
        "last_seen": format_dt(now),
        "last_seen_timestamp": now_ms,
    }

    if not is_new_user:
        requests.patch(
            f"{FIREBASE_URL}/keys/{key}/users/{safe_user_key}.json",
            json=user_entry,
            timeout=10,
        )
    else:
        if len(users_dict) >= record["max_users"]:
            return jsonify({
                "valid": False,
                "reason": f"Max users limit reached ({len(users_dict)}/{record['max_users']})",
            })
        requests.put(
            f"{FIREBASE_URL}/keys/{key}/users/{safe_user_key}.json",
            json=user_entry,
            timeout=10,
        )
        record_activity("User Joined", f"{user_entry['user']} on {key} ({pkg or 'no-pkg'})")

    current_count = len(users_dict) if not is_new_user else len(users_dict) + 1
    sig_basis = f"{key}|{user_entry['user']}|{device_id}|{record['expires_at']}|{user_msg_id}|{int(user_is_broadcast)}"
    signature = sign_payload(sig_basis)

    return jsonify({
        "valid": True,
        "key": key,
        "user": user_entry["user"],
        "used": current_count,
        "max_users": record["max_users"],
        "expires_at": record["expires_at"],
        "message": user_msg,
        "message_id": user_msg_id,
        "is_broadcast": user_is_broadcast,
        "signature": signature,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, host="0.0.0.0", port=port)
