from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta
from http.cookies import SimpleCookie
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import xml.etree.ElementTree as ET
import zipfile
from urllib import request as urlrequest
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse

from creator_library import (
    BRAND_MIR,
    BRAND_OKUYOSHI,
    ROLE_BOSS,
    ROLE_EMPLOYEE,
    SAMPLE_STATUS_APPROVED,
    SAMPLE_STATUS_PENDING_SHIPMENT,
    SAMPLE_STATUS_REJECTED,
    STAGE_CONNECTED,
    STAGE_FOLLOWING_UP,
    STAGE_SAMPLE_REQUEST,
    VALID_BRANDS,
    VALID_STAGES,
    add_creator,
    add_custom_group,
    add_connected_product,
    add_follow_up_log,
    add_order_record,
    assign_creator_to_bd,
    authenticate_user,
    connect,
    creator_counts,
    delete_creator,
    follow_up_dashboard,
    get_ai_config,
    get_creator,
    get_user,
    init_creator_library,
    import_sample_requests,
    list_creators,
    list_connected_products,
    list_follow_up_logs,
    list_notifications,
    list_order_records,
    list_users,
    mark_all_notifications_read,
    mark_notification_read,
    order_record_summary,
    reconcile_sample_request_snapshot,
    save_ai_config,
    update_creator,
    update_sample_decision,
    update_stage,
)

if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")


def _safe_print(*values: object) -> None:
    try:
        print(*values)
    except Exception:
        pass


SESSION_COOKIE_NAME = "creatorops_session"
SESSION_MAX_AGE = 60 * 60 * 12
SESSION_SIGNING_SECRET = os.environ.get("CREATOROPS_SESSION_SECRET", "creatorops-local-session-v1")
SESSIONS: dict[str, int] = {}
ASSET_DIR = Path(__file__).with_name("assets")
HUBSTUDIO_BASE_URL = os.environ.get("HUBSTUDIO_BASE_URL", "http://127.0.0.1:6873").rstrip("/")
HUBSTUDIO_SEARCH_SCRIPT = Path(__file__).with_name("hubstudio_creator_search.js")
HUBSTUDIO_DEFAULT_TIMEOUT = 240
ASSET_CONTENT_TYPES = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(os.environ.get(name, str(default)) or default))
    except ValueError:
        return default


SAMPLE_REQUEST_AUTO_SYNC_ENABLED = os.environ.get("SAMPLE_REQUEST_AUTO_SYNC_ENABLED", "1").strip().lower() not in {
    "0",
    "false",
    "no",
    "off",
}
SAMPLE_REQUEST_AUTO_SYNC_INTERVAL_SECONDS = _env_int("SAMPLE_REQUEST_AUTO_SYNC_INTERVAL_SECONDS", 1800, 60)
SAMPLE_REQUEST_AUTO_SYNC_INITIAL_DELAY_SECONDS = _env_int(
    "SAMPLE_REQUEST_AUTO_SYNC_INITIAL_DELAY_SECONDS",
    SAMPLE_REQUEST_AUTO_SYNC_INTERVAL_SECONDS,
    0,
)
SAMPLE_REQUEST_SYNC_LOCK = threading.Lock()
SAMPLE_REQUEST_AUTO_SYNC_LOCK = threading.Lock()
SAMPLE_REQUEST_AUTO_SYNC_STOP = threading.Event()
SAMPLE_REQUEST_AUTO_SYNC_THREAD: threading.Thread | None = None
SAMPLE_REQUEST_AUTO_SYNC_STATUS: dict[str, object] = {
    "enabled": SAMPLE_REQUEST_AUTO_SYNC_ENABLED,
    "interval_seconds": SAMPLE_REQUEST_AUTO_SYNC_INTERVAL_SECONDS,
    "initial_delay_seconds": SAMPLE_REQUEST_AUTO_SYNC_INITIAL_DELAY_SECONDS,
    "running": False,
    "last_started_at": None,
    "last_finished_at": None,
    "last_error": None,
    "last_results": {},
}


def _create_session(user: dict[str, object]) -> str:
    user_id = int(user["id"])
    expires_at = int(time.time()) + SESSION_MAX_AGE
    nonce = secrets.token_urlsafe(16)
    message = f"{user_id}:{expires_at}:{nonce}"
    signature = hmac.new(
        SESSION_SIGNING_SECRET.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    token = f"v1:{message}:{signature}"
    SESSIONS[token] = int(user["id"])
    return token


def _drop_session(token: str | None) -> None:
    if token:
        SESSIONS.pop(token, None)


def _session_cookie(token: str, max_age: int = SESSION_MAX_AGE) -> str:
    cookie = SimpleCookie()
    cookie[SESSION_COOKIE_NAME] = token
    cookie[SESSION_COOKIE_NAME]["path"] = "/"
    cookie[SESSION_COOKIE_NAME]["httponly"] = True
    cookie[SESSION_COOKIE_NAME]["samesite"] = "Lax"
    cookie[SESSION_COOKIE_NAME]["max-age"] = str(max_age)
    return cookie.output(header="").strip()


def _clear_session_cookie() -> str:
    return _session_cookie("", max_age=0)


def _session_token_from_cookie_header(cookie_header: str | None) -> str | None:
    if not cookie_header:
        return None
    cookie = SimpleCookie()
    cookie.load(cookie_header)
    morsel = cookie.get(SESSION_COOKIE_NAME)
    return morsel.value if morsel else None


def _user_from_session_token(token: str | None) -> dict[str, object] | None:
    if not token:
        return None
    user_id = SESSIONS.get(token)
    if not user_id:
        parts = token.split(":")
        if len(parts) != 5 or parts[0] != "v1":
            return None
        _, user_id_text, expires_at_text, nonce, signature = parts
        message = f"{user_id_text}:{expires_at_text}:{nonce}"
        expected_signature = hmac.new(
            SESSION_SIGNING_SECRET.encode("utf-8"),
            message.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            return None
        try:
            expires_at = int(expires_at_text)
            user_id = int(user_id_text)
        except ValueError:
            return None
        if expires_at < int(time.time()):
            return None
        SESSIONS[token] = user_id
    user = get_user(user_id)
    if user is None:
        _drop_session(token)
    return user


def _bd_users_payload() -> list[dict[str, object]]:
    return list_users(role=ROLE_EMPLOYEE)


def _me_payload(user: dict[str, object] | None) -> dict[str, object]:
    if user is None:
        return {"authenticated": False, "user": None, "bd_users": []}
    return {"authenticated": True, "user": user, "bd_users": _bd_users_payload()}


def _require_boss(user: dict[str, object]) -> None:
    if user.get("role") != ROLE_BOSS:
        raise PermissionError("只有 BOSS 账号可以执行该操作")


INDEX_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>达人营销管理台</title>
  <style>
    :root {
      --brand: #6e38f5;
      --brand-dark: #5125cd;
      --brand-soft: #f3edff;
      --accent: #15a39a;
      --bg: #f5f6fa;
      --panel: #ffffff;
      --line: #e7e9f0;
      --text: #242833;
      --muted: #777f90;
      --sidebar: #ffffff;
      --sidebar-text: #42526b;
      --shadow: 0 2px 8px rgba(31, 35, 48, .08);
    }

    body[data-brand="OKUYOSHI"] {
      --brand: #0f9f8f;
      --brand-dark: #087769;
      --brand-soft: #e8faf7;
      --accent: #6e38f5;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      color: var(--text);
      background: var(--bg);
      font-family: "Microsoft YaHei", "PingFang SC", Arial, sans-serif;
      font-size: 14px;
    }

    [hidden] {
      display: none !important;
    }

    button,
    input,
    select,
    textarea {
      font: inherit;
    }

    button {
      cursor: pointer;
    }

    a {
      color: var(--brand);
      text-decoration: none;
    }

    .login-screen {
      min-height: 100vh;
      display: grid;
      grid-template-columns: minmax(0, 1fr) minmax(460px, 540px);
      align-items: center;
      gap: min(5vw, 72px);
      padding: min(5vw, 64px) min(4vw, 72px);
      position: relative;
      background:
        radial-gradient(circle at 16% 18%, rgba(0, 242, 234, .22), transparent 28%),
        radial-gradient(circle at 40% 58%, rgba(255, 0, 80, .16), transparent 24%),
        linear-gradient(135deg, rgba(110, 56, 245, .13), rgba(21, 163, 154, .11)),
        var(--bg);
      overflow: hidden;
    }

    .login-screen::after {
      content: "";
      position: absolute;
      inset: 0;
      background:
        linear-gradient(90deg, rgba(238, 242, 255, .08), rgba(238, 242, 255, .30) 48%, rgba(238, 242, 255, .58)),
        linear-gradient(180deg, rgba(245, 246, 250, .10), rgba(245, 246, 250, .54) 82%);
      z-index: 0;
      pointer-events: none;
    }

    .login-photo-band {
      position: absolute;
      left: -5vw;
      right: -5vw;
      bottom: -3vh;
      height: 78vh;
      z-index: 0;
      pointer-events: none;
      filter: brightness(.76) saturate(.98);
      opacity: .84;
      -webkit-mask-image: linear-gradient(180deg, transparent, #000 18%, #000 88%, transparent);
      mask-image: linear-gradient(180deg, transparent, #000 18%, #000 88%, transparent);
    }

    .login-photo {
      position: absolute;
      top: 0;
      bottom: 0;
      background-size: cover;
      background-position: center;
      box-shadow: inset 0 0 0 999px rgba(12, 18, 32, .04);
    }

    .login-photo.one {
      left: 0;
      width: 62%;
      background-image:
        linear-gradient(90deg, rgba(10, 15, 28, .24), rgba(10, 15, 28, .06) 70%, rgba(10, 15, 28, .42)),
        url("/assets/login-dance-team.jpg");
    }

    .login-photo.two {
      right: 0;
      width: 62%;
      top: -20vh;
      background-image:
        linear-gradient(90deg, rgba(10, 15, 28, .38), rgba(10, 15, 28, .08) 34%, rgba(10, 15, 28, .24)),
        url("/assets/login-studio-dance.jpg");
      background-position: center, center 18%;
      -webkit-mask-image: linear-gradient(90deg, transparent, #000 18%, #000 100%);
      mask-image: linear-gradient(90deg, transparent, #000 18%, #000 100%);
    }

    .login-visual {
      min-height: 560px;
      display: flex;
      flex-direction: column;
      justify-content: flex-start;
      align-self: stretch;
      padding-top: 4px;
      position: relative;
      color: #12233d;
      z-index: 1;
    }

    .login-brand-title {
      margin: 0;
      font-size: clamp(56px, 8vw, 104px);
      line-height: .94;
      font-weight: 800;
      color: #101827;
      letter-spacing: 0;
    }

    .login-brand-title strong {
      display: inline-block;
      padding: 0 22px 8px 18px;
      color: #fff;
      background: linear-gradient(100deg, #ff0048, #ff365f);
      border-radius: 14px;
      box-shadow: 0 18px 38px rgba(255, 0, 72, .28), 11px 13px 0 rgba(0, 242, 234, .28);
      transform: translateY(-2px);
    }

    .login-brand-title span {
      display: block;
      color: var(--brand);
      text-shadow: 7px 7px 0 rgba(0, 242, 234, .35);
    }

    .login-art {
      width: min(780px, 50vw);
      aspect-ratio: 1.2;
      margin-top: 0;
      position: absolute;
      left: clamp(80px, 6vw, 128px);
      top: clamp(160px, 16vh, 190px);
      transform: none;
    }

    .phone-art {
      position: absolute;
      left: 23%;
      top: 2%;
      width: 36%;
      height: 80%;
      border-radius: 32px;
      background: #111827;
      box-shadow: 18px 22px 44px rgba(24, 31, 50, .22);
      transform: rotate(-7deg);
      overflow: hidden;
    }

    .phone-art::before {
      content: "";
      position: absolute;
      inset: 10px;
      border-radius: 24px;
      background:
        linear-gradient(180deg, rgba(255, 255, 255, .78), rgba(255, 255, 255, .08)),
        linear-gradient(145deg, #00f2ea, #ff0050 52%, #7c3cff);
    }

    .phone-art::after {
      content: "";
      position: absolute;
      left: 50%;
      top: 18px;
      width: 62px;
      height: 8px;
      border-radius: 999px;
      background: rgba(17, 24, 39, .9);
      transform: translateX(-50%);
      z-index: 2;
    }

    .video-card {
      position: absolute;
      border-radius: 18px;
      background: rgba(255, 255, 255, .9);
      box-shadow: 0 18px 40px rgba(24, 31, 50, .16);
      border: 1px solid rgba(255, 255, 255, .6);
    }

    .video-card.primary {
      right: 4%;
      top: 18%;
      width: 44%;
      height: 30%;
      background:
        linear-gradient(135deg, rgba(0, 242, 234, .88), rgba(255, 255, 255, .92) 50%, rgba(255, 0, 80, .75));
    }

    .video-card.secondary {
      right: 16%;
      bottom: 8%;
      width: 38%;
      height: 25%;
      background:
        linear-gradient(135deg, rgba(255, 255, 255, .96), rgba(124, 60, 255, .28)),
        #fff;
    }

    .play-badge {
      position: absolute;
      width: 54px;
      height: 54px;
      border-radius: 50%;
      background: #fff;
      box-shadow: 0 12px 30px rgba(24, 31, 50, .18);
      z-index: 3;
    }

    .play-badge::before {
      content: "";
      position: absolute;
      left: 21px;
      top: 16px;
      width: 0;
      height: 0;
      border-top: 11px solid transparent;
      border-bottom: 11px solid transparent;
      border-left: 16px solid #ff0050;
    }

    .play-badge.one {
      left: 65%;
      top: 79.5%;
      transform: translate(-50%, -50%);
    }

    .play-badge.two {
      left: 74%;
      top: 33%;
      transform: translate(-50%, -50%) scale(.74);
      background: #111827;
    }

    .play-badge.two::before {
      border-left-color: #00f2ea;
    }

    .spark {
      position: absolute;
      width: 92px;
      height: 92px;
      border-radius: 28px;
      background: #fff;
      box-shadow: 0 16px 34px rgba(24, 31, 50, .14);
      transform: rotate(12deg);
    }

    .spark::before,
    .spark::after {
      content: "";
      position: absolute;
      border-radius: 999px;
      background: #ff0050;
    }

    .spark::before {
      left: 24px;
      top: 24px;
      width: 44px;
      height: 12px;
      box-shadow: 0 18px 0 #00f2ea, 0 36px 0 #7c3cff;
    }

    .spark::after {
      right: 18px;
      top: -16px;
      width: 34px;
      height: 34px;
      background: #00f2ea;
    }

    .spark.one {
      left: 0;
      top: 18%;
    }

    .spark.two {
      right: 21%;
      bottom: 18%;
      width: 64px;
      height: 64px;
      border-radius: 20px;
      transform: rotate(-10deg);
      z-index: 2;
    }

    .spark.two::before {
      left: 16px;
      top: 18px;
      width: 34px;
      height: 9px;
      box-shadow: 0 14px 0 #00f2ea, 0 28px 0 #7c3cff;
    }

    .spark.two::after {
      right: 8px;
      top: -8px;
      width: 26px;
      height: 26px;
    }

    .login-platform-label {
      position: absolute;
      left: clamp(780px, 46vw, 1120px);
      top: clamp(210px, 23vh, 280px);
      z-index: 1;
      padding: 16px 28px 18px;
      color: #101827;
      background: #ff0048;
      border-radius: 10px;
      box-shadow: 12px 14px 0 rgba(0, 242, 234, .26), 0 18px 38px rgba(255, 0, 72, .22);
      font-size: clamp(28px, 2.1vw, 44px);
      font-weight: 800;
      line-height: 1.05;
      letter-spacing: 0;
      white-space: nowrap;
      pointer-events: none;
    }

    .login-card {
      width: min(540px, 100%);
      justify-self: end;
      background: #fff;
      border: 1px solid var(--line);
      border-radius: 8px;
      box-shadow: 0 20px 60px rgba(31, 35, 48, .14);
      padding: 34px;
      position: relative;
      z-index: 1;
    }

    .login-card h1 {
      margin: 0 0 8px;
      font-size: 29px;
    }

    .login-card p {
      margin: 0 0 22px;
      color: var(--muted);
      line-height: 1.6;
    }

    .login-form {
      display: grid;
      gap: 16px;
    }

    .login-form input {
      min-height: 42px;
    }

    .login-tools {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
      margin-top: -2px;
    }

    .login-tools .btn {
      min-height: 38px;
      display: flex;
      align-items: center;
      justify-content: center;
    }

    .login-error {
      min-height: 20px;
      margin: 0;
      color: #b42318;
      font-size: 13px;
    }

    .shell {
      min-height: 100vh;
      display: flex;
      background: var(--bg);
    }

    .sidebar {
      width: 228px;
      min-height: 100vh;
      color: var(--sidebar-text);
      background: var(--sidebar);
      border-right: 1px solid var(--line);
      flex: 0 0 228px;
      display: flex;
      flex-direction: column;
    }

    .brand-mark {
      height: 64px;
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 0 20px;
      color: var(--text);
      border-bottom: 1px solid var(--line);
    }

    .brand-dot {
      width: 30px;
      height: 30px;
      border-radius: 8px;
      background: linear-gradient(135deg, var(--brand), var(--accent));
      display: grid;
      place-items: center;
      color: #fff;
      font-weight: 700;
    }

    .brand-name {
      font-size: 17px;
      font-weight: 700;
    }

    .nav {
      padding: 14px 10px;
      flex: 0 0 auto;
    }

    .nav-item {
      border: 0;
      height: 40px;
      width: 100%;
      display: flex;
      align-items: center;
      padding: 0 14px;
      margin-bottom: 6px;
      color: var(--sidebar-text);
      background: transparent;
      border-radius: 6px;
      text-align: left;
    }

    .nav-item:hover {
      color: var(--brand);
      background: var(--brand-soft);
    }

    .nav-item.active {
      color: var(--brand);
      background: var(--brand-soft);
      box-shadow: inset 3px 0 0 var(--brand);
    }

    .sidebar-ai {
      margin: auto 10px 14px;
      padding: 10px;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: #fbfcff;
      display: flex;
      flex: 1 1 auto;
      min-height: 260px;
      flex-direction: column;
      gap: 8px;
      overflow: hidden;
    }

    .sidebar-ai-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      min-height: 26px;
    }

    .sidebar-ai-head strong {
      color: var(--text);
      font-size: 13px;
    }

    .sidebar-ai-clear {
      border: 0;
      padding: 0;
      color: var(--muted);
      background: transparent;
      font-size: 12px;
    }

    .sidebar-ai-clear:hover {
      color: var(--brand);
    }

    .sidebar-ai-clear:disabled {
      cursor: default;
      opacity: .45;
    }

    .sidebar-ai-messages {
      flex: 1 1 auto;
      min-height: 130px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 7px;
      padding-right: 4px;
    }

    .sidebar-ai-empty {
      color: var(--muted);
      font-size: 12px;
      line-height: 1.5;
      padding: 8px 0;
    }

    .sidebar-ai-message {
      width: fit-content;
      max-width: min(92%, 218px);
      border-radius: 7px;
      padding: 7px 9px;
      line-height: 1.45;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      word-break: break-word;
      font-size: 12px;
    }

    .sidebar-ai-message.user {
      align-self: flex-end;
      max-width: min(74%, 170px);
      padding: 6px 8px;
      line-height: 1.35;
      color: #fff;
      background: var(--brand);
    }

    .sidebar-ai-message.assistant {
      align-self: flex-start;
      color: #2e3440;
      background: #fff;
      border: 1px solid #edf0f5;
    }

    .sidebar-ai-message.loading {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--muted);
      padding: 7px 10px;
    }

    .sidebar-ai-loading-dots {
      display: inline-flex;
      align-items: center;
      gap: 4px;
      height: 12px;
    }

    .sidebar-ai-loading-dots span {
      width: 5px;
      height: 5px;
      border-radius: 50%;
      background: var(--brand);
      animation: sidebarAiTyping 1s infinite ease-in-out;
    }

    .sidebar-ai-loading-dots span:nth-child(2) {
      animation-delay: .14s;
    }

    .sidebar-ai-loading-dots span:nth-child(3) {
      animation-delay: .28s;
    }

    @keyframes sidebarAiTyping {
      0%, 80%, 100% {
        opacity: .35;
        transform: translateY(0);
      }
      40% {
        opacity: 1;
        transform: translateY(-3px);
      }
    }

    .sidebar-ai-form {
      display: grid;
      grid-template-columns: 1fr 48px;
      gap: 6px;
      align-items: end;
    }

    .sidebar-ai-input {
      width: 100%;
      min-height: 42px;
      max-height: 110px;
      resize: vertical;
      border: 1px solid #d9dce5;
      border-radius: 6px;
      padding: 8px;
      color: var(--text);
      background: #fff;
      outline: none;
      line-height: 1.45;
      font-size: 12px;
    }

    .sidebar-ai-input:focus {
      border-color: var(--brand);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--brand) 14%, transparent);
    }

    .sidebar-ai-send {
      height: 42px;
      border: 0;
      border-radius: 6px;
      color: #fff;
      background: var(--brand);
      font-size: 12px;
      font-weight: 700;
    }

    .sidebar-ai-send:disabled {
      cursor: default;
      opacity: .55;
    }

    .sidebar-ai-status {
      min-height: 16px;
      color: var(--muted);
      font-size: 11px;
      line-height: 1.4;
    }

    .main {
      min-width: 0;
      flex: 1;
      display: flex;
      flex-direction: column;
    }

    .topbar {
      height: 64px;
      background: #fff;
      border-bottom: 1px solid var(--line);
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 24px;
    }

    .page-title {
      margin: 0;
      font-size: 18px;
      font-weight: 700;
    }

    .topbar-meta {
      color: var(--muted);
      font-size: 13px;
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .notification-box {
      position: relative;
    }

    .notification-button {
      display: inline-flex;
      align-items: center;
      gap: 6px;
    }

    .notification-badge {
      min-width: 18px;
      height: 18px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      border-radius: 999px;
      color: #fff;
      background: #e95360;
      font-size: 11px;
      padding: 0 5px;
    }

    .notification-panel {
      position: absolute;
      right: 0;
      top: calc(100% + 8px);
      width: min(380px, calc(100vw - 32px));
      max-height: 460px;
      overflow: hidden;
      z-index: 35;
      border: 1px solid var(--line);
      border-radius: 8px;
      background: #fff;
      box-shadow: 0 18px 45px rgba(0, 0, 0, .16);
    }

    .notification-panel-head {
      min-height: 44px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 12px;
      border-bottom: 1px solid var(--line);
    }

    .notification-list {
      max-height: 400px;
      overflow: auto;
      padding: 8px;
      display: grid;
      gap: 8px;
    }

    .notification-item {
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 10px;
      background: #fff;
      color: var(--text);
      text-align: left;
    }

    .notification-item.unread {
      border-color: color-mix(in srgb, var(--brand) 28%, var(--line));
      background: var(--brand-soft);
    }

    .notification-item strong {
      display: block;
      font-size: 13px;
      margin-bottom: 4px;
    }

    .notification-item p {
      margin: 0;
      color: #596273;
      font-size: 12px;
      line-height: 1.5;
    }

    .workspace {
      padding: 20px;
    }

    .workspace-view {
      display: none;
    }

    .workspace-view.active {
      display: block;
    }

    .brand-tabs {
      display: grid;
      grid-template-columns: repeat(2, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 16px;
    }

    .brand-tab {
      border: 1px solid var(--line);
      background: #fff;
      border-radius: 8px;
      min-height: 72px;
      padding: 14px 18px;
      text-align: left;
      box-shadow: var(--shadow);
      display: flex;
      justify-content: space-between;
      align-items: center;
      transition: border-color .2s, transform .2s, box-shadow .2s;
    }

    .brand-tab:hover {
      transform: translateY(-1px);
      border-color: var(--brand);
    }

    .brand-tab.active {
      color: #fff;
      border-color: transparent;
      background: linear-gradient(135deg, var(--brand), var(--brand-dark));
      box-shadow: 0 8px 22px rgba(86, 54, 195, .2);
    }

    .brand-tab strong {
      display: block;
      font-size: 24px;
      letter-spacing: 0;
    }

    .brand-tab span {
      display: block;
      color: var(--muted);
      font-size: 12px;
      margin-top: 5px;
    }

    .brand-tab.active span {
      color: rgba(255, 255, 255, .78);
    }

    .metrics {
      display: grid;
      grid-template-columns: repeat(2, minmax(180px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }

    .metric-card {
      background: #fff;
      border-radius: 8px;
      border: 1px solid var(--line);
      padding: 16px;
      box-shadow: var(--shadow);
    }

    .metric-card label {
      color: var(--muted);
      font-size: 13px;
    }

    .metric-value {
      margin-top: 8px;
      font-size: 26px;
      font-weight: 700;
    }

    .workbench-head {
      margin-bottom: 16px;
      display: flex;
      justify-content: space-between;
      gap: 16px;
      align-items: flex-end;
    }

    .workbench-head h2,
    .workbench-panel-title h3 {
      margin: 0;
      font-size: 20px;
    }

    .workbench-head p {
      margin: 6px 0 0;
      color: var(--muted);
      font-size: 13px;
    }

    .workbench-metrics {
      display: grid;
      grid-template-columns: repeat(4, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }

    .workbench-panel {
      margin-bottom: 16px;
      overflow: hidden;
    }

    .workbench-panel-title {
      min-height: 56px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 0 20px;
      border-bottom: 1px solid var(--line);
    }

    .workbench-toolbar {
      min-height: 58px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 0 20px;
      border-bottom: 1px solid var(--line);
    }

    .workbench-filter-tabs {
      display: flex;
      align-items: stretch;
      gap: 6px;
      min-height: 58px;
    }

    .workbench-table {
      min-width: 1260px;
    }

    .workbench-summary-table {
      min-width: 760px;
    }

    .due-pill {
      display: inline-flex;
      align-items: center;
      min-height: 24px;
      border-radius: 4px;
      padding: 0 8px;
      color: #596273;
      background: #f2f3f6;
      font-size: 12px;
      white-space: nowrap;
    }

    .due-pill.today {
      color: #8a5a00;
      background: #fff4d6;
    }

    .due-pill.overdue,
    .priority-high {
      color: #b42318;
      background: #fdecef;
    }

    .due-pill.untouched {
      color: #77520a;
      background: #fff7e6;
    }

    .priority-pill {
      display: inline-flex;
      min-height: 24px;
      align-items: center;
      border-radius: 4px;
      padding: 0 8px;
      color: #596273;
      background: #f2f3f6;
      font-size: 12px;
      white-space: nowrap;
    }

    .priority-normal {
      color: #18743e;
      background: #e7f7ee;
    }

    .priority-low {
      color: #596273;
      background: #f2f3f6;
    }

    .follow-note {
      max-width: 260px;
      color: var(--muted);
      font-size: 12px;
      line-height: 1.5;
      white-space: pre-wrap;
    }

    .follow-log-list {
      padding: 14px 20px 18px;
      display: grid;
      gap: 10px;
    }

    .follow-log-item {
      display: grid;
      gap: 5px;
      padding: 10px 12px;
      border: 1px solid var(--line);
      border-radius: 6px;
      background: #fff;
    }

    .follow-log-item strong {
      color: #2e3340;
    }

    .detail-dialog {
      width: min(1080px, 100%);
    }

    .detail-body {
      padding: 20px;
      display: grid;
      gap: 16px;
    }

    .detail-hero {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr) auto;
      gap: 16px;
      align-items: center;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--line);
    }

    .detail-title h3 {
      margin: 0 0 5px;
      font-size: 22px;
    }

    .detail-actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .detail-stat-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(120px, 1fr));
      gap: 10px;
    }

    .detail-stat {
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 11px 12px;
      background: #fdfdff;
    }

    .detail-stat label,
    .detail-field label {
      display: block;
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 5px;
    }

    .detail-stat strong {
      color: #242833;
      font-size: 18px;
    }

    .detail-section {
      border: 1px solid var(--line);
      border-radius: 8px;
      overflow: hidden;
      background: #fff;
    }

    .detail-section h4 {
      margin: 0;
      min-height: 44px;
      display: flex;
      align-items: center;
      padding: 0 14px;
      border-bottom: 1px solid var(--line);
      font-size: 14px;
    }

    .detail-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(160px, 1fr));
      gap: 12px;
      padding: 14px;
    }

    .detail-field strong {
      color: #2e3340;
      font-size: 13px;
      line-height: 1.45;
      overflow-wrap: anywhere;
    }

    .detail-notes {
      padding: 14px;
      color: #3d4657;
      font-size: 13px;
      line-height: 1.7;
      white-space: pre-wrap;
    }

    .detail-log-list {
      padding: 14px;
      display: grid;
      gap: 10px;
    }

    .boss-only {
      display: none;
    }

    body[data-role="boss"] .boss-only {
      display: block;
    }

    body[data-role="boss"] .nav-item.boss-only {
      display: flex;
    }

    .filter-panel,
    .content-panel {
      background: #fff;
      border: 1px solid var(--line);
      border-radius: 8px;
      box-shadow: var(--shadow);
    }

    .filter-panel {
      padding: 18px 20px;
      margin-bottom: 16px;
    }

    .filter-grid {
      display: grid;
      grid-template-columns: minmax(220px, 1.4fr) minmax(160px, .8fr) minmax(160px, .8fr) auto auto;
      gap: 12px;
      align-items: end;
    }

    .search-filter-grid {
      grid-template-columns: repeat(4, minmax(150px, 1fr));
    }

    .field label {
      display: block;
      margin-bottom: 7px;
      color: #3c4352;
      font-weight: 600;
      font-size: 13px;
    }

    .field input,
    .field select,
    .field textarea {
      width: 100%;
      min-height: 36px;
      border: 1px solid #d9dce5;
      border-radius: 4px;
      color: var(--text);
      background: #fff;
      padding: 0 11px;
      outline: none;
      transition: border-color .2s, box-shadow .2s;
    }

    .field textarea {
      min-height: 82px;
      resize: vertical;
      padding: 10px 11px;
    }

    .field input:focus,
    .field select:focus,
    .field textarea:focus {
      border-color: var(--brand);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--brand) 14%, transparent);
    }

    .btn {
      min-height: 36px;
      border: 1px solid #d9dce5;
      border-radius: 4px;
      color: #3b4150;
      background: #fff;
      padding: 0 14px;
      transition: border-color .2s, color .2s, background .2s;
      white-space: nowrap;
    }

    .btn:hover {
      border-color: var(--brand);
      color: var(--brand);
    }

    .btn.primary {
      color: #fff;
      border-color: var(--brand);
      background: var(--brand);
    }

    .btn.primary:hover {
      background: var(--brand-dark);
      border-color: var(--brand-dark);
      color: #fff;
    }

    .btn.soft {
      color: var(--brand);
      border-color: var(--brand);
      background: var(--brand-soft);
    }

    .content-panel {
      overflow: hidden;
    }

    .search-heading {
      margin-bottom: 16px;
      display: flex;
      align-items: flex-end;
      justify-content: space-between;
      gap: 16px;
    }

    .search-heading h2 {
      margin: 0;
      font-size: 20px;
    }

    .search-heading p {
      margin: 6px 0 0;
      color: var(--muted);
      font-size: 13px;
    }

    .search-actions {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .card-toolbar {
      min-height: 54px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 14px;
    }

    .creator-card-grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
      gap: 14px;
    }

    .creator-card {
      background: #fff;
      border: 1px solid var(--line);
      border-radius: 8px;
      box-shadow: var(--shadow);
      padding: 16px;
      min-height: 250px;
      display: flex;
      flex-direction: column;
      gap: 12px;
    }

    .creator-card-head {
      display: flex;
      align-items: flex-start;
      gap: 12px;
    }

    .creator-card-title {
      min-width: 0;
      flex: 1;
    }

    .creator-card-title h3 {
      margin: 0 0 4px;
      font-size: 16px;
    }

    .creator-card-meta {
      display: grid;
      gap: 7px;
      color: #3d4657;
      font-size: 13px;
    }

    .creator-card-notes {
      color: var(--muted);
      background: #f8f9fc;
      border: 1px solid #edf0f5;
      border-radius: 6px;
      padding: 9px 10px;
      min-height: 42px;
      font-size: 12px;
      line-height: 1.5;
    }

    .creator-card-actions {
      margin-top: auto;
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }

    .creator-card-actions .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }

    .hubstudio-select {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      color: var(--muted);
      font-size: 13px;
      user-select: none;
    }

    .hubstudio-select input {
      width: 16px;
      height: 16px;
      accent-color: var(--primary);
    }

    .hubstudio-batch-actions {
      display: none;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .hubstudio-batch-actions.active {
      display: flex;
    }

    .hubstudio-invite-name {
      width: min(280px, 100%);
      height: 36px;
      border: 1px solid #d9dce5;
      border-radius: 6px;
      padding: 0 10px;
      color: var(--text);
      background: #fff;
      outline: none;
    }

    .hubstudio-send-toggle {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 13px;
      color: var(--muted);
      user-select: none;
    }

    .hubstudio-send-toggle input {
      width: 15px;
      height: 15px;
      accent-color: var(--primary);
    }

    .check-line {
      min-height: 36px;
      display: inline-flex;
      align-items: center;
      gap: 8px;
      color: var(--muted);
      font-size: 13px;
      user-select: none;
    }

    .check-line input {
      width: 16px;
      height: 16px;
      accent-color: var(--brand);
    }

    .ai-analysis {
      margin-top: 12px;
      border: 1px solid color-mix(in srgb, var(--brand) 22%, var(--line));
      border-radius: 8px;
      padding: 11px 12px;
      background: color-mix(in srgb, var(--brand-soft) 62%, #fff);
      display: grid;
      gap: 8px;
    }

    .ai-analysis-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }

    .ai-score {
      color: var(--brand-dark);
      font-size: 18px;
      font-weight: 800;
    }

    .ai-summary {
      margin: 0;
      color: #343b49;
      line-height: 1.5;
      font-size: 13px;
    }

    .ai-brand-fit {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr);
      gap: 4px 10px;
      align-items: baseline;
      padding: 9px 10px;
      border-radius: 6px;
      background: rgba(255, 255, 255, .62);
    }

    .ai-brand-fit .muted {
      grid-column: 1 / -1;
    }

    .ai-brand-fit strong {
      color: var(--brand-dark);
      font-size: 16px;
    }

    .ai-brand-fit span {
      color: #596273;
      font-size: 12px;
      line-height: 1.45;
    }

    .ai-level-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
    }

    .ai-level-item {
      display: grid;
      gap: 3px;
      padding: 9px 10px;
      border-radius: 6px;
      background: rgba(255, 255, 255, .62);
    }

    .ai-level-item span {
      color: var(--muted);
      font-size: 12px;
    }

    .ai-level-item strong {
      color: #343b49;
      font-size: 15px;
    }

    .ai-level-item small {
      color: #687080;
      line-height: 1.4;
    }

    .ai-list {
      margin: 0;
      padding-left: 18px;
      color: #596273;
      line-height: 1.55;
      font-size: 12px;
    }

    .ai-action {
      display: inline-flex;
      align-items: center;
      min-height: 24px;
      border-radius: 4px;
      padding: 0 8px;
      color: #18743e;
      background: #e7f7ee;
      font-size: 12px;
      white-space: nowrap;
    }

    .ai-action.watch {
      color: #77520a;
      background: #fff7e6;
    }

    .ai-action.skip {
      color: #9f2f3d;
      background: #fdecef;
    }

    .message-target {
      color: var(--muted);
      margin: 0 0 14px;
    }

    .message-editor {
      width: 100%;
      min-height: 190px;
      border: 1px solid #d9dce5;
      border-radius: 6px;
      color: var(--text);
      background: #fff;
      padding: 12px;
      outline: none;
      resize: vertical;
      line-height: 1.6;
    }

    .stage-tabs {
      height: 54px;
      display: flex;
      align-items: stretch;
      padding: 0 20px;
      border-bottom: 1px solid var(--line);
      gap: 6px;
    }

    .stage-tab {
      border: 0;
      background: transparent;
      color: #5e6572;
      padding: 0 12px;
      border-bottom: 2px solid transparent;
      position: relative;
    }

    .stage-tab.active {
      color: var(--brand);
      font-weight: 700;
    }

    .stage-tab.active::after {
      content: "";
      position: absolute;
      left: 50%;
      bottom: -1px;
      width: 32px;
      height: 2px;
      background: var(--brand);
      transform: translateX(-50%);
    }

    .sample-panel {
      padding: 0;
    }

    .sample-status-tabs {
      min-height: 58px;
      display: flex;
      align-items: center;
      gap: 22px;
      padding: 0 24px;
      border-bottom: 1px solid var(--line);
      overflow-x: auto;
    }

    .sample-status-tab {
      min-height: 34px;
      border: 0;
      border-radius: 6px;
      color: #1f2530;
      background: transparent;
      padding: 0 8px;
      font-weight: 600;
      white-space: nowrap;
    }

    .sample-status-tab.active {
      color: var(--brand);
      background: var(--brand-soft);
    }

    .sample-status-count {
      margin-left: 4px;
      color: #596273;
      font-weight: 700;
    }

    .sample-status-dot {
      width: 7px;
      height: 7px;
      display: inline-block;
      margin-left: 8px;
      border-radius: 50%;
      background: #e95360;
      vertical-align: middle;
    }

    .sample-filter-row {
      display: grid;
      grid-template-columns: minmax(320px, 420px) minmax(180px, 280px) auto;
      gap: 14px;
      padding: 0 24px 22px;
      align-items: center;
    }

    .sample-search-box {
      height: 36px;
      display: grid;
      grid-template-columns: 108px 1fr 38px;
      align-items: center;
      border: 1px solid #d9dce5;
      border-radius: 4px;
      background: #fff;
      overflow: hidden;
    }

    .sample-search-box select,
    .sample-search-box input,
    .sample-search-box button {
      height: 34px;
      min-height: 34px;
      border: 0;
      background: #fff;
      outline: none;
    }

    .sample-search-box select {
      padding-left: 12px;
      color: #2e3440;
    }

    .sample-search-box input {
      min-width: 0;
      border-left: 1px solid #edf0f5;
      padding: 0 10px;
    }

    .sample-search-box button {
      color: #6a7382;
      border-left: 1px solid #edf0f5;
    }

    .sample-search-box:focus-within {
      border-color: var(--brand);
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--brand) 14%, transparent);
    }

    .sample-list {
      padding: 0 24px 22px;
      overflow-x: auto;
    }

    .sample-table {
      min-width: 1580px;
    }

    .sample-status-select {
      height: 32px;
      border: 1px solid #d9dce5;
      border-radius: 4px;
      color: #2e3440;
      background: #fff;
      padding: 0 9px;
      outline: none;
    }

    .sample-product-name {
      max-width: 360px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      font-weight: 700;
      color: #1f2530;
    }

    .sample-meta-pill {
      display: inline-flex;
      min-height: 28px;
      align-items: center;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 0 9px;
      color: #1f2530;
      background: #fff;
      font-weight: 700;
      white-space: nowrap;
    }

    .table-toolbar {
      min-height: 56px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 12px 20px;
    }

    .chips {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
    }

    .chip {
      height: 28px;
      display: inline-flex;
      align-items: center;
      border-radius: 16px;
      padding: 0 12px;
      color: var(--brand);
      background: var(--brand-soft);
      border: 1px solid transparent;
      font-size: 12px;
    }

    .chip.neutral {
      color: #5d6675;
      background: #f5f6f8;
      border-color: #ebedf2;
    }

    .toolbar-actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      justify-content: flex-end;
    }

    .group-tools {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .group-tools select,
    .group-tools input {
      height: 34px;
      border: 1px solid var(--line);
      border-radius: 6px;
      padding: 0 10px;
      background: #fff;
      color: var(--text);
      font-size: 13px;
    }

    .group-tools input {
      width: 210px;
    }

    .table-wrap {
      padding: 0 20px 18px;
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      min-width: 1080px;
    }

    th {
      height: 42px;
      color: #5f6775;
      background: #f5f6f8;
      border-bottom: 1px solid var(--line);
      font-weight: 700;
      text-align: left;
      padding: 0 12px;
      white-space: nowrap;
    }

    td {
      border-bottom: 1px solid #edf0f5;
      padding: 12px;
      vertical-align: middle;
    }

    tr:hover td {
      background: #fafbfe;
    }

    .check-cell {
      width: 42px;
      text-align: center;
    }

    .creator-cell {
      display: flex;
      align-items: flex-start;
      gap: 12px;
      min-width: 250px;
    }

    .avatar {
      width: 46px;
      height: 46px;
      border-radius: 50%;
      color: #fff;
      background: linear-gradient(135deg, var(--brand), var(--accent));
      display: grid;
      place-items: center;
      font-weight: 700;
      flex: 0 0 46px;
    }

    .avatar-button {
      border: 0;
      padding: 0;
      cursor: pointer;
      font: inherit;
    }

    .avatar-button:hover {
      box-shadow: 0 0 0 3px color-mix(in srgb, var(--brand) 18%, transparent);
    }

    .creator-name {
      font-weight: 700;
      color: #2e3340;
      margin-bottom: 4px;
    }

    .muted {
      color: var(--muted);
      font-size: 12px;
    }

    .mini-tags {
      display: flex;
      gap: 5px;
      margin-top: 6px;
      flex-wrap: wrap;
    }

    .mini-tag {
      color: #666f80;
      background: #f2f3f6;
      border-radius: 3px;
      padding: 2px 6px;
      font-size: 11px;
    }

    .type-tag,
    .stage-badge,
    .star-badge {
      display: inline-flex;
      align-items: center;
      height: 24px;
      border-radius: 4px;
      padding: 0 8px;
      font-size: 12px;
      white-space: nowrap;
    }

    .type-tag {
      color: var(--brand);
      background: var(--brand-soft);
    }

    .star-badge {
      color: #6b3d00;
      background: #fff1c2;
      border: 1px solid #f5d56c;
      font-weight: 700;
    }

    .star-badge.empty {
      color: #697386;
      background: #f2f3f6;
      border-color: #e3e6ed;
      font-weight: 600;
    }

    .stage-badge.follow {
      color: #8a5a00;
      background: #fff4d6;
    }

    .stage-badge.connected {
      color: #18743e;
      background: #e7f7ee;
    }

    .stage-badge.sample {
      color: #a4313c;
      background: #fdecef;
    }

    .status-badge {
      display: inline-flex;
      align-items: center;
      height: 24px;
      border-radius: 4px;
      padding: 0 8px;
      color: #5f3b00;
      background: #fff4d6;
      font-size: 12px;
      white-space: nowrap;
    }

    .status-badge.approved {
      color: #18743e;
      background: #e7f7ee;
    }

    .status-badge.rejected {
      color: #b42318;
      background: #fdecef;
    }

    .action-stack {
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 5px;
    }

    .action-row,
    .bd-assignment {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .bd-assignment select {
      min-height: 30px;
      border: 1px solid var(--line);
      border-radius: 4px;
      padding: 0 8px;
      color: var(--text);
      background: #fff;
      font-size: 12px;
    }

    .text-btn {
      border: 0;
      padding: 0;
      background: transparent;
      color: var(--brand);
      font-size: 12px;
    }

    .text-btn:hover {
      color: var(--brand-dark);
    }

    .text-btn.danger {
      color: #b42318;
    }

    .text-btn.danger:hover {
      color: #861b12;
    }

    .empty {
      display: none;
      padding: 44px 20px 54px;
      text-align: center;
      color: var(--muted);
      border-top: 1px solid var(--line);
    }

    .content-panel.is-empty .empty {
      display: block;
    }

    .content-panel.is-empty .table-wrap {
      display: none;
    }

    .modal {
      position: fixed;
      inset: 0;
      display: none;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: rgba(13, 17, 28, .38);
      z-index: 30;
    }

    .modal.open {
      display: flex;
    }

    .dialog {
      width: min(820px, 100%);
      max-height: min(760px, calc(100vh - 48px));
      overflow: auto;
      background: #fff;
      border-radius: 8px;
      box-shadow: 0 22px 60px rgba(0, 0, 0, .22);
    }

    .dialog-header {
      height: 58px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0 20px;
      border-bottom: 1px solid var(--line);
    }

    .dialog-header h2 {
      margin: 0;
      font-size: 17px;
    }

    .close-btn {
      width: 32px;
      height: 32px;
      border-radius: 4px;
      border: 0;
      background: transparent;
      color: #687080;
      font-size: 24px;
      line-height: 1;
    }

    .close-btn:hover {
      color: var(--brand);
      background: var(--brand-soft);
    }

    .creator-form {
      padding: 20px;
    }

    .form-grid {
      display: grid;
      grid-template-columns: repeat(2, minmax(220px, 1fr));
      gap: 14px;
    }

    .form-grid .wide {
      grid-column: 1 / -1;
    }

    .dialog-footer {
      display: flex;
      justify-content: flex-end;
      gap: 10px;
      padding-top: 18px;
      margin-top: 18px;
      border-top: 1px solid var(--line);
    }

    .toast {
      position: fixed;
      right: 24px;
      top: 80px;
      min-width: 180px;
      max-width: 320px;
      display: none;
      padding: 11px 14px;
      border-radius: 6px;
      color: #1f6b3c;
      background: #e8f7ee;
      border: 1px solid #ccebd8;
      box-shadow: var(--shadow);
      z-index: 50;
    }

    .toast.error {
      color: #9f2f3d;
      background: #fdecef;
      border-color: #f7ced4;
    }

    .toast.show {
      display: block;
    }

    @media (max-width: 1040px) {
      .login-screen {
        grid-template-columns: 1fr;
        padding: 32px 24px;
      }

      .login-visual {
        min-height: auto;
        align-items: flex-start;
      }

      .login-brand-title {
        font-size: 48px;
      }

      .login-art {
        display: none;
      }

      .login-platform-label {
        display: none;
      }

      .login-card {
        justify-self: stretch;
      }

      .sidebar {
        display: none;
      }

      .filter-grid,
      .metrics,
      .workbench-metrics {
        grid-template-columns: repeat(2, minmax(160px, 1fr));
      }
    }

    @media (max-width: 680px) {
      .topbar {
        align-items: flex-start;
        justify-content: center;
        flex-direction: column;
        height: auto;
        min-height: 64px;
        gap: 4px;
        padding: 12px 16px;
      }

      .workspace {
        padding: 14px;
      }

      .brand-tabs,
      .metrics,
      .workbench-metrics,
      .card-toolbar,
      .search-heading,
      .filter-grid,
      .form-grid {
        grid-template-columns: 1fr;
        flex-direction: column;
        align-items: stretch;
      }

      .stage-tabs {
        overflow-x: auto;
      }

      .sample-status-tabs {
        padding: 0 14px;
      }

      .sample-filter-row {
        grid-template-columns: 1fr;
        padding: 0 14px 18px;
      }

      .table-toolbar {
        align-items: flex-start;
        flex-direction: column;
      }

      .toolbar-actions {
        justify-content: flex-start;
      }

      .group-tools {
        width: 100%;
        align-items: stretch;
      }

      .group-tools select,
      .group-tools input,
      .group-tools .btn,
      .search-actions .btn {
        width: 100%;
      }
    }
  </style>
</head>
<body data-brand="MIR">
  <section class="login-screen" id="loginScreen">
    <div class="login-photo-band" aria-hidden="true">
      <div class="login-photo one"></div>
      <div class="login-photo two"></div>
    </div>
    <div class="login-visual" aria-hidden="true">
      <h2 class="login-brand-title"><strong>MOMO</strong><span>Ops</span></h2>
      <div class="login-art">
        <div class="phone-art"></div>
        <div class="video-card primary"></div>
        <div class="video-card secondary"></div>
        <div class="play-badge one"></div>
        <div class="play-badge two"></div>
        <div class="spark one"></div>
        <div class="spark two"></div>
      </div>
    </div>
    <div class="login-platform-label" aria-hidden="true">达人营销管理平台</div>
    <div class="login-card">
      <h1>MOMOOps</h1>
      <p>BOSS 账号进入审批端，BD 账号进入员工端。</p>
      <form class="login-form" id="loginForm">
        <div class="field">
          <label for="loginUsername">账号</label>
          <input id="loginUsername" name="username" autocomplete="username" required>
        </div>
        <div class="field">
          <label for="loginPassword">密码</label>
          <input id="loginPassword" name="password" type="password" autocomplete="current-password" required>
        </div>
        <div class="login-tools">
          <button class="btn" id="savePasswordButton" type="button">保存密码</button>
          <button class="btn" id="changePasswordButton" type="button">修改密码</button>
        </div>
        <p class="login-error" id="loginError"></p>
        <button class="btn primary" type="submit">登录</button>
      </form>
    </div>
  </section>

  <div class="shell" id="appShell" hidden>
    <aside class="sidebar">
      <div class="brand-mark">
        <div class="brand-dot">M</div>
        <div>
          <div class="brand-name">MOMOOps</div>
          <div class="muted">达人营销管理</div>
        </div>
      </div>
      <nav class="nav">
        <button class="nav-item active" data-nav-target="workbench" id="workbenchNav" type="button">BD工作台</button>
        <button class="nav-item" data-nav-target="search" type="button">达人搜索</button>
        <button class="nav-item" data-nav-target="all" type="button">达人管理</button>
        <button class="nav-item" data-nav-target="sample" type="button">样品申请</button>
        <button class="nav-item" data-nav-target="overview" type="button">数据概览</button>
        <button class="nav-item boss-only" data-nav-target="ai" type="button">AI设置</button>
      </nav>
      <section class="sidebar-ai" aria-label="询问AI">
        <div class="sidebar-ai-head">
          <strong>询问AI</strong>
          <button class="sidebar-ai-clear" id="clearAiChat" type="button">清空</button>
        </div>
        <div class="sidebar-ai-messages" id="aiChatMessages" role="log" aria-live="polite"></div>
        <form class="sidebar-ai-form" id="aiChatForm">
          <textarea class="sidebar-ai-input" id="aiChatInput" rows="2" placeholder="输入问题..."></textarea>
          <button class="sidebar-ai-send" id="aiChatSend" type="submit">发送</button>
        </form>
        <div class="sidebar-ai-status" id="aiChatStatus"></div>
      </section>
    </aside>

    <main class="main">
      <header class="topbar">
        <h1 class="page-title" id="pageTitle">达人搜索</h1>
        <div class="topbar-meta">
          <div class="notification-box">
            <button class="btn notification-button" id="notificationButton" type="button">
              通知 <span class="notification-badge" id="notificationBadge" hidden>0</span>
            </button>
            <div class="notification-panel" id="notificationPanel" hidden>
              <div class="notification-panel-head">
                <strong>通知</strong>
                <button class="text-btn" id="markAllNotificationsRead" type="button">全部已读</button>
              </div>
              <div class="notification-list" id="notificationList"></div>
            </div>
          </div>
          <span id="currentUserMeta">未登录</span>
          <button class="btn" id="logoutButton" type="button">退出</button>
        </div>
      </header>

      <section class="workspace">
        <section class="workspace-view active" id="workbenchView">
          <div class="workbench-head">
            <div>
              <h2 id="workbenchTitle">BD工作台</h2>
              <p id="workbenchSubtitle">查看分配给我的达人，记录每一次跟进，并处理今天要跟进的任务。</p>
            </div>
          </div>

          <div class="brand-tabs">
            <button class="brand-tab active" data-workbench-brand-tab="MIR" type="button">
              <div>
                <strong>MIR HOME</strong>
                <span>BD工作台</span>
              </div>
              <b id="workbenchMirCount">0</b>
            </button>
            <button class="brand-tab" data-workbench-brand-tab="OKUYOSHI" type="button">
              <div>
                <strong>OKUYOSHI</strong>
                <span>BD工作台</span>
              </div>
              <b id="workbenchOkuyoshiCount">0</b>
            </button>
          </div>

          <div class="workbench-metrics">
            <div class="metric-card">
              <label>负责达人</label>
              <div class="metric-value" id="workbenchTotal">0</div>
            </div>
            <div class="metric-card">
              <label>今天待跟进</label>
              <div class="metric-value" id="workbenchDueToday">0</div>
            </div>
            <div class="metric-card">
              <label>已逾期</label>
              <div class="metric-value" id="workbenchOverdue">0</div>
            </div>
            <div class="metric-card">
              <label>未跟进</label>
              <div class="metric-value" id="workbenchUntouched">0</div>
            </div>
          </div>

          <section class="content-panel workbench-panel boss-only" id="bossSummaryPanel">
            <div class="workbench-panel-title">
              <h3>BD 负责情况</h3>
              <span class="muted">按逾期和今日任务排序</span>
            </div>
            <div class="table-wrap">
              <table class="workbench-summary-table">
                <thead>
                  <tr>
                    <th>BD</th>
                    <th>负责达人</th>
                    <th>活跃跟进</th>
                    <th>今天待跟进</th>
                    <th>已逾期</th>
                    <th>未跟进</th>
                  </tr>
                </thead>
                <tbody id="bdSummaryRows"></tbody>
              </table>
            </div>
          </section>

          <section class="content-panel workbench-panel" id="workbenchPanel">
            <div class="workbench-toolbar">
              <div class="workbench-filter-tabs" id="workbenchFilterTabs">
                <button class="stage-tab active" data-workbench-filter="active" type="button">活跃任务</button>
                <button class="stage-tab" data-workbench-filter="today" type="button">今天</button>
                <button class="stage-tab" data-workbench-filter="overdue" type="button">逾期</button>
                <button class="stage-tab" data-workbench-filter="untouched" type="button">未跟进</button>
                <button class="stage-tab" data-workbench-filter="all" type="button">全部</button>
              </div>
              <span class="chip neutral" id="workbenchResultCount">共 0 条</span>
            </div>
            <div class="table-wrap">
              <table class="workbench-table">
                <thead>
                  <tr>
                    <th>达人信息</th>
                    <th>负责人</th>
                    <th>阶段 / 状态</th>
                    <th>优先级</th>
                    <th>下次跟进</th>
                    <th>最近跟进</th>
                    <th>最新记录</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody id="workbenchRows"></tbody>
              </table>
            </div>
            <div class="empty" id="workbenchEmpty">当前筛选下暂无跟进任务</div>
          </section>

          <section class="content-panel workbench-panel" id="recentLogsPanel">
            <div class="workbench-panel-title">
              <h3>最近跟进记录</h3>
              <span class="muted">系统内记录，不再只依赖备注</span>
            </div>
            <div class="follow-log-list" id="recentFollowUpLogs"></div>
          </section>
        </section>

        <section class="workspace-view" id="managementView">
        <div class="brand-tabs">
          <button class="brand-tab active" data-brand-tab="MIR" type="button">
            <div>
              <strong>MIR</strong>
              <span>当前业务线</span>
            </div>
            <b id="mirCount">0</b>
          </button>
          <button class="brand-tab" data-brand-tab="OKUYOSHI" type="button">
            <div>
              <strong>OKUYOSHI</strong>
              <span>当前业务线</span>
            </div>
            <b id="okuyoshiCount">0</b>
          </button>
        </div>

        <div class="metrics">
          <div class="metric-card">
            <label>跟进中</label>
            <div class="metric-value" id="countFollow">0</div>
          </div>
          <div class="metric-card">
            <label>已建联</label>
            <div class="metric-value" id="countConnected">0</div>
          </div>
        </div>

        <form class="filter-panel" id="filterForm">
          <div class="filter-grid">
            <div class="field">
              <label for="searchInput">达人筛选</label>
              <input id="searchInput" name="q" placeholder="达人ID / 昵称 / 账号 / 联系方式 / 出单备注">
            </div>
            <div class="field">
              <label for="platformFilter">平台</label>
              <select id="platformFilter" name="platform">
                <option value="">全部平台</option>
              </select>
            </div>
            <div class="field">
              <label for="starRatingFilter">达人星级</label>
              <select id="starRatingFilter" name="star_rating">
                <option value="">全部星级</option>
                <option value="5">5 星</option>
                <option value="4">4 星</option>
                <option value="3">3 星</option>
                <option value="2">2 星</option>
                <option value="1">1 星</option>
                <option value="unrated">未评级</option>
              </select>
            </div>
            <div class="field">
              <label for="groupFilter">自定义分组</label>
              <select id="groupFilter" name="custom_group">
                <option value="">全部分组</option>
                <option value="__ungrouped__">未分组</option>
              </select>
            </div>
            <div class="field">
              <label for="countryFilter">国家 / 地区</label>
              <input id="countryFilter" name="country" placeholder="输入国家或地区">
            </div>
            <button class="btn primary" type="submit">查询</button>
            <button class="btn" id="resetFilters" type="button">重置</button>
          </div>
        </form>

        <section class="content-panel" id="contentPanel">
          <div class="stage-tabs">
            <button class="stage-tab active" data-stage="跟进中" type="button">跟进中</button>
            <button class="stage-tab" data-stage="已建联" type="button">已建联</button>
          </div>

          <div class="table-toolbar">
            <div class="chips">
              <span class="chip" id="activeBrandChip">MIR</span>
              <span class="chip neutral" id="resultCount">共 0 条</span>
              <span class="chip neutral" id="selectedCount">已选 0 条</span>
            </div>
            <div class="group-tools" aria-label="自定义分组">
              <select id="batchGroupSelect" aria-label="选择已有分组">
                <option value="">已有分组</option>
              </select>
              <input id="batchGroupName" placeholder="新建分组">
              <button class="btn soft" id="addCustomGroup" type="button">添加分组</button>
              <button class="btn soft" id="batchSetGroup" type="button">批量分组</button>
              <button class="btn" id="batchClearGroup" type="button">移出分组</button>
            </div>
            <div class="toolbar-actions">
              <button class="btn soft" id="batchFollow" type="button">批量设为跟进中</button>
              <button class="btn soft" id="batchConnected" type="button">批量设为已建联</button>
              <button class="btn soft" id="downloadImportTemplate" type="button">下载导入模板</button>
              <button class="btn soft" id="importConnectedCreators" type="button">导入已建联达人</button>
              <input id="connectedCreatorImportFile" type="file" accept=".xlsx" hidden>
              <button class="btn primary" id="openCreatorModal" type="button">新增达人</button>
            </div>
          </div>

          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th class="check-cell"><input id="selectAll" type="checkbox" aria-label="全选"></th>
                  <th>达人信息</th>
                  <th>达人类型</th>
                  <th>自定义分组</th>
                  <th>建联信息</th>
                  <th>联系方式</th>
                  <th>阶段</th>
                  <th>合作进度</th>
                  <th>更新时间</th>
                  <th>操作</th>
                </tr>
              </thead>
              <tbody id="creatorRows"></tbody>
            </table>
          </div>
          <div class="empty" id="emptyState">当前标签页暂无达人</div>
        </section>
        </section>

        <section class="workspace-view" id="searchView">
          <div class="brand-tabs">
            <button class="brand-tab active" data-search-brand-tab="MIR" type="button">
              <div>
                <strong>MIR</strong>
                <span>当前搜索结果</span>
              </div>
              <b id="searchMirCount">0</b>
            </button>
            <button class="brand-tab" data-search-brand-tab="OKUYOSHI" type="button">
              <div>
                <strong>OKUYOSHI</strong>
                <span>当前搜索结果</span>
              </div>
              <b id="searchOkuyoshiCount">0</b>
            </button>
          </div>
          <input id="searchBrand" name="brand" type="hidden" value="MIR">

          <div class="search-heading">
            <div>
              <h2>达人搜索</h2>
              <p>在 Hubstudio 搜索达人，查看卡片，生成邀约文案，并记录邀请进展。</p>
            </div>
            <div class="search-actions">
              <button class="btn soft" id="clearCreatorSearchCache" type="button">清理缓存</button>
              <button class="btn primary" id="openCreatorFromSearch" type="button">新增达人</button>
            </div>
          </div>

          <form class="filter-panel" id="creatorSearchForm">
            <div class="filter-grid search-filter-grid">
              <div class="field">
                <label for="creatorSearchKeyword">达人搜索</label>
                <input id="creatorSearchKeyword" name="q" placeholder="昵称 / 账号 / 联系方式 / 出单备注 / 备注">
              </div>
              <div class="field">
                <label for="creatorSearchCategory">类目</label>
                <select id="creatorSearchCategory" name="category">
                  <option value="">全部类目</option>
                  <option value="美妆">美妆个护</option>
                  <option value="家居">居家日用</option>
                  <option value="厨房">厨房用具</option>
                  <option value="家纺">家纺布艺</option>
                  <option value="家电">家用电器</option>
                  <option value="女装">女装与内衣</option>
                  <option value="鞋">鞋靴</option>
                  <option value="母婴">母婴用品</option>
                  <option value="运动">运动户外</option>
                  <option value="玩具">玩具与爱好</option>
                  <option value="健康">健康</option>
                  <option value="生活方式">生活方式</option>
                </select>
              </div>
              <div class="field">
                <label for="creatorSearchMinFollowers">最少粉丝</label>
                <input id="creatorSearchMinFollowers" name="min_followers" type="number" min="0" placeholder="1000">
              </div>
              <div class="field">
                <label for="creatorSearchMaxFollowers">最多粉丝</label>
                <input id="creatorSearchMaxFollowers" name="max_followers" type="number" min="0" placeholder="50000">
              </div>
              <div class="field">
                <label for="creatorSearchGmv">GMV 分组</label>
                <select id="creatorSearchGmv" name="gmv_group">
                  <option value="">全部 GMV 分组</option>
                  <option value="0円-10千円">0円-10千円</option>
                  <option value="10千円-100千円">10千円-100千円</option>
                  <option value="100千円-1百万円">100千円-1百万円</option>
                  <option value="1百万円+">1百万円+</option>
                </select>
              </div>
              <div class="field">
                <label for="creatorSearchStar">达人星级</label>
                <select id="creatorSearchStar" name="star_rating">
                  <option value="">全部星级</option>
                  <option value="5">5 星</option>
                  <option value="4">4 星</option>
                  <option value="3">3 星</option>
                  <option value="2">2 星</option>
                  <option value="1">1 星</option>
                  <option value="unrated">未评级</option>
                </select>
              </div>
              <div class="field">
                <label for="creatorSearchMinViews">最低平均视频播放</label>
                <input id="creatorSearchMinViews" name="min_avg_video_views" type="number" min="0" placeholder="1000">
              </div>
              <div class="field">
                <label for="creatorSearchTarget">搜索对象</label>
                <select id="creatorSearchTarget" name="search_target">
                  <option value="creator">达人</option>
                  <option value="product">推广商品</option>
                  <option value="tag">标签</option>
                </select>
              </div>
              <div class="field">
                <label for="creatorSearchCountry">国家 / 地区</label>
                <input id="creatorSearchCountry" name="country" placeholder="JP / US / EU">
              </div>
              <button class="btn primary" type="submit">搜索</button>
              <button class="btn" id="resetCreatorSearch" type="button">重置</button>
            </div>
          </form>

          <div class="card-toolbar">
            <div class="chips">
              <span class="chip" id="searchBrandChip">MIR</span>
              <span class="chip neutral" id="searchResultCount">共 0 张卡片</span>
              <span class="chip neutral" id="hubstudioSelectedCount">已选 0 个</span>
            </div>
            <div class="hubstudio-batch-actions" id="hubstudioBatchActions">
              <input class="hubstudio-invite-name" id="batchInvitationName" placeholder="指定邀请名称">
              <label class="hubstudio-send-toggle"><input id="batchConfirmSend" type="checkbox">选中后自动发送</label>
              <button class="btn soft" id="selectAllHubstudio" type="button">全选当前结果</button>
              <button class="btn soft" id="clearHubstudioSelection" type="button">清空选择</button>
              <button class="btn soft" id="batchAiAnalyze" type="button">AI批量分析选中</button>
              <button class="btn primary" id="batchHubstudioInvite" type="button">批量邀请选中</button>
            </div>
          </div>

          <div class="creator-card-grid" id="searchCards"></div>
          <div class="empty" id="searchEmpty">暂无搜索结果。设置条件后点击搜索。</div>
        </section>

        <section class="workspace-view" id="sampleView">
          <div class="brand-tabs">
            <button class="brand-tab active" data-sample-brand-tab="MIR" type="button">
              <div>
                <strong>MIR</strong>
                <span>当前业务线</span>
              </div>
              <b id="sampleMirCount">0</b>
            </button>
            <button class="brand-tab" data-sample-brand-tab="OKUYOSHI" type="button">
              <div>
                <strong>OKUYOSHI</strong>
                <span>当前业务线</span>
              </div>
              <b id="sampleOkuyoshiCount">0</b>
            </button>
          </div>

          <section class="content-panel sample-panel" id="samplePanel">
            <div class="sample-status-tabs" id="sampleStatusTabs"></div>
            <form class="sample-filter-row" id="sampleFilterForm">
              <div class="sample-search-box">
                <select id="sampleSearchField" aria-label="搜索字段">
                  <option value="name">达人昵称</option>
                  <option value="product">产品</option>
                </select>
                <input id="sampleSearchInput" name="q" placeholder="搜索达人昵称">
                <button aria-label="搜索" type="submit">⌕</button>
              </div>
              <select class="btn" id="sampleStatusSelect" aria-label="样品状态筛选">
                <option value="全部">全部</option>
                <option value="待审核">待审核</option>
                <option value="已同意">已同意</option>
                <option value="已拒绝">已拒绝</option>
                <option value="待发货">待发货</option>
                <option value="已发货">已发货</option>
                <option value="处理中">处理中</option>
                <option value="已完成">已完成</option>
                <option value="已取消">已取消</option>
              </select>
              <select class="btn" id="sampleHiddenSelect" aria-label="样品申请显示范围">
                <option value="visible">正常申请</option>
                <option value="hidden">已隐藏申请</option>
                <option value="all">全部申请</option>
              </select>
              <button class="btn primary" id="syncSampleRequests" type="button">同步样品申请</button>
            </form>
            <div class="sample-list" id="sampleRows"></div>
            <div class="empty" id="sampleEmpty">当前状态暂无样品申请</div>
          </section>
        </section>

        <section class="workspace-view" id="aiSettingsView">
          <section class="content-panel">
            <div class="workbench-panel-title">
              <h3>AI模型配置</h3>
              <span class="muted" id="aiConfigStatus">未配置</span>
            </div>
            <form class="creator-form" id="aiConfigForm">
              <div class="form-grid">
                <div class="field">
                  <label for="aiProvider">AI平台</label>
                  <select id="aiProvider" name="provider">
                    <option value="openai">OpenAI</option>
                    <option value="deepseek">DeepSeek</option>
                    <option value="openrouter">OpenRouter</option>
                    <option value="kimi">Kimi / Moonshot</option>
                    <option value="qwen">通义千问 DashScope</option>
                    <option value="siliconflow">SiliconFlow</option>
                    <option value="custom">自定义 OpenAI 兼容</option>
                  </select>
                </div>
                <div class="field">
                  <label for="aiModel">模型名称</label>
                  <input id="aiModel" name="model" placeholder="例如 gpt-5.4-mini / deepseek-chat / qwen-plus" required>
                </div>
                <div class="field wide">
                  <label for="aiBaseUrl">Base URL</label>
                  <input id="aiBaseUrl" name="base_url" placeholder="https://api.openai.com/v1" required>
                </div>
                <div class="field">
                  <label for="aiApiKey">API Key</label>
                  <input id="aiApiKey" name="api_key" type="password" autocomplete="off" placeholder="留空则保留已保存的 Key">
                </div>
                <div class="field">
                  <label for="aiTemperature">Temperature</label>
                  <input id="aiTemperature" name="temperature" type="number" min="0" max="2" step="0.1" value="0.2">
                </div>
                <label class="check-line wide">
                  <input id="aiEnabled" name="enabled" type="checkbox">
                  启用AI功能
                </label>
              </div>
              <div class="dialog-footer">
                <button class="btn" id="clearAiKey" type="button">清除已保存Key</button>
                <button class="btn soft" id="testAiConfig" type="button">测试连接</button>
                <button class="btn primary" type="submit">保存配置</button>
              </div>
              <div class="empty" id="aiTestResult" style="display:block">支持 OpenAI 兼容的 /chat/completions 接口。API Key 只保存在本地，不会回显到页面。</div>
            </form>
          </section>
        </section>
      </section>
    </main>
  </div>

  <div class="modal" id="creatorModal" aria-hidden="true">
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="dialogTitle">
      <div class="dialog-header">
        <h2 id="dialogTitle">新增达人</h2>
        <button class="close-btn" id="closeCreatorModal" type="button" aria-label="关闭">&times;</button>
      </div>
      <form class="creator-form" id="creatorForm">
        <div class="form-grid">
          <div class="field">
            <label for="creatorBrand">业务标签</label>
            <select id="creatorBrand" name="brand">
              <option value="MIR">MIR</option>
              <option value="OKUYOSHI">OKUYOSHI</option>
            </select>
          </div>
          <div class="field">
            <label for="creatorStage">阶段</label>
            <select id="creatorStage" name="stage">
              <option value="跟进中">跟进中</option>
              <option value="已建联">已建联</option>
              <option value="样品申请">样品申请</option>
            </select>
          </div>
          <div class="field">
            <label for="creatorCustomGroup">自定义分组</label>
            <input id="creatorCustomGroup" name="custom_group" placeholder="填写分组名称">
          </div>
          <div class="field">
            <label for="creatorSampleStatus">样品状态</label>
            <select id="creatorSampleStatus" name="sample_status">
              <option value="待审核">待审核</option>
              <option value="已同意">已同意</option>
              <option value="已拒绝">已拒绝</option>
              <option value="待发货">待发货</option>
              <option value="已发货">已发货</option>
              <option value="处理中">处理中</option>
              <option value="已完成">已完成</option>
              <option value="已取消">已取消</option>
            </select>
          </div>
          <div class="field">
            <label for="creatorCooperationType">合作类型</label>
            <select id="creatorCooperationType" name="cooperation_type">
              <option value="未填写">未填写</option>
              <option value="公开合作">公开合作</option>
              <option value="定向合作">定向合作</option>
              <option value="机构">机构</option>
              <option value="其他">其他</option>
            </select>
          </div>
          <div class="field">
            <label for="creatorCooperationStage">合作阶段</label>
            <input id="creatorCooperationStage" name="cooperation_stage" placeholder="已建联 / 待发货 / 待发布视频">
          </div>
          <div class="field">
            <label for="creatorPlatformStatus">平台状态</label>
            <input id="creatorPlatformStatus" name="platform_status" placeholder="平台后台显示的状态">
          </div>
          <div class="field">
            <label for="creatorProgressSyncedAt">最近同步时间</label>
            <input id="creatorProgressSyncedAt" name="progress_synced_at" type="datetime-local">
          </div>
          <div class="field">
            <label for="creatorProgressAlert">异常提醒</label>
            <input id="creatorProgressAlert" name="progress_alert" placeholder="如：已签收3天未发布">
          </div>
          <div class="field">
            <label for="creatorName">达人昵称</label>
            <input id="creatorName" name="name" required placeholder="例如：Aki Beauty">
          </div>
          <div class="field">
            <label for="creatorAccount">账号</label>
            <input id="creatorAccount" name="account" placeholder="@account">
          </div>
          <div class="field">
            <label for="creatorPlatform">平台</label>
            <input id="creatorPlatform" name="platform" placeholder="TikTok / Instagram / YouTube">
          </div>
          <div class="field">
            <label for="creatorCountry">国家 / 地区</label>
            <input id="creatorCountry" name="country_or_region" placeholder="JP / US / EU">
          </div>
          <div class="field">
            <label for="creatorContactMethod">联系方式类型</label>
            <input id="creatorContactMethod" name="contact_method" placeholder="Email / WhatsApp / Line">
          </div>
          <div class="field">
            <label for="creatorContactValue">联系方式</label>
            <input id="creatorContactValue" name="contact_value" placeholder="name@example.com">
          </div>
          <div class="field">
            <label for="creatorCategory">达人类型 / 类目</label>
            <input id="creatorCategory" name="category" placeholder="美妆 / 家居 / 生活方式">
          </div>
          <div class="field">
            <label for="creatorFollowers">粉丝数</label>
            <input id="creatorFollowers" name="followers" type="number" min="0" placeholder="12000">
          </div>
          <div class="field">
            <label for="creatorStarRating">达人星级</label>
            <select id="creatorStarRating" name="star_rating">
              <option value="">未评级</option>
              <option value="5">5 星</option>
              <option value="4">4 星</option>
              <option value="3">3 星</option>
              <option value="2">2 星</option>
              <option value="1">1 星</option>
            </select>
          </div>
          <div class="field">
            <label for="creatorGmvRange">GMV 分组</label>
            <select id="creatorGmvRange" name="gmv_range">
              <option value="">未填写</option>
              <option value="0円-10千円">0円-10千円</option>
              <option value="10千円-100千円">10千円-100千円</option>
              <option value="100千円-1百万円">100千円-1百万円</option>
              <option value="1百万円+">1百万円+</option>
            </select>
          </div>
          <div class="field">
            <label for="creatorAvgVideoViews">平均视频播放</label>
            <input id="creatorAvgVideoViews" name="avg_video_views" type="number" min="0" placeholder="1000">
          </div>
          <div class="field wide">
            <label for="creatorProfile">主页链接</label>
            <input id="creatorProfile" name="profile_url" placeholder="https://...">
          </div>
          <div class="field wide">
            <label for="creatorOrderNotes">出单备注</label>
            <textarea id="creatorOrderNotes" name="order_notes" placeholder="记录出单情况、转化反馈、复盘结论"></textarea>
          </div>
          <div class="field wide">
            <label for="creatorNotes">备注</label>
            <textarea id="creatorNotes" name="notes" placeholder="建联进展、样品偏好、报价信息"></textarea>
          </div>
        </div>
        <div class="dialog-footer">
          <button class="btn" id="cancelCreator" type="button">取消</button>
          <button class="btn primary" type="submit">保存</button>
        </div>
      </form>
    </div>
  </div>

  <div class="modal" id="messageModal" aria-hidden="true">
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="messageDialogTitle">
      <div class="dialog-header">
        <h2 id="messageDialogTitle">发送信息</h2>
        <button class="close-btn" id="closeMessageModal" type="button" aria-label="关闭">&times;</button>
      </div>
      <div class="creator-form">
        <p class="message-target" id="messageTarget">未选择达人</p>
        <textarea class="message-editor" id="messageText"></textarea>
        <div class="dialog-footer">
          <button class="btn" id="cancelMessage" type="button">取消</button>
          <button class="btn soft" id="copyMessage" type="button">复制文案</button>
          <button class="btn primary" id="recordMessage" type="button">记录发送</button>
        </div>
      </div>
    </div>
  </div>

  <div class="modal" id="followUpModal" aria-hidden="true">
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="followUpDialogTitle">
      <div class="dialog-header">
        <h2 id="followUpDialogTitle">记录跟进</h2>
        <button class="close-btn" id="closeFollowUpModal" type="button" aria-label="关闭">&times;</button>
      </div>
      <form class="creator-form" id="followUpForm">
        <p class="message-target" id="followUpTarget">未选择达人</p>
        <div class="form-grid">
          <div class="field">
            <label for="followUpMethod">跟进方式</label>
            <select id="followUpMethod" name="contact_method">
              <option value="TikTok私信">TikTok私信</option>
              <option value="Hubstudio">Hubstudio</option>
              <option value="Email">Email</option>
              <option value="WhatsApp">WhatsApp</option>
              <option value="Line">Line</option>
              <option value="企微">企微</option>
              <option value="电话">电话</option>
              <option value="其他">其他</option>
            </select>
          </div>
          <div class="field">
            <label for="followUpResult">跟进结果</label>
            <select id="followUpResult" name="result">
              <option value="未回复">未回复</option>
              <option value="已回复">已回复</option>
              <option value="有兴趣">有兴趣</option>
              <option value="要报价">要报价</option>
              <option value="要样品">要样品</option>
              <option value="已寄样">已寄样</option>
              <option value="待发视频">待发视频</option>
              <option value="拒绝">拒绝</option>
              <option value="已暂停">已暂停</option>
              <option value="已完成">已完成</option>
            </select>
          </div>
          <div class="field">
            <label for="followUpPriority">优先级</label>
            <select id="followUpPriority" name="follow_up_priority">
              <option value="普通">普通</option>
              <option value="高">高</option>
              <option value="低">低</option>
            </select>
          </div>
          <div class="field">
            <label for="nextFollowUpAt">下次跟进时间</label>
            <input id="nextFollowUpAt" name="next_follow_up_at" type="datetime-local">
          </div>
          <div class="field wide">
            <label for="followUpNote">跟进记录</label>
            <textarea id="followUpNote" name="note" placeholder="记录达人回复、报价、寄样、下一步动作"></textarea>
          </div>
        </div>
        <div class="follow-log-list" id="creatorFollowUpLogs"></div>
        <div class="dialog-footer">
          <button class="btn" id="cancelFollowUp" type="button">取消</button>
          <button class="btn primary" type="submit">保存跟进</button>
        </div>
      </form>
    </div>
  </div>

  <div class="modal" id="creatorDetailModal" aria-hidden="true">
    <div class="dialog detail-dialog" role="dialog" aria-modal="true" aria-labelledby="creatorDetailTitle">
      <div class="dialog-header">
        <h2 id="creatorDetailTitle">达人详情</h2>
        <button class="close-btn" id="closeCreatorDetailModal" type="button" aria-label="关闭">&times;</button>
      </div>
      <div class="detail-body" id="creatorDetailBody">
        <div class="muted">正在读取达人详情...</div>
      </div>
    </div>
  </div>

  <div class="modal" id="orderRecordModal" aria-hidden="true">
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="orderRecordDialogTitle">
      <div class="dialog-header">
        <h2 id="orderRecordDialogTitle">添加出单数据</h2>
        <button class="close-btn" id="closeOrderRecordModal" type="button" aria-label="关闭">&times;</button>
      </div>
      <form class="creator-form" id="orderRecordForm">
        <p class="message-target" id="orderRecordTarget">未选择达人</p>
        <div class="form-grid">
          <div class="field">
            <label for="orderRecordDate">出单日期</label>
            <input id="orderRecordDate" name="order_date" type="date" required>
          </div>
          <div class="field">
            <label for="orderRecordCount">订单数</label>
            <input id="orderRecordCount" name="order_count" type="number" min="1" step="1" required>
          </div>
          <div class="field">
            <label for="orderRecordAmount">出单金额</label>
            <input id="orderRecordAmount" name="order_amount" type="number" min="0" step="0.01" placeholder="可不填">
          </div>
          <div class="field">
            <label for="orderRecordCurrency">币种</label>
            <select id="orderRecordCurrency" name="currency">
              <option value="JPY">JPY</option>
              <option value="USD">USD</option>
              <option value="CNY">CNY</option>
              <option value="EUR">EUR</option>
              <option value="GBP">GBP</option>
            </select>
          </div>
          <div class="field wide">
            <label for="orderRecordNote">出单备注</label>
            <textarea id="orderRecordNote" name="note" placeholder="记录来源、产品、异常情况或复盘结论"></textarea>
          </div>
        </div>
        <div class="dialog-footer">
          <button class="btn" id="cancelOrderRecord" type="button">取消</button>
          <button class="btn primary" type="submit">保存出单</button>
        </div>
      </form>
    </div>
  </div>

  <div class="modal" id="connectedProductModal" aria-hidden="true">
    <div class="dialog" role="dialog" aria-modal="true" aria-labelledby="connectedProductDialogTitle">
      <div class="dialog-header">
        <h2 id="connectedProductDialogTitle">添加建联产品</h2>
        <button class="close-btn" id="closeConnectedProductModal" type="button" aria-label="关闭">&times;</button>
      </div>
      <form class="creator-form" id="connectedProductForm">
        <p class="message-target" id="connectedProductTarget">未选择达人</p>
        <div class="form-grid">
          <div class="field">
            <label for="connectedProductName">建联产品</label>
            <input id="connectedProductName" name="product_name" required placeholder="填写产品名称">
          </div>
          <div class="field">
            <label for="connectedProductAt">建联时间</label>
            <input id="connectedProductAt" name="connected_at" type="date">
          </div>
          <div class="field wide">
            <label for="connectedProductNote">备注</label>
            <textarea id="connectedProductNote" name="note" placeholder="记录产品来源、进度或补充说明"></textarea>
          </div>
        </div>
        <div class="dialog-footer">
          <button class="btn" id="cancelConnectedProduct" type="button">取消</button>
          <button class="btn primary" type="submit">保存产品</button>
        </div>
      </form>
    </div>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    const MANAGEMENT_STAGES = ["跟进中", "已建联"];
    const ALL_STAGES = ["跟进中", "已建联", "样品申请"];
    const SAMPLE_STAGE = "样品申请";
    const SAMPLE_STATUS_ALL = "全部";
    const SAMPLE_STATUSES = ["待审核", "已同意", "已拒绝", "待发货", "已发货", "处理中", "已完成", "已取消"];
    const FOLLOW_UP_FILTERS = ["active", "today", "overdue", "untouched", "all"];
    const UI_STATE_KEY = "creatorops_ui_state";
    const AI_CHAT_STORAGE_KEY = "creatorops_ai_chat";
    const AI_PROVIDER_PRESETS = {
      openai: { base_url: "https://api.openai.com/v1", model: "gpt-5.4-mini" },
      deepseek: { base_url: "https://api.deepseek.com/v1", model: "deepseek-chat" },
      openrouter: { base_url: "https://openrouter.ai/api/v1", model: "openai/gpt-5.4-mini" },
      kimi: { base_url: "https://api.moonshot.cn/v1", model: "moonshot-v1-8k" },
      qwen: { base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1", model: "qwen-plus" },
      siliconflow: { base_url: "https://api.siliconflow.cn/v1", model: "deepseek-ai/DeepSeek-V3" },
      custom: { base_url: "", model: "" }
    };
    const state = {
      brand: "MIR",
      stage: "跟进中",
      customGroup: "",
      sampleStatus: SAMPLE_STATUS_ALL,
      sampleHiddenFilter: "visible",
      workbenchFilter: "active",
      view: "workbench",
      navTarget: "workbench",
      currentUser: null,
      bdUsers: [],
      rows: [],
      searchRows: [],
      sampleRows: [],
      workbenchRows: [],
      bdSummaryRows: [],
      recentFollowUpLogs: [],
      notifications: [],
      unreadNotifications: 0,
      selected: new Set(),
      hubstudioSelected: new Set(),
      sampleDecisionSubmitting: new Set(),
      editingId: null,
      followUpCreatorId: null,
      orderRecordCreatorId: null,
      connectedProductCreatorId: null,
      detailCreator: null,
      messageCreatorId: null,
      messageMode: "message",
      aiChatMessages: [],
      aiChatSending: false
    };

    const $ = (selector) => document.querySelector(selector);
    const $$ = (selector) => Array.from(document.querySelectorAll(selector));

    function saveUiState() {
      localStorage.setItem(UI_STATE_KEY, JSON.stringify({
        brand: state.brand,
        stage: state.stage,
        customGroup: state.customGroup,
        sampleStatus: state.sampleStatus,
        sampleHiddenFilter: state.sampleHiddenFilter,
        workbenchFilter: state.workbenchFilter,
        view: state.view,
        navTarget: state.navTarget
      }));
    }

    function restoreUiState() {
      try {
        const saved = JSON.parse(localStorage.getItem(UI_STATE_KEY) || "{}");
        const hasWorkbenchState = Object.prototype.hasOwnProperty.call(saved, "workbenchFilter");
        if (["MIR", "OKUYOSHI"].includes(saved.brand)) state.brand = saved.brand;
        if (ALL_STAGES.includes(saved.stage)) state.stage = saved.stage;
        if (typeof saved.customGroup === "string") state.customGroup = saved.customGroup;
        if ([SAMPLE_STATUS_ALL, ...SAMPLE_STATUSES].includes(saved.sampleStatus)) {
          state.sampleStatus = saved.sampleStatus;
        }
        if (["visible", "hidden", "all"].includes(saved.sampleHiddenFilter)) {
          state.sampleHiddenFilter = saved.sampleHiddenFilter;
        }
        if (FOLLOW_UP_FILTERS.includes(saved.workbenchFilter)) state.workbenchFilter = saved.workbenchFilter;
        if (["workbench", "search", "sample", "management", "ai"].includes(saved.view)) state.view = saved.view;
        if (["workbench", "search", "sample", "overview", "all", "ai"].includes(saved.navTarget)) state.navTarget = saved.navTarget;
        if (!hasWorkbenchState) {
          state.view = "workbench";
          state.navTarget = "workbench";
        }
      } catch {
        localStorage.removeItem(UI_STATE_KEY);
      }
    }

    async function loadActiveView() {
      if (state.view === "workbench") {
        setView("workbench");
        updateSidebarNav("workbench");
        await loadWorkbench();
        return;
      }
      if (state.view === "sample") {
        setView("sample");
        updateSidebarNav("sample");
        $("#sampleStatusSelect").value = state.sampleStatus;
        $("#sampleHiddenSelect").value = state.sampleHiddenFilter;
        await loadSampleRequests();
        return;
      }
      if (state.view === "ai") {
        setView("ai");
        updateSidebarNav("ai");
        await loadAiConfig();
        return;
      }
      if (state.view === "management") {
        setView("management");
        updateSidebarNav(state.navTarget || null);
        $("#groupFilter").value = state.customGroup || "";
        await loadCreators();
        return;
      }
      setView("search");
      updateSidebarNav("search");
      $("#searchBrand").value = state.brand;
      await loadSearchCreators();
    }

    function escapeHtml(value) {
      return String(value ?? "").replace(/[&<>"']/g, (char) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
      })[char]);
    }

    function escapeAttr(value) {
      return escapeHtml(value).replace(/`/g, "&#96;");
    }

    async function request(path, options = {}) {
      const response = await fetch(path, {
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        ...options
      });
      const payload = await response.json();
      if (!response.ok) {
        if (response.status === 401) showLogin();
        throw new Error(payload.error || "请求失败");
      }
      return payload;
    }

    function normalizeAiChatMessage(item) {
      const role = item?.role === "assistant" ? "assistant" : item?.role === "user" ? "user" : "";
      const content = String(item?.content || "").trim();
      if (!role || !content) return null;
      return {
        role,
        content: content.slice(0, 4000),
        model: String(item?.model || "").slice(0, 120)
      };
    }

    function loadAiChatHistory() {
      try {
        const items = JSON.parse(localStorage.getItem(AI_CHAT_STORAGE_KEY) || "[]");
        state.aiChatMessages = Array.isArray(items)
          ? items.map(normalizeAiChatMessage).filter(Boolean).slice(-30)
          : [];
      } catch {
        state.aiChatMessages = [];
        localStorage.removeItem(AI_CHAT_STORAGE_KEY);
      }
    }

    function saveAiChatHistory() {
      localStorage.setItem(AI_CHAT_STORAGE_KEY, JSON.stringify(state.aiChatMessages.slice(-30)));
    }

    function renderAiChat() {
      const box = $("#aiChatMessages");
      if (!box) return;
      const loadingHtml = state.aiChatSending ? `
        <div class="sidebar-ai-message assistant loading" aria-label="AI正在回复">
          <span class="sidebar-ai-loading-dots" aria-hidden="true">
            <span></span><span></span><span></span>
          </span>
          <span>正在回复</span>
        </div>
      ` : "";
      if (!state.aiChatMessages.length && !state.aiChatSending) {
        box.innerHTML = '<div class="sidebar-ai-empty">暂无对话</div>';
      } else {
        const messageHtml = state.aiChatMessages.map((message) => `
          <div class="sidebar-ai-message ${message.role}">
            ${escapeHtml(message.content)}
          </div>
        `).join("");
        box.innerHTML = `${messageHtml}${loadingHtml}`;
      }
      $("#aiChatStatus").textContent = state.aiChatSending ? "等待AI回复" : "";
      $("#aiChatSend").disabled = state.aiChatSending;
      $("#clearAiChat").disabled = state.aiChatSending || state.aiChatMessages.length === 0;
      requestAnimationFrame(() => {
        box.scrollTop = box.scrollHeight;
      });
    }

    function aiChatContext() {
      return {
        view: state.view,
        nav_target: state.navTarget,
        brand: state.brand,
        stage: state.stage,
        sample_status: state.sampleStatus,
        workbench_filter: state.workbenchFilter,
        user_role: state.currentUser?.role || "",
        user_name: state.currentUser?.display_name || state.currentUser?.username || ""
      };
    }

    async function sendAiChat(event) {
      event.preventDefault();
      if (state.aiChatSending) return;
      const input = $("#aiChatInput");
      const message = input.value.trim();
      if (!message) return;

      const history = state.aiChatMessages.slice(-12);
      state.aiChatMessages.push({ role: "user", content: message });
      state.aiChatMessages = state.aiChatMessages.slice(-30);
      input.value = "";
      state.aiChatSending = true;
      saveAiChatHistory();
      renderAiChat();

      try {
        const payload = await request("/api/ai/chat", {
          method: "POST",
          body: JSON.stringify({
            message,
            messages: history,
            context: aiChatContext()
          })
        });
        state.aiChatMessages.push({
          role: "assistant",
          content: payload.text || "AI没有返回内容。",
          model: payload.model || ""
        });
      } catch (error) {
        state.aiChatMessages.push({
          role: "assistant",
          content: `请求失败：${error.message}`
        });
        showToast(error.message, true);
      } finally {
        state.aiChatMessages = state.aiChatMessages.slice(-30);
        state.aiChatSending = false;
        saveAiChatHistory();
        renderAiChat();
      }
    }

    function clearAiChat() {
      state.aiChatMessages = [];
      localStorage.removeItem(AI_CHAT_STORAGE_KEY);
      renderAiChat();
      $("#aiChatInput").focus();
    }

    function isBoss() {
      return state.currentUser?.role === "boss";
    }

    function roleLabel(role) {
      return role === "boss" ? "BOSS端" : "员工端";
    }

    function workbenchTitle() {
      return isBoss() ? "BOSS工作台" : "BD工作台";
    }

    function showLogin() {
      state.currentUser = null;
      $("#appShell").hidden = true;
      $("#loginScreen").hidden = false;
      document.body.dataset.role = "";
      $("#loginPassword").value = "";
      $("#loginUsername").focus();
    }

    function showApp() {
      $("#loginScreen").hidden = true;
      $("#appShell").hidden = false;
    }

    function applyCurrentUser() {
      const user = state.currentUser;
      document.body.dataset.role = user?.role || "";
      $("#currentUserMeta").textContent = user
        ? `${roleLabel(user.role)} · ${user.display_name || user.username}`
        : "未登录";
      $("#workbenchNav").textContent = workbenchTitle();
      $("#workbenchTitle").textContent = workbenchTitle();
      $("#workbenchSubtitle").textContent = isBoss()
        ? "查看所有 BD 的跟进任务、逾期情况和最近记录。"
        : "查看分配给我的达人，记录每一次跟进，并处理今天要跟进的任务。";
      if (!isBoss()) {
        state.sampleHiddenFilter = "visible";
        $("#sampleHiddenSelect").value = "visible";
      }
      $("#sampleHiddenSelect").hidden = !isBoss();
      if (state.view === "workbench") $("#pageTitle").textContent = workbenchTitle();
    }

    async function initApp() {
      const payload = await request("/api/me");
      if (!payload.authenticated) {
        showLogin();
        return;
      }
      restoreUiState();
      loadAiChatHistory();
      state.currentUser = payload.user;
      state.bdUsers = payload.bd_users || [];
      applyCurrentUser();
      showApp();
      renderAiChat();
      await loadNotifications();
      await loadActiveView();
    }

    async function login(event) {
      event.preventDefault();
      $("#loginError").textContent = "";
      const formData = new FormData(event.currentTarget);
      try {
        const payload = await request("/api/login", {
          method: "POST",
          body: JSON.stringify(Object.fromEntries(formData.entries()))
        });
        state.currentUser = payload.user;
        state.bdUsers = payload.bd_users || [];
        loadAiChatHistory();
        applyCurrentUser();
        showApp();
        renderAiChat();
        showToast("登录成功");
        await loadNotifications();
        await loadActiveView();
      } catch (error) {
        $("#loginError").textContent = error.message;
      }
    }

    async function logout() {
      await request("/api/logout", { method: "POST" });
      localStorage.removeItem(UI_STATE_KEY);
      localStorage.removeItem(AI_CHAT_STORAGE_KEY);
      state.aiChatMessages = [];
      state.aiChatSending = false;
      state.notifications = [];
      state.unreadNotifications = 0;
      renderAiChat();
      renderNotifications();
      showToast("已退出登录");
      showLogin();
    }

    function showToast(message, isError = false) {
      const toast = $("#toast");
      toast.textContent = message;
      toast.classList.toggle("error", isError);
      toast.classList.add("show");
      window.clearTimeout(showToast.timer);
      showToast.timer = window.setTimeout(() => toast.classList.remove("show"), 2400);
    }

    function starRatingText(value) {
      const n = Number(value || 0);
      return n >= 1 && n <= 5 ? `${n} 星` : "未评级";
    }

    function renderStarBadge(value) {
      const n = Number(value || 0);
      if (n >= 1 && n <= 5) {
        return `<span class="star-badge">${n} 星</span>`;
      }
      return '<span class="star-badge empty">未评级</span>';
    }

    async function loadNotifications() {
      if (!state.currentUser) return;
      const payload = await request("/api/notifications?limit=30");
      state.notifications = payload.notifications || [];
      state.unreadNotifications = payload.unread_count || 0;
      renderNotifications();
    }

    function renderNotifications() {
      const badge = $("#notificationBadge");
      badge.textContent = state.unreadNotifications > 99 ? "99+" : String(state.unreadNotifications);
      badge.hidden = state.unreadNotifications === 0;
      $("#notificationList").innerHTML = state.notifications.length
        ? state.notifications.map((item) => `
            <button class="notification-item ${item.read_at ? "" : "unread"}" data-notification-id="${item.id}" data-creator-id="${item.creator_id || ""}" type="button">
              <strong>${escapeHtml(item.title || "通知")}</strong>
              <p>${escapeHtml(item.body || "")}</p>
              <p class="muted">${escapeHtml(formatDateTime(item.created_at))}</p>
            </button>
          `).join("")
        : '<div class="empty" style="display:block">暂无通知</div>';
    }

    async function markNotificationRead(id) {
      await request(`/api/notifications/${id}/read`, { method: "POST" });
      await loadNotifications();
    }

    async function markAllNotificationsRead() {
      await request("/api/notifications/read-all", { method: "POST" });
      await loadNotifications();
    }

    function formatFollowers(value) {
      const n = Number(value || 0);
      if (!n) return "--";
      if (n >= 10000) return `${(n / 10000).toFixed(n >= 100000 ? 0 : 1)}w`;
      return n.toLocaleString("zh-CN");
    }

    function formatMetric(value) {
      const n = Number(value || 0);
      if (!n) return "--";
      return n.toLocaleString("zh-CN");
    }

    function normalizeMetric(value) {
      const n = Number(value || 0);
      return Number.isFinite(n) ? n : 0;
    }

    function normalizeText(value) {
      return String(value ?? "").trim().toLowerCase();
    }

    function searchResultCountsByBrand() {
      return state.searchRows.reduce((counts, row) => {
        const brand = row.brand || state.brand;
        if (Object.prototype.hasOwnProperty.call(counts, brand)) {
          counts[brand] += 1;
        }
        return counts;
      }, { MIR: 0, OKUYOSHI: 0 });
    }

    function updateSearchBrandCounts() {
      const counts = searchResultCountsByBrand();
      $("#searchMirCount").textContent = counts.MIR;
      $("#searchOkuyoshiCount").textContent = counts.OKUYOSHI;
    }

    function updateSearchBrandControls() {
      updateSearchBrandCounts();
      $$("[data-search-brand-tab]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.searchBrandTab === state.brand);
      });
      $("#searchBrandChip").textContent = state.brand;
      $("#searchBrand").value = state.brand;
      document.body.dataset.brand = state.brand;
    }

    function initials(row) {
      const raw = row.name || row.account || row.platform || "?";
      return Array.from(String(raw).trim())[0]?.toUpperCase() || "?";
    }

    function renderAvatar(row) {
      const content = escapeHtml(initials(row));
      const id = Number(row?.id);
      if (!Number.isFinite(id)) {
        return `<div class="avatar">${content}</div>`;
      }
      const label = `查看${row.name || row.account || `ID ${id}`}详情`;
      return `<button class="avatar avatar-button detail-action" data-id="${id}" type="button" aria-label="${escapeAttr(label)}">${content}</button>`;
    }

    function stageClass(stage) {
      if (stage === "已建联") return "connected";
      if (stage === "样品申请") return "sample";
      return "follow";
    }

    function updateBrandTabs(countsByBrand, sampleCountsByBrand = null) {
      const sampleCounts = sampleCountsByBrand || countsByBrand;
      $("#workbenchMirCount").textContent = countsByBrand.MIR || 0;
      $("#workbenchOkuyoshiCount").textContent = countsByBrand.OKUYOSHI || 0;
      $("#mirCount").textContent = countsByBrand.MIR || 0;
      $("#okuyoshiCount").textContent = countsByBrand.OKUYOSHI || 0;
      $("#sampleMirCount").textContent = sampleCounts.MIR || 0;
      $("#sampleOkuyoshiCount").textContent = sampleCounts.OKUYOSHI || 0;
      $$("[data-workbench-brand-tab]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.workbenchBrandTab === state.brand);
      });
      $$("[data-brand-tab]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.brandTab === state.brand);
      });
      $$("[data-search-brand-tab]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.searchBrandTab === state.brand);
      });
      $$("[data-sample-brand-tab]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.sampleBrandTab === state.brand);
      });
      $("#activeBrandChip").textContent = state.brand;
      $("#searchBrandChip").textContent = state.brand;
      document.body.dataset.brand = state.brand;
      $("#creatorBrand").value = state.brand;
      $("#searchBrand").value = state.brand;
      updateSearchBrandCounts();
    }

    function updateStageTabs() {
      $$("[data-stage]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.stage === state.stage);
      });
    }

    function updateSidebarNav(target = state.navTarget) {
      let activeTarget = target;
      if (!activeTarget) {
        activeTarget = {
          "跟进中": "all",
          "已建联": "all"
        }[state.stage] || "all";
      }
      $$("[data-nav-target]").forEach((item) => {
        item.classList.toggle("active", item.dataset.navTarget === activeTarget);
      });
    }

    function updateMetrics(counts) {
      $("#countFollow").textContent = counts["跟进中"] || 0;
      $("#countConnected").textContent = counts["已建联"] || 0;
    }

    function setView(view) {
      state.view = view;
      $("#workbenchView").classList.toggle("active", view === "workbench");
      $("#managementView").classList.toggle("active", view === "management");
      $("#searchView").classList.toggle("active", view === "search");
      $("#sampleView").classList.toggle("active", view === "sample");
      $("#aiSettingsView").classList.toggle("active", view === "ai");
      $("#pageTitle").textContent = {
        workbench: workbenchTitle(),
        search: "达人搜索",
        sample: "样品申请",
        ai: "AI设置",
        management: "达人营销管理台"
      }[view] || "达人营销管理台";
      saveUiState();
    }

    function updatePlatformOptions(options) {
      const select = $("#platformFilter");
      const selected = select.value;
      const platforms = options.platforms || [];
      select.innerHTML = '<option value="">全部平台</option>' + platforms
        .map((platform) => `<option value="${escapeAttr(platform)}">${escapeHtml(platform)}</option>`)
        .join("");
      if (platforms.includes(selected)) {
        select.value = selected;
      }
    }

    function updateGroupOptions(options) {
      const groups = options.custom_groups || [];
      const groupFilter = $("#groupFilter");
      const selectedFilter = state.customGroup || groupFilter.value;
      groupFilter.innerHTML = [
        '<option value="">全部分组</option>',
        '<option value="__ungrouped__">未分组</option>',
        ...groups.map((group) => `<option value="${escapeAttr(group)}">${escapeHtml(group)}</option>`)
      ].join("");
      if (selectedFilter === "__ungrouped__" || groups.includes(selectedFilter)) {
        groupFilter.value = selectedFilter;
      } else {
        groupFilter.value = "";
        state.customGroup = "";
      }

      const batchSelect = $("#batchGroupSelect");
      const selectedBatch = batchSelect.value;
      batchSelect.innerHTML = '<option value="">已有分组</option>' + groups
        .map((group) => `<option value="${escapeAttr(group)}">${escapeHtml(group)}</option>`)
        .join("");
      if (groups.includes(selectedBatch)) {
        batchSelect.value = selectedBatch;
      }
    }

    function renderRows() {
      const tbody = $("#creatorRows");
      $("#resultCount").textContent = `共 ${state.rows.length} 条`;
      $("#selectedCount").textContent = `已选 ${state.selected.size} 条`;
      $("#selectAll").checked = state.rows.length > 0 && state.rows.every((row) => state.selected.has(row.id));
      $("#contentPanel").classList.toggle("is-empty", state.rows.length === 0);

      tbody.innerHTML = state.rows.map((row) => {
        const connectedProducts = Array.isArray(row.connected_products) ? row.connected_products : [];
        const connectedProductText = connectedProducts.length
          ? connectedProducts.map((product) => product.product_name).filter(Boolean).join("、")
          : row.sample_product;
        const connectedTimeText = connectedProducts.length
          ? connectedProducts.map((product) => formatDateTime(product.connected_at)).filter((value) => value && value !== "--").join("、")
          : formatDateTime(row.connected_at);
        const profileLink = row.profile_url
          ? `<a href="${escapeAttr(row.profile_url)}" target="_blank" rel="noreferrer">打开主页</a>`
          : '<span class="muted">未填写</span>';
        const stageActions = ALL_STAGES
          .filter((stage) => stage !== row.stage)
          .filter((stage) => !(row.stage === "已建联" && ["跟进中", "样品申请"].includes(stage)))
          .map((stage) => `<button class="text-btn stage-action" data-id="${row.id}" data-stage="${stage}" type="button">设为${stage}</button>`)
          .join("");
        const actions = `
          <button class="text-btn detail-action" data-id="${row.id}" type="button">详情</button>
          <button class="text-btn edit-action" data-id="${row.id}" type="button">编辑</button>
          <button class="text-btn connected-product-action" data-id="${row.id}" type="button">添加建联产品</button>
          <button class="text-btn order-record-action" data-id="${row.id}" type="button">添加出单</button>
          ${stageActions}
          <button class="text-btn danger delete-action" data-id="${row.id}" type="button">删除</button>
        `;
        return `
          <tr>
            <td class="check-cell">
              <input class="row-check" data-id="${row.id}" type="checkbox" ${state.selected.has(row.id) ? "checked" : ""} aria-label="选择达人">
            </td>
            <td>
              <div class="creator-cell">
                ${renderAvatar(row)}
                <div>
                  <div class="creator-name">${escapeHtml(row.name || "未命名达人")}</div>
                  <div class="muted">ID ${row.id} · ${escapeHtml(row.account || "未填写账号")}</div>
                  <div class="mini-tags">
                    <span class="mini-tag">${escapeHtml(row.platform || "未填平台")}</span>
                    <span class="mini-tag">粉丝 ${escapeHtml(formatFollowers(row.followers))}</span>
                    <span class="mini-tag">${escapeHtml(starRatingText(row.star_rating))}</span>
                    <span class="mini-tag">${profileLink}</span>
                  </div>
                </div>
              </div>
            </td>
            <td><span class="type-tag">${escapeHtml(row.category || "未分类")}</span></td>
            <td><span class="mini-tag">${escapeHtml(row.custom_group || "未分组")}</span></td>
            <td>
              <div>粉丝：${escapeHtml(formatFollowers(row.followers))}</div>
              <div class="muted">GMV：${escapeHtml(row.gmv_range || "--")}</div>
              <div class="muted sample-product-name" title="${escapeAttr(connectedProductText || "")}">
                建联产品：${escapeHtml(connectedProductText || "--")}
              </div>
              <div class="muted">建联时间：${escapeHtml(connectedTimeText || "--")}</div>
              <div class="muted">业务标签：${escapeHtml(row.brand || state.brand)}</div>
            </td>
            <td>
              <div>${escapeHtml(row.contact_method || "--")}</div>
              <div class="muted">${escapeHtml(row.contact_value || "未填写")}</div>
            </td>
            <td><span class="stage-badge ${stageClass(row.stage)}">${escapeHtml(row.stage)}</span></td>
            <td>
              <div>${escapeHtml(row.cooperation_stage || "--")}</div>
              <div class="muted">${escapeHtml(row.platform_status || "平台状态未同步")}</div>
              <div class="muted">${escapeHtml(formatDateTime(row.progress_synced_at))}</div>
              ${row.progress_alert ? `<div class="due-pill overdue" style="margin-top:6px">${escapeHtml(row.progress_alert)}</div>` : ""}
            </td>
            <td><span class="muted">${escapeHtml(row.updated_at || "--")}</span></td>
            <td><div class="action-stack">${actions}</div></td>
          </tr>
        `;
      }).join("");
    }

    function findCreatorById(id) {
      return [...state.workbenchRows, ...state.searchRows, ...state.rows, ...state.sampleRows].find((row) => row.id === id);
    }

    function buildInviteMessage(row) {
      const name = row.name || row.account || "你好";
      const platform = row.platform || "你的内容平台";
      const category = row.category || "内容方向";
      const brand = row.brand || state.brand;
      return [
        `${name}，你好！`,
        `我们是 ${brand} 团队，最近看到你在 ${platform} 上关于${category}的内容，风格和我们的品牌很契合。`,
        "想邀请你一起做一次合作沟通，看看是否适合安排产品体验、内容共创或长期合作。",
        "如果你感兴趣，可以回复你的合作方式、报价或媒体资料，我们会尽快跟进。"
      ].join("\n\n");
    }

    function searchRowKey(row) {
      return String(row?.client_id || row?.id || row?.account || row?.name || "");
    }

    function findSearchRowByKey(key) {
      return state.searchRows.find((row) => searchRowKey(row) === String(key));
    }

    function selectedHubstudioRows() {
      return state.searchRows.filter((row) => row.source === "hubstudio" && row.account && state.hubstudioSelected.has(row.account));
    }

    function aiActionClass(action) {
      const text = String(action || "");
      if (text.includes("跳过") || text.includes("不建议") || text.toLowerCase().includes("skip")) return "skip";
      if (text.includes("观察") || text.includes("待定") || text.toLowerCase().includes("watch")) return "watch";
      return "";
    }

    function renderAiList(items, emptyText) {
      const values = Array.isArray(items) ? items.filter(Boolean) : [];
      if (!values.length) return `<div class="muted">${escapeHtml(emptyText)}</div>`;
      return `<ul class="ai-list">${values.slice(0, 3).map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>`;
    }

    function renderAiAnalysis(row) {
      const analysis = row.ai_analysis;
      if (!analysis) return "";
      const score = Number(analysis.match_score || 0);
      const brandScore = Number(analysis.brand_match_score ?? analysis.match_score ?? 0);
      const star = Number(analysis.suggested_star || 0);
      const action = analysis.action || "观察";
      const followerLevel = analysis.follower_level || "--";
      const gmvLevel = analysis.gmv_level || "--";
      return `
        <div class="ai-analysis">
          <div class="ai-analysis-head">
            <div>
              <div class="muted">AI匹配度</div>
              <div class="ai-score">${Number.isFinite(score) ? score : 0}分 · 建议${star || "--"}星</div>
            </div>
            <span class="ai-action ${aiActionClass(action)}">${escapeHtml(action)}</span>
          </div>
          <p class="ai-summary">${escapeHtml(analysis.summary || "AI已完成分析。")}</p>
          <div class="ai-brand-fit">
            <div class="muted">品牌匹配度</div>
            <strong>${Number.isFinite(brandScore) ? brandScore : 0}分</strong>
            <span>${escapeHtml(analysis.brand_fit_summary || "根据当前品牌定位和达人类目综合判断。")}</span>
          </div>
          <div class="ai-level-grid">
            <div class="ai-level-item">
              <span>粉丝量等级</span>
              <strong>${escapeHtml(followerLevel)}</strong>
              <small>${escapeHtml(analysis.follower_level_summary || "低：1,000-5,000；中等：5,000-10,000；高：10,000以上")}</small>
            </div>
            <div class="ai-level-item">
              <span>GMV等级</span>
              <strong>${escapeHtml(gmvLevel)}</strong>
              <small>${escapeHtml(analysis.gmv_level_summary || "低：0-50万；中等：50万-100万；高：100万以上")}</small>
            </div>
          </div>
          <div>
            <strong>推荐理由</strong>
            ${renderAiList(analysis.reasons, "暂无推荐理由")}
          </div>
          <div>
            <strong>风险点</strong>
            ${renderAiList(analysis.risks, "暂无明显风险")}
          </div>
        </div>
      `;
    }

    function searchRowAiPayload(row) {
      return {
        client_id: searchRowKey(row),
        id: row.id,
        source: row.source,
        brand: row.brand || state.brand,
        name: row.name,
        account: row.account,
        platform: row.platform,
        category: row.category,
        country_or_region: row.country_or_region,
        custom_group: row.custom_group,
        followers: row.followers,
        star_rating: row.star_rating,
        gmv_range: row.gmv_range,
        expected_publish_rate: row.expected_publish_rate,
        avg_video_views: row.avg_video_views,
        contact_method: row.contact_method,
        contact_value: row.contact_value,
        order_notes: row.order_notes,
        notes: row.notes
      };
    }

    async function analyzeSearchRows(rows) {
      if (!rows.length) {
        showToast("请先选择要分析的达人", true);
        return;
      }
      const payload = await request("/api/ai/analyze-creators", {
        method: "POST",
        body: JSON.stringify({
          brand: state.brand,
          search: currentCreatorSearchPayload(),
          creators: rows.map(searchRowAiPayload)
        })
      });
      const results = payload.results || [];
      results.forEach((result) => {
        const row = findSearchRowByKey(result.client_id || result.id || result.account);
        if (row) row.ai_analysis = result;
      });
      renderSearchCards();
      showToast(`AI已分析 ${results.length} 个达人`);
    }

    async function analyzeSearchRow(key) {
      const row = findSearchRowByKey(key);
      if (!row) {
        showToast("未找到达人卡片", true);
        return;
      }
      await analyzeSearchRows([row]);
    }

    async function analyzeSelectedHubstudioRows() {
      await analyzeSearchRows(selectedHubstudioRows());
    }

    function renderSearchCards() {
      const cards = $("#searchCards");
      updateSearchBrandCounts();
      $("#searchResultCount").textContent = `共 ${state.searchRows.length} 张卡片`;
      $("#searchEmpty").style.display = state.searchRows.length ? "none" : "block";
      updateHubstudioBatchControls();

      cards.innerHTML = state.searchRows.map((row) => {
        const isHubstudioResult = row.source === "hubstudio";
        const selected = state.hubstudioSelected.has(row.account || "");
        const key = searchRowKey(row);
        const profileAction = row.profile_url
          ? `<a class="btn" href="${escapeAttr(row.profile_url)}" target="_blank" rel="noreferrer">打开主页</a>`
          : "";
        const cardActions = isHubstudioResult
          ? `
              <label class="hubstudio-select"><input class="hubstudio-select-input" data-account="${escapeAttr(row.account || "")}" type="checkbox" ${selected ? "checked" : ""}>选择</label>
              <button class="btn soft ai-analyze-action" data-key="${escapeAttr(key)}" type="button">AI分析</button>
              <button class="btn primary hubstudio-invite-action" data-account="${escapeAttr(row.account || "")}" data-container-code="${escapeAttr(row.container_code || "")}" data-brand="${escapeAttr(row.brand || state.brand)}" type="button">发送邀请</button>
              <button class="btn hubstudio-foreground-action" data-container-code="${escapeAttr(row.container_code || "")}" type="button">切到Hubstudio</button>
            `
          : `
              <button class="btn detail-action" data-id="${row.id}" type="button">详情</button>
              ${profileAction}
              <button class="btn soft ai-analyze-action" data-key="${escapeAttr(key)}" type="button">AI分析</button>
              <button class="btn soft invite-action" data-id="${row.id}" type="button">邀请</button>
              <button class="btn primary message-action" data-id="${row.id}" type="button">发送信息</button>
            `;
        return `
          <article class="creator-card" data-id="${row.id}">
            <div class="creator-card-head">
              ${renderAvatar(row)}
              <div class="creator-card-title">
                <h3>${escapeHtml(row.name || "未命名达人")}</h3>
                <div class="muted">ID ${row.id} · ${escapeHtml(row.account || "未填写账号")}</div>
              </div>
              <span class="stage-badge ${stageClass(row.stage)}">${escapeHtml(row.stage)}</span>
            </div>
            <div class="creator-card-meta">
              <div>平台：${escapeHtml(row.platform || "--")}</div>
              <div>类型：${escapeHtml(row.category || "--")}</div>
              <div>分组：${escapeHtml(row.custom_group || "未分组")}</div>
              <div>地区：${escapeHtml(row.country_or_region || "--")}</div>
              <div>粉丝：${escapeHtml(formatFollowers(row.followers))}</div>
              <div>星级：${escapeHtml(starRatingText(row.star_rating))}</div>
              <div>GMV：${escapeHtml(row.gmv_range || "--")}</div>
              <div>平均视频播放：${escapeHtml(formatMetric(row.avg_video_views))}</div>
              <div>联系方式：${escapeHtml(row.contact_method || "--")} ${escapeHtml(row.contact_value || "")}</div>
            </div>
            ${row.order_notes ? `<div class="creator-card-notes"><strong>出单备注：</strong>${escapeHtml(row.order_notes)}</div>` : ""}
            <div class="creator-card-notes">${escapeHtml(row.notes || "暂无备注")}</div>
            ${renderAiAnalysis(row)}
            <div class="creator-card-actions">
              ${cardActions}
            </div>
          </article>
        `;
      }).join("");
    }

    function updateHubstudioBatchControls() {
      const hubstudioRows = state.searchRows.filter((row) => row.source === "hubstudio" && row.account);
      const selectedCount = hubstudioRows.filter((row) => state.hubstudioSelected.has(row.account)).length;
      $("#hubstudioBatchActions").classList.toggle("active", hubstudioRows.length > 0);
      $("#hubstudioSelectedCount").style.display = hubstudioRows.length ? "inline-flex" : "none";
      $("#hubstudioSelectedCount").textContent = `已选 ${selectedCount} 个`;
      $("#batchAiAnalyze").disabled = selectedCount === 0;
      $("#batchHubstudioInvite").disabled = selectedCount === 0;
    }

    function gmvGroupMatches(row, selectedGroup) {
      if (!selectedGroup) return true;
      return normalizeText(row.gmv_range).includes(normalizeText(selectedGroup));
    }

    function creatorMatchesSearchFilters(row) {
      if (row.stage === SAMPLE_STAGE) return false;

      const category = normalizeText($("#creatorSearchCategory").value);
      const minFollowers = normalizeMetric($("#creatorSearchMinFollowers").value);
      const maxFollowers = normalizeMetric($("#creatorSearchMaxFollowers").value);
      const gmvGroup = $("#creatorSearchGmv").value;
      const starRating = $("#creatorSearchStar").value;
      const minViews = normalizeMetric($("#creatorSearchMinViews").value);
      const rowCategory = normalizeText(row.category);
      const followers = normalizeMetric(row.followers);
      const avgVideoViews = normalizeMetric(row.avg_video_views);

      if (category && !rowCategory.includes(category)) return false;
      if (minFollowers && followers < minFollowers) return false;
      if (maxFollowers && followers > maxFollowers) return false;
      if (!gmvGroupMatches(row, gmvGroup)) return false;
      if (starRating === "unrated" && row.star_rating) return false;
      if (starRating && starRating !== "unrated" && Number(row.star_rating || 0) !== Number(starRating)) return false;
      if (minViews && avgVideoViews < minViews) return false;
      return true;
    }

    function sampleStatusFor(row) {
      return row.sample_status || "待审核";
    }

    function sampleStatusClass(row) {
      const status = sampleStatusFor(row);
      if (status === "已同意") return "approved";
      if (status === "已拒绝") return "rejected";
      return "";
    }

    function commissionPercent(row) {
      const match = String(row.sample_commission || "").match(/\d+(?:\.\d+)?/);
      return match ? Number(match[0]) : null;
    }

    function needsBdAssignment(row) {
      const percent = commissionPercent(row);
      return percent !== null && Math.abs(percent - 15) > 0.001;
    }

    function renderBdOptions(selectedId) {
      const normalizedSelectedId = Number(selectedId || 0);
      const options = ['<option value="">选择BD</option>'];
      state.bdUsers.forEach((user) => {
        const selected = Number(user.id) === normalizedSelectedId ? "selected" : "";
        options.push(`<option value="${user.id}" ${selected}>${escapeHtml(user.display_name || user.username)}</option>`);
      });
      return options.join("");
    }

    function renderSampleActions(row) {
      const actions = [
        `<button class="text-btn detail-action" data-id="${row.id}" type="button">详情</button>`,
        `<button class="text-btn edit-action" data-id="${row.id}" type="button">编辑</button>`
      ];
      if (!isBoss()) return actions.join("");

      const status = sampleStatusFor(row);
      if (status === "待审核") {
        const submitting = state.sampleDecisionSubmitting.has(Number(row.id));
        const disabled = submitting ? "disabled" : "";
        actions.push(`
          <div class="action-row">
            <button class="text-btn approve-action" data-id="${row.id}" type="button" ${disabled}>${submitting ? "处理中..." : "同意"}</button>
            <button class="text-btn danger reject-action" data-id="${row.id}" type="button" ${disabled}>拒绝</button>
          </div>
        `);
      }
      if (status === "待发货" && needsBdAssignment(row)) {
        actions.push(`
          <div class="bd-assignment">
            <select class="bd-assign-select" data-id="${row.id}" aria-label="分配BD">
              ${renderBdOptions(row.assigned_bd_user_id)}
            </select>
            <button class="text-btn assign-bd-action" data-id="${row.id}" type="button">分配BD</button>
          </div>
        `);
      }
      actions.push(`<button class="text-btn hide-action" data-id="${row.id}" data-hidden="${row.is_hidden ? "0" : "1"}" type="button">${row.is_hidden ? "取消隐藏申请" : "隐藏申请"}</button>`);
      return actions.join("");
    }

    function countSampleStatuses(rows) {
      const counts = Object.fromEntries(SAMPLE_STATUSES.map((status) => [status, 0]));
      rows.forEach((row) => {
        const status = sampleStatusFor(row);
        if (counts[status] !== undefined) counts[status] += 1;
      });
      return counts;
    }

    function renderSampleStatusTabs(counts) {
      const total = Object.values(counts).reduce((sum, value) => sum + value, 0);
      const tabs = [SAMPLE_STATUS_ALL, ...SAMPLE_STATUSES];
      $("#sampleStatusTabs").innerHTML = tabs.map((status) => {
        const count = status === SAMPLE_STATUS_ALL ? total : counts[status] || 0;
        const countText = count ? `<span class="sample-status-count">${count}</span>` : "";
        const reviewDot = status === "待审核" && count ? '<span class="sample-status-dot"></span>' : "";
        return `
          <button class="sample-status-tab ${state.sampleStatus === status ? "active" : ""}" data-sample-status="${status}" type="button">
            ${escapeHtml(status)}${countText}${reviewDot}
          </button>
        `;
      }).join("");
      $("#sampleStatusSelect").value = state.sampleStatus;
    }

    function renderSampleRows() {
      const panel = $("#samplePanel");
      const rows = state.sampleRows;
      panel.classList.toggle("is-empty", rows.length === 0);
      $("#sampleEmpty").style.display = rows.length ? "none" : "block";
      $("#sampleRows").style.display = rows.length ? "block" : "none";
      if (!rows.length) {
        $("#sampleRows").innerHTML = "";
        return;
      }

      $("#sampleRows").innerHTML = `
        <table class="sample-table">
          <thead>
            <tr>
              <th>达人昵称</th>
              <th>粉丝数</th>
              <th>预计发布率</th>
              <th>GMV</th>
              <th>平均播放</th>
              <th>产品</th>
              <th>佣金</th>
              <th>有效剩余期</th>
              <th>账号 / 平台</th>
              <th>业务线</th>
              <th>合作 / BD</th>
              <th>样品状态</th>
              <th>更新时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            ${rows.map((row) => `
              <tr>
                <td>
                  <div class="creator-cell">
                    ${renderAvatar(row)}
                    <div>
                      <div class="creator-name">${escapeHtml(row.name || row.account || "未命名达人")}</div>
                      <div class="muted">${escapeHtml(row.account || "--")}</div>
                      <div class="mini-tags" style="margin-top:6px">
                        ${renderStarBadge(row.star_rating)}
                        ${row.is_hidden ? '<span class="mini-tag">已隐藏</span>' : ""}
                      </div>
                    </div>
                  </div>
                </td>
                <td><strong>${escapeHtml(formatFollowers(row.followers))}</strong></td>
                <td><span class="sample-meta-pill">${escapeHtml(row.expected_publish_rate || "--")}</span></td>
                <td><strong>${escapeHtml(row.gmv_range || "--")}</strong></td>
                <td>${escapeHtml(formatMetric(row.avg_video_views))}</td>
                <td>
                  <div class="sample-product-name" title="${escapeAttr(row.sample_product || "")}">
                    ${escapeHtml(row.sample_product || "--")}
                  </div>
                  <div class="muted">
                    ${[
                      row.sample_product_id ? `ID ${row.sample_product_id}` : "",
                      row.sample_product_sku ? `SKU ${row.sample_product_sku}` : ""
                    ].filter(Boolean).map(escapeHtml).join(" · ") || "未抓取产品信息"}
                  </div>
                </td>
                <td><span class="sample-meta-pill">${escapeHtml(row.sample_commission || "--")}</span></td>
                <td><span class="sample-meta-pill">${escapeHtml(row.sample_valid_remaining || "--")}</span></td>
                <td>
                  <div>${escapeHtml(row.account || "--")}</div>
                  <div class="muted">${escapeHtml(row.platform || "未填平台")}</div>
                </td>
                <td><span class="type-tag">${escapeHtml(row.brand || state.brand)}</span></td>
                <td>
                  <div>${escapeHtml(row.cooperation_type || "未填写")}</div>
                  <div class="muted">BD：${escapeHtml(row.assigned_bd_name || "未分配")}</div>
                </td>
                <td>
                  <div class="status-badge ${sampleStatusClass(row)}">${escapeHtml(sampleStatusFor(row))}</div>
                </td>
                <td><span class="muted">${escapeHtml(row.updated_at || "--")}</span></td>
                <td><div class="action-stack">${renderSampleActions(row)}</div></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }

    function formatDateTime(value) {
      if (!value) return "--";
      return String(value).replace("T", " ").slice(0, 16);
    }

    function todayDateValue() {
      const value = new Date();
      const pad = (number) => String(number).padStart(2, "0");
      return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())}`;
    }

    function formatOrderAmount(value, currency) {
      if (value === null || value === undefined || value === "") return "--";
      const amount = Number(value);
      if (!Number.isFinite(amount)) return "--";
      return `${amount.toLocaleString("zh-CN", { maximumFractionDigits: 2 })} ${currency || ""}`.trim();
    }

    function orderAmountSummary(summary) {
      const amounts = summary?.amounts_by_currency || {};
      const parts = Object.entries(amounts).map(([currency, amount]) => formatOrderAmount(amount, currency));
      return parts.length ? parts.join(" / ") : "--";
    }

    function nextDefaultFollowUpAt() {
      const value = new Date(Date.now() + 24 * 60 * 60 * 1000);
      value.setHours(10, 0, 0, 0);
      const pad = (number) => String(number).padStart(2, "0");
      return [
        value.getFullYear(),
        "-",
        pad(value.getMonth() + 1),
        "-",
        pad(value.getDate()),
        "T",
        pad(value.getHours()),
        ":",
        pad(value.getMinutes())
      ].join("");
    }

    function dueStateText(stateName) {
      return {
        today: "今天",
        overdue: "已逾期",
        untouched: "未跟进",
        upcoming: "待跟进",
        none: "未设置"
      }[stateName] || "待跟进";
    }

    function renderPriority(priority) {
      const value = priority || "普通";
      const className = value === "高" ? "priority-high" : value === "低" ? "priority-low" : "priority-normal";
      return `<span class="priority-pill ${className}">${escapeHtml(value)}</span>`;
    }

    function renderFollowLogItems(logs, emptyText) {
      if (!logs.length) return `<div class="empty" style="display:block">${escapeHtml(emptyText)}</div>`;
      return logs.map((log) => `
        <div class="follow-log-item">
          <div>
            <strong>${escapeHtml(log.creator_name || log.bd_name || log.bd_username || "跟进记录")}</strong>
            <span class="muted"> · ${escapeHtml(log.result || "--")} · ${escapeHtml(formatDateTime(log.created_at))}</span>
          </div>
          <div class="muted">${escapeHtml(log.contact_method || "--")} / 下次：${escapeHtml(formatDateTime(log.next_follow_up_at))}</div>
          <div class="follow-note">${escapeHtml(log.note || "未填写备注")}</div>
        </div>
      `).join("");
    }

    function renderOrderRecordItems(records) {
      if (!records.length) return '<div class="empty" style="display:block">暂无手动出单记录</div>';
      return records.map((record) => `
        <div class="follow-log-item">
          <div>
            <strong>${escapeHtml(record.order_date || "--")} · ${escapeHtml(record.order_count || 0)} 单</strong>
            <span class="muted"> · ${escapeHtml(formatOrderAmount(record.order_amount, record.currency))}</span>
          </div>
          <div class="muted">记录人：${escapeHtml(record.recorded_by_name || record.recorded_by_username || "--")} · ${escapeHtml(formatDateTime(record.created_at))}</div>
          <div class="follow-note">${escapeHtml(record.note || "未填写备注")}</div>
        </div>
      `).join("");
    }

    function renderConnectedProductItems(products) {
      if (!products.length) return '<div class="empty" style="display:block">暂无建联产品记录</div>';
      return products.map((product) => `
        <div class="follow-log-item">
          <div>
            <strong>${escapeHtml(product.product_name || "--")}</strong>
            <span class="muted"> · ${escapeHtml(formatDateTime(product.connected_at))}</span>
          </div>
          <div class="muted">记录人：${escapeHtml(product.recorded_by_name || product.recorded_by_username || "--")} · ${escapeHtml(formatDateTime(product.created_at))}</div>
          <div class="follow-note">${escapeHtml(product.note || "未填写备注")}</div>
        </div>
      `).join("");
    }

    function detailField(label, value) {
      const display = value || value === 0 ? value : "--";
      return `
        <div class="detail-field">
          <label>${escapeHtml(label)}</label>
          <strong>${escapeHtml(display)}</strong>
        </div>
      `;
    }

    function detailStat(label, value) {
      const display = value || value === 0 ? value : "--";
      return `
        <div class="detail-stat">
          <label>${escapeHtml(label)}</label>
          <strong>${escapeHtml(display)}</strong>
        </div>
      `;
    }

    function renderCreatorDetail(payload) {
      const row = payload.creator || {};
      state.detailCreator = row;
      const logs = payload.follow_up_logs || [];
      const orderRecords = payload.order_records || [];
      const orderSummary = payload.order_summary || {};
      const connectedProducts = payload.connected_products || [];
      const profileAction = row.profile_url
        ? `<a class="btn" href="${escapeAttr(row.profile_url)}" target="_blank" rel="noreferrer">打开主页</a>`
        : "";
      const followAction = payload.can_record_follow_up
        ? `<button class="btn primary" id="detailFollowUpButton" data-id="${row.id}" type="button">记录跟进</button>`
        : "";
      const orderAction = `<button class="btn soft order-record-action" data-id="${row.id}" type="button">添加出单</button>`;
      const connectedProductAction = `<button class="btn soft connected-product-action" data-id="${row.id}" type="button">添加建联产品</button>`;
      $("#creatorDetailTitle").textContent = `达人详情 #${row.id || "--"}`;
      $("#creatorDetailBody").innerHTML = `
        <div class="detail-hero">
          <div class="avatar">${escapeHtml(initials(row))}</div>
          <div class="detail-title">
            <h3>${escapeHtml(row.name || row.account || "未命名达人")}</h3>
            <div class="muted">ID ${escapeHtml(row.id || "--")} · ${escapeHtml(row.account || "未填写账号")} · ${escapeHtml(row.platform || "未填平台")}</div>
            <div class="mini-tags">
              <span class="mini-tag">${escapeHtml(row.brand || "--")}</span>
              <span class="mini-tag">${escapeHtml(row.custom_group || "未分组")}</span>
              ${row.is_hidden ? '<span class="mini-tag">已隐藏</span>' : ""}
              <span class="mini-tag">${escapeHtml(row.category || "未分类")}</span>
              <span class="mini-tag">${escapeHtml(row.country_or_region || "未填地区")}</span>
            </div>
          </div>
          <div class="detail-actions">
            ${profileAction}
            <button class="btn soft" id="detailEditButton" data-id="${row.id}" type="button">编辑资料</button>
            ${connectedProductAction}
            ${orderAction}
            ${followAction}
          </div>
        </div>

        <div class="detail-stat-grid">
          ${detailStat("达人星级", starRatingText(row.star_rating))}
          ${detailStat("粉丝数", formatFollowers(row.followers))}
          ${detailStat("GMV", row.gmv_range)}
          ${detailStat("手动出单", `${orderSummary.total_order_count || 0} 单`)}
          ${detailStat("手动出单金额", orderAmountSummary(orderSummary))}
          ${detailStat("预计发布率", row.expected_publish_rate)}
          ${detailStat("平均视频播放", formatMetric(row.avg_video_views))}
        </div>

        <section class="detail-section">
          <h4>基础信息</h4>
          <div class="detail-grid">
            ${detailField("阶段", row.stage)}
            ${detailField("自定义分组", row.custom_group)}
            ${detailField("隐藏状态", row.is_hidden ? "已隐藏" : "正常显示")}
            ${detailField("合作类型", row.cooperation_type)}
            ${detailField("主页链接", row.profile_url)}
            ${detailField("联系方式类型", row.contact_method)}
            ${detailField("联系方式", row.contact_value)}
            ${detailField("更新时间", formatDateTime(row.updated_at))}
          </div>
        </section>

        <section class="detail-section">
          <h4>样品 / 合作信息</h4>
          <div class="detail-grid">
            ${detailField("样品状态", row.sample_status)}
            ${detailField("产品", row.sample_product)}
            ${detailField("建联时间", formatDateTime(row.connected_at))}
            ${detailField("产品 ID", row.sample_product_id)}
            ${detailField("SKU", row.sample_product_sku)}
            ${detailField("佣金", row.sample_commission)}
            ${detailField("有效剩余期", row.sample_valid_remaining)}
          </div>
        </section>

        <section class="detail-section">
          <h4>建联产品记录</h4>
          <div class="detail-log-list">
            ${renderConnectedProductItems(connectedProducts)}
          </div>
        </section>

        <section class="detail-section">
          <h4>合作进度</h4>
          <div class="detail-grid">
            ${detailField("合作阶段", row.cooperation_stage)}
            ${detailField("平台状态", row.platform_status)}
            ${detailField("最近同步时间", formatDateTime(row.progress_synced_at))}
            ${detailField("异常提醒", row.progress_alert)}
          </div>
        </section>

        <section class="detail-section">
          <h4>BD 跟进</h4>
          <div class="detail-grid">
            ${detailField("负责人", row.assigned_bd_name || row.assigned_bd_username)}
            ${detailField("跟进状态", row.follow_up_status)}
            ${detailField("优先级", row.follow_up_priority)}
            ${detailField("下次跟进", formatDateTime(row.next_follow_up_at))}
            ${detailField("最后跟进", formatDateTime(row.last_follow_up_at))}
            ${detailField("审核人", row.sample_decision_by_name)}
          </div>
        </section>

        <section class="detail-section">
          <h4>出单备注</h4>
          <div class="detail-notes">${escapeHtml(row.order_notes || "暂无出单备注")}</div>
        </section>

        <section class="detail-section">
          <h4>手动出单记录</h4>
          <div class="detail-log-list">
            ${renderOrderRecordItems(orderRecords)}
          </div>
        </section>

        <section class="detail-section">
          <h4>备注</h4>
          <div class="detail-notes">${escapeHtml(row.notes || "暂无备注")}</div>
        </section>

        <section class="detail-section">
          <h4>跟进记录</h4>
          <div class="detail-log-list">
            ${payload.can_view_follow_up ? renderFollowLogItems(logs, "暂无跟进记录") : '<div class="muted">当前账号只能查看基础资料，未分配的跟进记录不会显示。</div>'}
          </div>
        </section>
      `;
    }

    function renderWorkbenchFilterTabs() {
      $$("[data-workbench-filter]").forEach((tab) => {
        tab.classList.toggle("active", tab.dataset.workbenchFilter === state.workbenchFilter);
      });
    }

    function renderBossSummary() {
      $("#bossSummaryPanel").hidden = !isBoss();
      $("#bdSummaryRows").innerHTML = state.bdSummaryRows.map((row) => `
        <tr>
          <td><strong>${escapeHtml(row.bd_name || "未分配")}</strong></td>
          <td>${escapeHtml(row.assigned_total || 0)}</td>
          <td>${escapeHtml(row.active_total || 0)}</td>
          <td>${escapeHtml(row.due_today || 0)}</td>
          <td>${escapeHtml(row.overdue || 0)}</td>
          <td>${escapeHtml(row.untouched || 0)}</td>
        </tr>
      `).join("");
    }

    function renderWorkbench() {
      renderWorkbenchFilterTabs();
      renderBossSummary();
      const metrics = state.workbenchMetrics || {};
      $("#workbenchTotal").textContent = metrics.assigned_total || 0;
      $("#workbenchDueToday").textContent = metrics.due_today || 0;
      $("#workbenchOverdue").textContent = metrics.overdue || 0;
      $("#workbenchUntouched").textContent = metrics.untouched || 0;
      $("#workbenchResultCount").textContent = `共 ${state.workbenchRows.length} 条`;
      $("#workbenchPanel").classList.toggle("is-empty", state.workbenchRows.length === 0);
      $("#workbenchEmpty").style.display = state.workbenchRows.length ? "none" : "block";
      $("#recentFollowUpLogs").innerHTML = renderFollowLogItems(state.recentFollowUpLogs, "暂无跟进记录");

      $("#workbenchRows").innerHTML = state.workbenchRows.map((row) => {
        const dueState = row.due_state || "none";
        const latestNote = row.latest_note || row.notes || "";
        const profileLink = row.profile_url
          ? `<a href="${escapeAttr(row.profile_url)}" target="_blank" rel="noreferrer">打开主页</a>`
          : "未填写主页";
        return `
          <tr>
            <td>
              <div class="creator-cell">
                ${renderAvatar(row)}
                <div>
                  <div class="creator-name">${escapeHtml(row.name || row.account || "未命名达人")}</div>
                  <div class="muted">ID ${row.id} · ${escapeHtml(row.account || "--")} · ${profileLink}</div>
                  <div class="mini-tags">
                    <span class="mini-tag">${escapeHtml(row.brand || "--")}</span>
                    <span class="mini-tag">${escapeHtml(row.platform || "未填平台")}</span>
                    <span class="mini-tag">粉丝 ${escapeHtml(formatFollowers(row.followers))}</span>
                    <span class="mini-tag">${escapeHtml(starRatingText(row.star_rating))}</span>
                  </div>
                </div>
              </div>
            </td>
            <td>${escapeHtml(row.assigned_bd_name || "未分配")}</td>
            <td>
              <div><span class="stage-badge ${stageClass(row.stage)}">${escapeHtml(row.stage || "--")}</span></div>
              <div style="margin-top:6px"><span class="status-badge">${escapeHtml(row.follow_up_status || "待跟进")}</span></div>
            </td>
            <td>${renderPriority(row.follow_up_priority)}</td>
            <td>
              <div>${escapeHtml(formatDateTime(row.next_follow_up_at))}</div>
              <div style="margin-top:6px"><span class="due-pill ${escapeAttr(dueState)}">${escapeHtml(dueStateText(dueState))}</span></div>
            </td>
            <td>${escapeHtml(formatDateTime(row.last_follow_up_at || row.latest_log_at))}</td>
            <td><div class="follow-note">${escapeHtml(latestNote || "暂无记录")}</div></td>
            <td>
              <div class="action-stack">
                <button class="text-btn detail-action" data-id="${row.id}" type="button">查看详情</button>
                <button class="text-btn follow-up-action" data-id="${row.id}" type="button">记录跟进</button>
                <button class="text-btn edit-action" data-id="${row.id}" type="button">编辑达人</button>
              </div>
            </td>
          </tr>
        `;
      }).join("");
    }

    async function loadWorkbench() {
      const params = new URLSearchParams({
        brand: state.brand,
        filter: state.workbenchFilter
      });
      const payload = await request(`/api/follow-up/dashboard?${params}`);
      state.workbenchRows = payload.creators || [];
      state.bdSummaryRows = payload.by_bd || [];
      state.recentFollowUpLogs = payload.recent_logs || [];
      state.workbenchMetrics = payload.metrics || {};
      updateBrandTabs(payload.counts_by_brand || {});
      renderWorkbench();
    }

    async function loadSearchCreators(options = {}) {
      state.brand = $("#searchBrand").value;
      if (options.clear) {
        state.searchRows = [];
        state.hubstudioSelected.clear();
      } else {
        state.searchRows = state.searchRows.filter((row) => (row.brand || state.brand) === state.brand);
        state.hubstudioSelected = new Set(
          Array.from(state.hubstudioSelected)
            .filter((account) => state.searchRows.some((row) => row.account === account))
        );
      }
      updateSearchBrandControls();
      renderSearchCards();
    }

    function currentCreatorSearchPayload() {
      return {
        brand: $("#searchBrand").value,
        q: $("#creatorSearchKeyword").value.trim(),
        category: $("#creatorSearchCategory").value,
        min_followers: $("#creatorSearchMinFollowers").value,
        max_followers: $("#creatorSearchMaxFollowers").value,
        gmv_group: $("#creatorSearchGmv").value,
        star_rating: $("#creatorSearchStar").value,
        min_avg_video_views: $("#creatorSearchMinViews").value,
        search_target: $("#creatorSearchTarget").value,
        country: $("#creatorSearchCountry").value.trim()
      };
    }

    async function runHubstudioCreatorSearch() {
      state.brand = $("#searchBrand").value;
      const submitButton = $("#creatorSearchForm button[type='submit']");
      const originalText = submitButton.textContent;
      submitButton.disabled = true;
      submitButton.textContent = "搜索中...";
      try {
        const payload = await request("/api/hubstudio/search", {
          method: "POST",
          body: JSON.stringify(currentCreatorSearchPayload())
        });
        state.searchRows = payload.creators || [];
        state.hubstudioSelected = new Set(
          state.searchRows
            .filter((row) => row.source === "hubstudio" && row.account)
            .map((row) => row.account)
        );
        updateSearchBrandControls();
        renderSearchCards();
        const resultCount = state.searchRows.length;
        showToast(`Hubstudio 已打开搜索，返回 ${resultCount} 张卡片`);
      } finally {
        submitButton.disabled = false;
        submitButton.textContent = originalText;
      }
    }

    async function foregroundHubstudio(containerCode) {
      await request("/api/hubstudio/foreground", {
        method: "POST",
        body: JSON.stringify({ container_code: containerCode })
      });
      showToast("已切到 Hubstudio 浏览器");
    }

    async function inviteHubstudioCreator(button) {
      const account = button.dataset.account || "";
      const originalText = button.textContent;
      button.disabled = true;
      button.textContent = "打开邀请...";
      try {
        const payload = await request("/api/hubstudio/invite", {
          method: "POST",
          body: JSON.stringify({
            account,
            brand: button.dataset.brand || state.brand,
            container_code: button.dataset.containerCode || "",
            q: $("#creatorSearchKeyword").value.trim()
          })
        });
        showToast(payload.message || "已打开 Hubstudio 邀请窗口");
      } finally {
        button.disabled = false;
        button.textContent = originalText;
      }
    }

    async function batchInviteHubstudioCreators() {
      const accounts = state.searchRows
        .filter((row) => row.source === "hubstudio" && row.account && state.hubstudioSelected.has(row.account))
        .map((row) => row.account);
      if (!accounts.length) {
        showToast("请先选择达人", true);
        return;
      }

      const button = $("#batchHubstudioInvite");
      const originalText = button.textContent;
      button.disabled = true;
      button.textContent = "打开批量邀请...";
      try {
        const searchPayload = currentCreatorSearchPayload();
        const payload = await request("/api/hubstudio/batch-invite", {
          method: "POST",
          body: JSON.stringify({
            ...searchPayload,
            brand: state.brand,
            invitation_name: $("#batchInvitationName").value.trim(),
            confirm_send: $("#batchConfirmSend").checked,
            accounts
          })
        });
        showToast(payload.message || `已打开 ${accounts.length} 个达人的批量邀请窗口`);
      } finally {
        button.disabled = false;
        button.textContent = originalText;
        updateHubstudioBatchControls();
      }
    }

    async function loadSampleRequests() {
      state.sampleHiddenFilter = $("#sampleHiddenSelect").value || "visible";
      const params = new URLSearchParams({
        brand: state.brand,
        stage: SAMPLE_STAGE,
        hidden: state.sampleHiddenFilter
      });
      const payload = await request(`/api/creators?${params}`);
      const nameFilter = normalizeText($("#sampleSearchInput").value);
      const searchField = $("#sampleSearchField").value;
      const allRows = payload.creators.filter((row) => {
        if (!nameFilter) return true;
        if (searchField === "product") {
          return [row.sample_product, row.sample_product_id, row.sample_product_sku]
            .some((value) => normalizeText(value).includes(nameFilter));
        }
        return [row.name, row.account].some((value) => normalizeText(value).includes(nameFilter));
      });
      const counts = countSampleStatuses(allRows);
      state.sampleRows = allRows.filter((row) => {
        return state.sampleStatus === SAMPLE_STATUS_ALL || sampleStatusFor(row) === state.sampleStatus;
      });
      updateBrandTabs(payload.counts_by_brand, payload.sample_counts_by_brand);
      renderSampleStatusTabs(counts);
      renderSampleRows();
    }

    async function syncSampleRequests() {
      const button = $("#syncSampleRequests");
      const originalText = button.textContent;
      const brand = state.brand;
      const startedAt = Date.now();
      button.disabled = true;
      button.textContent = "同步中 0s";
      showToast(`${brand} 样品申请正在同步，通常需要 30-90 秒`);
      const timer = window.setInterval(() => {
        const elapsedSeconds = Math.round((Date.now() - startedAt) / 1000);
        button.textContent = `同步中 ${elapsedSeconds}s`;
      }, 1000);
      try {
        const payload = await request("/api/hubstudio/sample-requests", {
          method: "POST",
          body: JSON.stringify({ brand })
        });
        const imported = payload.imported || {};
        const snapshot = payload.snapshot || {};
        const total = (payload.sample_requests || []).length;
        if (total === 0 && !(imported.created || imported.updated || imported.skipped)) {
          showToast(`${brand} 同步完成：后台当前没有样品申请`);
        } else {
          showToast(`${brand} 同步完成：抓到 ${total} 条，新增 ${imported.created || 0}，更新 ${imported.updated || 0}`);
        }
        await loadSampleRequests();
      } finally {
        window.clearInterval(timer);
        button.disabled = false;
        button.textContent = originalText;
      }
    }

    async function loadCreators() {
      state.customGroup = $("#groupFilter").value;
      const params = new URLSearchParams({
        brand: state.brand,
        stage: state.stage,
        q: $("#searchInput").value.trim(),
        platform: $("#platformFilter").value,
        star_rating: $("#starRatingFilter").value,
        custom_group: state.customGroup,
        country: $("#countryFilter").value.trim()
      });
      const payload = await request(`/api/creators?${params}`);
      state.rows = payload.creators;
      state.selected.clear();
      updateBrandTabs(payload.counts_by_brand);
      updateStageTabs();
      updateSidebarNav();
      updateMetrics(payload.counts);
      updatePlatformOptions(payload.options);
      updateGroupOptions(payload.options);
      renderRows();
    }

    function arrayBufferToBase64(buffer) {
      const bytes = new Uint8Array(buffer);
      const chunkSize = 0x8000;
      let binary = "";
      for (let index = 0; index < bytes.length; index += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(index, index + chunkSize));
      }
      return btoa(binary);
    }

    async function importConnectedCreatorFile(file) {
      if (!file) return;
      if (!file.name.toLowerCase().endsWith(".xlsx")) {
        showToast("请上传 .xlsx Excel 文件", true);
        return;
      }
      const buffer = await file.arrayBuffer();
      const payload = await request("/api/creators/import-connected", {
        method: "POST",
        body: JSON.stringify({
          brand: state.brand,
          filename: file.name,
          content_base64: arrayBufferToBase64(buffer)
        })
      });
      const message = `导入完成：新增 ${payload.created || 0}，更新 ${payload.updated || 0}，跳过 ${payload.skipped || 0}`;
      const firstError = Array.isArray(payload.errors) && payload.errors.length ? payload.errors[0] : null;
      const firstWarning = Array.isArray(payload.warnings) && payload.warnings.length ? payload.warnings[0] : null;
      if (payload.error_count) {
        const detail = firstError ? `。第 ${firstError.row} 行：${firstError.error}` : "";
        showToast(`${message}，失败 ${payload.error_count}${detail}`, true);
      } else if (payload.warning_count) {
        const detail = firstWarning ? `。第 ${firstWarning.row} 行：${firstWarning.warning}` : "";
        showToast(`${message}，提示 ${payload.warning_count}${detail}`);
      } else {
        showToast(message);
      }
      await loadCreators();
    }

    function renderAiConfig(config) {
      const provider = AI_PROVIDER_PRESETS[config.provider] ? config.provider : "custom";
      $("#aiProvider").value = provider;
      $("#aiBaseUrl").value = config.base_url || "";
      $("#aiModel").value = config.model || "";
      $("#aiApiKey").value = "";
      $("#aiTemperature").value = config.temperature ?? 0.2;
      $("#aiEnabled").checked = Boolean(config.enabled);
      const keyText = config.has_api_key ? `Key ${config.api_key_hint}` : "未保存Key";
      $("#aiConfigStatus").textContent = `${config.enabled ? "已启用" : "未启用"} · ${config.provider || "custom"} · ${config.model || "未设置模型"} · ${keyText}`;
    }

    async function loadAiConfig() {
      const payload = await request("/api/ai/config");
      renderAiConfig(payload);
    }

    function applyAiProviderPreset() {
      const preset = AI_PROVIDER_PRESETS[$("#aiProvider").value] || AI_PROVIDER_PRESETS.custom;
      if (preset.base_url) $("#aiBaseUrl").value = preset.base_url;
      if (preset.model) $("#aiModel").value = preset.model;
    }

    function currentAiConfigPayload(extra = {}) {
      return {
        provider: $("#aiProvider").value,
        base_url: $("#aiBaseUrl").value.trim(),
        model: $("#aiModel").value.trim(),
        api_key: $("#aiApiKey").value.trim(),
        temperature: Number($("#aiTemperature").value || 0.2),
        enabled: $("#aiEnabled").checked,
        ...extra
      };
    }

    async function saveAiConfig(event) {
      event.preventDefault();
      const payload = await request("/api/ai/config", {
        method: "POST",
        body: JSON.stringify(currentAiConfigPayload())
      });
      renderAiConfig(payload);
      $("#aiTestResult").textContent = "AI配置已保存。";
      showToast("AI配置已保存");
    }

    async function clearAiKey() {
      const payload = await request("/api/ai/config", {
        method: "POST",
        body: JSON.stringify(currentAiConfigPayload({ api_key: "", clear_api_key: true }))
      });
      renderAiConfig(payload);
      $("#aiTestResult").textContent = "已清除本地保存的 API Key。";
      showToast("已清除AI Key");
    }

    async function testAiConfig() {
      const button = $("#testAiConfig");
      const originalText = button.textContent;
      button.disabled = true;
      button.textContent = "测试中...";
      $("#aiTestResult").textContent = "正在请求当前模型...";
      try {
        const payload = await request("/api/ai/test", {
          method: "POST",
          body: JSON.stringify(currentAiConfigPayload())
        });
        $("#aiTestResult").textContent = `连接成功：${payload.model || "当前模型"} 返回 "${payload.text || "OK"}"`;
        showToast("AI连接成功");
      } finally {
        button.disabled = false;
        button.textContent = originalText;
      }
    }

    function setBrand(brand) {
      setView("management");
      state.brand = brand;
      state.stage = "跟进中";
      state.navTarget = null;
      state.customGroup = "";
      saveUiState();
      $("#searchInput").value = "";
      $("#platformFilter").value = "";
      $("#starRatingFilter").value = "";
      $("#groupFilter").value = "";
      $("#countryFilter").value = "";
      loadCreators().catch((error) => showToast(error.message, true));
    }

    function setSearchBrand(brand) {
      state.brand = brand;
      $("#searchBrand").value = brand;
      saveUiState();
      loadSearchCreators({ clear: true }).catch((error) => showToast(error.message, true));
    }

    function setSampleBrand(brand) {
      state.brand = brand;
      saveUiState();
      loadSampleRequests().catch((error) => showToast(error.message, true));
    }

    function setWorkbenchBrand(brand) {
      state.brand = brand;
      saveUiState();
      loadWorkbench().catch((error) => showToast(error.message, true));
    }

    function setStage(stage) {
      setView("management");
      state.stage = stage;
      state.navTarget = null;
      saveUiState();
      loadCreators().catch((error) => showToast(error.message, true));
    }

    function setSidebarTarget(target) {
      state.navTarget = target;
      saveUiState();
      if (target === "workbench") {
        setView("workbench");
        updateSidebarNav("workbench");
        loadWorkbench().catch((error) => showToast(error.message, true));
        return;
      }
      if (target === "search") {
        setView("search");
        updateSidebarNav("search");
        $("#searchBrand").value = state.brand;
        loadSearchCreators().catch((error) => showToast(error.message, true));
        return;
      }
      if (target === "sample") {
        setView("sample");
        updateSidebarNav("sample");
        loadSampleRequests().catch((error) => showToast(error.message, true));
        return;
      }
      if (target === "ai") {
        setView("ai");
        updateSidebarNav("ai");
        loadAiConfig().catch((error) => showToast(error.message, true));
        return;
      }
      setView("management");
      state.stage = "跟进中";
      saveUiState();
      updateSidebarNav();
      loadCreators()
        .then(() => {
          if (target === "overview") {
            $(".metrics").scrollIntoView({ behavior: "smooth", block: "start" });
          }
        })
        .catch((error) => showToast(error.message, true));
    }

    function setFormField(name, value) {
      const field = $(`[name="${name}"]`);
      if (field) field.value = value ?? "";
    }

    function openModal(row = null) {
      state.editingId = row?.id ?? null;
      $("#creatorForm").reset();
      $("#dialogTitle").textContent = row ? `编辑达人 #${row.id}` : "新增达人";
      const values = row || {
        brand: state.brand,
        stage: ALL_STAGES.includes(state.stage) ? state.stage : "跟进中",
        sample_status: "待审核",
        cooperation_type: "未填写"
      };
      [
        "brand",
        "stage",
        "custom_group",
        "name",
        "account",
        "platform",
        "country_or_region",
        "contact_method",
        "contact_value",
        "category",
        "followers",
        "star_rating",
        "gmv_range",
        "expected_publish_rate",
        "avg_video_views",
        "sample_status",
        "cooperation_type",
        "cooperation_stage",
        "platform_status",
        "progress_synced_at",
        "progress_alert",
        "profile_url",
        "order_notes",
        "notes"
      ].forEach((name) => setFormField(name, values[name]));
      $("#creatorSampleStatus").disabled = !isBoss();
      $("#creatorModal").classList.add("open");
      $("#creatorModal").setAttribute("aria-hidden", "false");
      $("#creatorName").focus();
    }

    function closeModal() {
      state.editingId = null;
      $("#creatorModal").classList.remove("open");
      $("#creatorModal").setAttribute("aria-hidden", "true");
    }

    async function saveCreator(event) {
      event.preventDefault();
      const formData = new FormData(event.currentTarget);
      const payload = Object.fromEntries(formData.entries());
      const editingId = state.editingId;
      ["followers", "avg_video_views", "star_rating"].forEach((field) => {
        if (!payload[field]) {
          if (editingId) {
            payload[field] = "";
          } else {
            delete payload[field];
          }
        } else {
          payload[field] = Number(payload[field]);
        }
      });
      await request(editingId ? `/api/creators/${editingId}` : "/api/creators", {
        method: editingId ? "PUT" : "POST",
        body: JSON.stringify(payload)
      });
      closeModal();
      showToast(editingId ? "达人已更新" : "达人已保存");
      if (payload.brand !== state.brand) {
        state.brand = payload.brand;
      }
      if (state.view === "workbench") {
        await loadWorkbench();
      } else if (state.view === "search") {
        $("#searchBrand").value = state.brand;
        await loadSearchCreators();
      } else if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function updateStage(id, stage) {
      await request(`/api/creators/${id}/stage`, {
        method: "POST",
        body: JSON.stringify({ stage })
      });
      showToast("阶段已更新");
      if (state.view === "workbench") {
        await loadWorkbench();
      } else if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function decideSampleRequest(id, decision) {
      const isApprove = decision === "approve";
      if (isApprove) showToast("正在保存内部样品同意...");
      state.sampleDecisionSubmitting.add(Number(id));
      renderSampleRows();
      try {
        const payload = await request(`/api/creators/${id}/sample-decision`, {
          method: "POST",
          body: JSON.stringify({ decision, sync_remote: isApprove })
        });
        showToast(isApprove ? "样品申请已同意，已进入待发货" : "样品申请已拒绝");
        if (isApprove) {
          state.sampleStatus = "待发货";
          saveUiState();
        }
        await loadSampleRequests();
      } finally {
        state.sampleDecisionSubmitting.delete(Number(id));
        if (state.view === "sample") renderSampleRows();
      }
    }

    async function assignSampleBd(id) {
      const select = $(`.bd-assign-select[data-id="${id}"]`);
      const bdUserId = Number(select?.value || 0);
      if (!bdUserId) {
        showToast("请先选择BD", true);
        return;
      }
      await request(`/api/creators/${id}/assign-bd`, {
        method: "POST",
        body: JSON.stringify({ bd_user_id: bdUserId })
      });
      showToast("BD 已分配");
      await loadSampleRequests();
    }

    async function deleteCreatorRecord(id) {
      const row = state.rows.find((item) => item.id === id);
      const label = row?.name || row?.account || `ID ${id}`;
      if (!window.confirm(`确定删除 ${label}？删除后不可恢复。`)) return;
      await request(`/api/creators/${id}`, { method: "DELETE" });
      state.selected.delete(id);
      showToast("达人已删除");
      await loadCreators();
    }

    function openMessageModal(id, mode) {
      const row = findCreatorById(id);
      if (!row) {
        showToast("未找到达人", true);
        return;
      }
      state.messageCreatorId = id;
      state.messageMode = mode;
      $("#messageDialogTitle").textContent = mode === "invite" ? "邀请达人" : "发送信息";
      $("#messageTarget").textContent = `${row.name || row.account || `ID ${id}`} · ${row.platform || "未填平台"} · ${row.contact_value || "未填写联系方式"}`;
      $("#messageText").value = buildInviteMessage(row);
      $("#recordMessage").textContent = mode === "invite" ? "记录邀请" : "记录发送";
      $("#messageModal").classList.add("open");
      $("#messageModal").setAttribute("aria-hidden", "false");
      $("#messageText").focus();
    }

    function closeMessageModal() {
      state.messageCreatorId = null;
      $("#messageModal").classList.remove("open");
      $("#messageModal").setAttribute("aria-hidden", "true");
    }

    async function openFollowUpModal(id) {
      const row = findCreatorById(id);
      if (!row) {
        showToast("未找到达人", true);
        return;
      }
      state.followUpCreatorId = id;
      $("#followUpForm").reset();
      $("#followUpDialogTitle").textContent = `记录跟进 #${id}`;
      $("#followUpTarget").textContent = `${row.name || row.account || `ID ${id}`} · ${row.platform || "未填平台"} · BD：${row.assigned_bd_name || "未分配"}`;
      $("#followUpMethod").value = row.contact_method || "TikTok私信";
      $("#followUpResult").value = row.follow_up_status && row.follow_up_status !== "待跟进" ? row.follow_up_status : "未回复";
      $("#followUpPriority").value = row.follow_up_priority || "普通";
      $("#nextFollowUpAt").value = nextDefaultFollowUpAt();
      $("#followUpNote").value = "";
      $("#creatorFollowUpLogs").innerHTML = '<div class="muted">正在读取跟进记录...</div>';
      $("#followUpModal").classList.add("open");
      $("#followUpModal").setAttribute("aria-hidden", "false");
      $("#followUpNote").focus();
      try {
        const payload = await request(`/api/creators/${id}/follow-up-logs`);
        $("#creatorFollowUpLogs").innerHTML = renderFollowLogItems(payload.logs || [], "这个达人暂无跟进记录");
      } catch (error) {
        $("#creatorFollowUpLogs").innerHTML = `<div class="empty" style="display:block">${escapeHtml(error.message)}</div>`;
      }
    }

    function closeFollowUpModal() {
      state.followUpCreatorId = null;
      $("#followUpModal").classList.remove("open");
      $("#followUpModal").setAttribute("aria-hidden", "true");
    }

    function openOrderRecordModal(id) {
      const row = findCreatorById(id) || state.detailCreator;
      if (!row || Number(row.id) !== Number(id)) {
        showToast("未找到达人", true);
        return;
      }
      state.orderRecordCreatorId = id;
      $("#orderRecordForm").reset();
      $("#orderRecordDialogTitle").textContent = `添加出单 #${id}`;
      $("#orderRecordTarget").textContent = `${row.name || row.account || `ID ${id}`} · ${row.platform || "未填平台"} · ${row.account || "未填写账号"}`;
      $("#orderRecordDate").value = todayDateValue();
      $("#orderRecordCount").value = "1";
      $("#orderRecordCurrency").value = "JPY";
      $("#orderRecordModal").classList.add("open");
      $("#orderRecordModal").setAttribute("aria-hidden", "false");
      $("#orderRecordCount").focus();
    }

    function closeOrderRecordModal() {
      state.orderRecordCreatorId = null;
      $("#orderRecordModal").classList.remove("open");
      $("#orderRecordModal").setAttribute("aria-hidden", "true");
    }

    function openConnectedProductModal(id) {
      const row = findCreatorById(id) || state.detailCreator;
      if (!row || Number(row.id) !== Number(id)) {
        showToast("未找到达人", true);
        return;
      }
      state.connectedProductCreatorId = id;
      $("#connectedProductForm").reset();
      $("#connectedProductDialogTitle").textContent = `添加建联产品 #${id}`;
      $("#connectedProductTarget").textContent = `${row.name || row.account || `ID ${id}`} · ${row.platform || "未填平台"} · ${row.account || "未填写账号"}`;
      $("#connectedProductAt").value = todayDateValue();
      $("#connectedProductModal").classList.add("open");
      $("#connectedProductModal").setAttribute("aria-hidden", "false");
      $("#connectedProductName").focus();
    }

    function closeConnectedProductModal() {
      state.connectedProductCreatorId = null;
      $("#connectedProductModal").classList.remove("open");
      $("#connectedProductModal").setAttribute("aria-hidden", "true");
    }

    async function openCreatorDetail(id) {
      if (!Number.isFinite(Number(id))) {
        showToast("Hubstudio 搜索结果还没有入库，暂无详情页", true);
        return;
      }
      $("#creatorDetailBody").innerHTML = '<div class="muted">正在读取达人详情...</div>';
      $("#creatorDetailModal").classList.add("open");
      $("#creatorDetailModal").setAttribute("aria-hidden", "false");
      const payload = await request(`/api/creators/${id}/detail`);
      renderCreatorDetail(payload);
    }

    function closeCreatorDetail() {
      state.detailCreator = null;
      $("#creatorDetailModal").classList.remove("open");
      $("#creatorDetailModal").setAttribute("aria-hidden", "true");
    }

    async function saveFollowUp(event) {
      event.preventDefault();
      const id = state.followUpCreatorId;
      if (!id) {
        showToast("请先选择达人", true);
        return;
      }
      const formData = new FormData(event.currentTarget);
      await request(`/api/creators/${id}/follow-up-logs`, {
        method: "POST",
        body: JSON.stringify(Object.fromEntries(formData.entries()))
      });
      closeFollowUpModal();
      showToast("跟进记录已保存");
      if (state.view === "workbench") {
        await loadWorkbench();
      } else if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function saveOrderRecord(event) {
      event.preventDefault();
      const id = state.orderRecordCreatorId;
      if (!id) {
        showToast("请先选择达人", true);
        return;
      }
      const formData = new FormData(event.currentTarget);
      const payload = Object.fromEntries(formData.entries());
      payload.order_count = Number(payload.order_count || 1);
      if (payload.order_amount === "") delete payload.order_amount;
      await request(`/api/creators/${id}/order-records`, {
        method: "POST",
        body: JSON.stringify(payload)
      });
      closeOrderRecordModal();
      showToast("出单数据已保存");
      if (state.detailCreator && Number(state.detailCreator.id) === Number(id)) {
        await openCreatorDetail(Number(id));
      }
      if (state.view === "workbench") {
        await loadWorkbench();
      } else if (state.view === "search") {
        await loadSearchCreators();
      } else if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function saveConnectedProduct(event) {
      event.preventDefault();
      const id = state.connectedProductCreatorId;
      if (!id) {
        showToast("请先选择达人", true);
        return;
      }
      const formData = new FormData(event.currentTarget);
      const payload = Object.fromEntries(formData.entries());
      await request(`/api/creators/${id}/connected-products`, {
        method: "POST",
        body: JSON.stringify(payload)
      });
      closeConnectedProductModal();
      showToast("建联产品已保存");
      if (state.detailCreator && Number(state.detailCreator.id) === Number(id)) {
        await openCreatorDetail(Number(id));
      }
      if (state.view === "workbench") {
        await loadWorkbench();
      } else if (state.view === "search") {
        await loadSearchCreators();
      } else if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function copyMessageText() {
      const text = $("#messageText").value.trim();
      if (!text) {
        showToast("文案为空", true);
        return;
      }
      await navigator.clipboard.writeText(text);
      showToast("邀约文案已复制");
    }

    async function recordMessage() {
      const id = state.messageCreatorId;
      const row = findCreatorById(id);
      const text = $("#messageText").value.trim();
      if (!id || !row || !text) {
        showToast("请先选择达人并填写信息", true);
        return;
      }
      const action = state.messageMode === "invite" ? "邀请" : "发送信息";
      const timestamp = new Date().toLocaleString("zh-CN", { hour12: false });
      const note = `[${timestamp}] ${action}记录：\n${text}`;
      const notes = [row.notes, note].filter(Boolean).join("\n\n");
      await request(`/api/creators/${id}`, {
        method: "PUT",
        body: JSON.stringify({ stage: "已建联", notes })
      });
      closeMessageModal();
      showToast(`${action}已记录`);
      if (state.view === "workbench") {
        await loadWorkbench();
      } else if (state.view === "search") {
        await loadSearchCreators();
      } else if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function batchUpdate(stage) {
      const ids = Array.from(state.selected);
      if (!ids.length) {
        showToast("请先勾选达人", true);
        return;
      }
      await Promise.all(ids.map((id) => request(`/api/creators/${id}/stage`, {
        method: "POST",
        body: JSON.stringify({ stage })
      })));
      showToast(`已批量设为${stage}`);
      await loadCreators();
    }

    function selectedCustomGroupName() {
      return ($("#batchGroupName").value.trim() || $("#batchGroupSelect").value.trim()).slice(0, 60);
    }

    async function createCustomGroup() {
      const groupName = $("#batchGroupName").value.trim().slice(0, 60);
      if (!groupName) {
        showToast("请输入新建分组名称", true);
        return;
      }
      const payload = await request("/api/custom-groups", {
        method: "POST",
        body: JSON.stringify({
          brand: state.brand,
          name: groupName
        })
      });
      $("#batchGroupName").value = "";
      updateGroupOptions(payload.options || {});
      $("#batchGroupSelect").value = payload.name || groupName;
      showToast(`已添加分组：${payload.name || groupName}`);
    }

    async function batchSetCustomGroup() {
      const ids = Array.from(state.selected);
      if (!ids.length) {
        showToast("请先勾选达人", true);
        return;
      }
      const groupName = selectedCustomGroupName();
      if (!groupName) {
        showToast("请先输入或选择分组名称", true);
        return;
      }
      await Promise.all(ids.map((id) => request(`/api/creators/${id}`, {
        method: "PUT",
        body: JSON.stringify({ custom_group: groupName })
      })));
      $("#batchGroupName").value = "";
      showToast(`已加入分组：${groupName}`);
      await loadCreators();
    }

    async function batchClearCustomGroup() {
      const ids = Array.from(state.selected);
      if (!ids.length) {
        showToast("请先勾选达人", true);
        return;
      }
      await Promise.all(ids.map((id) => request(`/api/creators/${id}`, {
        method: "PUT",
        body: JSON.stringify({ custom_group: "" })
      })));
      showToast("已移出自定义分组");
      await loadCreators();
    }

    async function updateHidden(id, isHidden) {
      await request(`/api/creators/${id}`, {
        method: "PUT",
        body: JSON.stringify({ is_hidden: isHidden ? 1 : 0 })
      });
      showToast(isHidden ? "样品申请已隐藏" : "样品申请已取消隐藏");
      if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    $$("[data-brand-tab]").forEach((tab) => {
      tab.addEventListener("click", () => setBrand(tab.dataset.brandTab));
    });

    $$("[data-workbench-brand-tab]").forEach((tab) => {
      tab.addEventListener("click", () => setWorkbenchBrand(tab.dataset.workbenchBrandTab));
    });

    $$("[data-search-brand-tab]").forEach((tab) => {
      tab.addEventListener("click", () => setSearchBrand(tab.dataset.searchBrandTab));
    });

    $$("[data-sample-brand-tab]").forEach((tab) => {
      tab.addEventListener("click", () => setSampleBrand(tab.dataset.sampleBrandTab));
    });

    $$("[data-stage]").forEach((tab) => {
      tab.addEventListener("click", () => setStage(tab.dataset.stage));
    });

    $$("[data-nav-target]").forEach((item) => {
      item.addEventListener("click", () => setSidebarTarget(item.dataset.navTarget));
    });

    $("#workbenchFilterTabs").addEventListener("click", (event) => {
      const tab = event.target.closest("[data-workbench-filter]");
      if (!tab) return;
      state.workbenchFilter = tab.dataset.workbenchFilter;
      saveUiState();
      loadWorkbench().catch((error) => showToast(error.message, true));
    });

    $("#filterForm").addEventListener("submit", (event) => {
      event.preventDefault();
      state.customGroup = $("#groupFilter").value;
      saveUiState();
      loadCreators().catch((error) => showToast(error.message, true));
    });

    $("#groupFilter").addEventListener("change", (event) => {
      state.customGroup = event.target.value;
      saveUiState();
      loadCreators().catch((error) => showToast(error.message, true));
    });

    $("#resetFilters").addEventListener("click", () => {
      $("#searchInput").value = "";
      $("#platformFilter").value = "";
      $("#starRatingFilter").value = "";
      $("#groupFilter").value = "";
      state.customGroup = "";
      $("#countryFilter").value = "";
      loadCreators().catch((error) => showToast(error.message, true));
    });

    $("#creatorSearchForm").addEventListener("submit", (event) => {
      event.preventDefault();
      runHubstudioCreatorSearch().catch((error) => showToast(error.message, true));
    });

    $("#resetCreatorSearch").addEventListener("click", () => {
      $("#creatorSearchKeyword").value = "";
      $("#creatorSearchCategory").value = "";
      $("#creatorSearchMinFollowers").value = "";
      $("#creatorSearchMaxFollowers").value = "";
      $("#creatorSearchGmv").value = "";
      $("#creatorSearchStar").value = "";
      $("#creatorSearchMinViews").value = "";
      $("#creatorSearchTarget").value = "creator";
      $("#creatorSearchCountry").value = "";
      loadSearchCreators({ clear: true }).catch((error) => showToast(error.message, true));
    });

    $("#clearCreatorSearchCache").addEventListener("click", () => {
      loadSearchCreators({ clear: true }).catch((error) => showToast(error.message, true));
      showToast("已清空当前搜索缓存，达人库数据未删除");
    });

    $("#searchBrand").addEventListener("change", (event) => {
      state.brand = event.target.value;
      saveUiState();
      loadSearchCreators({ clear: true }).catch((error) => showToast(error.message, true));
    });

    $("#sampleStatusTabs").addEventListener("click", (event) => {
      const tab = event.target.closest("[data-sample-status]");
      if (!tab) return;
      state.sampleStatus = tab.dataset.sampleStatus;
      saveUiState();
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#sampleFilterForm").addEventListener("submit", (event) => {
      event.preventDefault();
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#sampleSearchField").addEventListener("change", (event) => {
      $("#sampleSearchInput").placeholder = event.target.value === "product" ? "搜索产品 / ID / SKU" : "搜索达人昵称";
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#sampleStatusSelect").addEventListener("change", (event) => {
      state.sampleStatus = event.target.value;
      saveUiState();
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#sampleHiddenSelect").addEventListener("change", (event) => {
      state.sampleHiddenFilter = event.target.value || "visible";
      saveUiState();
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#syncSampleRequests").addEventListener("click", () => {
      syncSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#openCreatorModal").addEventListener("click", openModal);
    $("#openCreatorFromSearch").addEventListener("click", () => openModal());
    $("#batchGroupSelect").addEventListener("change", (event) => {
      if (event.target.value) $("#batchGroupName").value = "";
    });
    $("#addCustomGroup").addEventListener("click", () => {
      createCustomGroup().catch((error) => showToast(error.message, true));
    });
    $("#batchSetGroup").addEventListener("click", () => {
      batchSetCustomGroup().catch((error) => showToast(error.message, true));
    });
    $("#batchClearGroup").addEventListener("click", () => {
      batchClearCustomGroup().catch((error) => showToast(error.message, true));
    });
    $("#closeCreatorModal").addEventListener("click", closeModal);
    $("#cancelCreator").addEventListener("click", closeModal);
    $("#creatorModal").addEventListener("click", (event) => {
      if (event.target.id === "creatorModal") closeModal();
    });
    $("#creatorForm").addEventListener("submit", (event) => {
      saveCreator(event).catch((error) => showToast(error.message, true));
    });

    $("#workbenchRows").addEventListener("click", (event) => {
      const detailAction = event.target.closest(".detail-action");
      if (detailAction) {
        openCreatorDetail(Number(detailAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const followAction = event.target.closest(".follow-up-action");
      if (followAction) {
        openFollowUpModal(Number(followAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const editAction = event.target.closest(".edit-action");
      if (editAction) {
        const id = Number(editAction.dataset.id);
        const row = state.workbenchRows.find((item) => item.id === id);
        if (row) openModal(row);
      }
    });

    $("#creatorRows").addEventListener("click", (event) => {
      const detailAction = event.target.closest(".detail-action");
      if (detailAction) {
        openCreatorDetail(Number(detailAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const editAction = event.target.closest(".edit-action");
      if (editAction) {
        const id = Number(editAction.dataset.id);
        const row = state.rows.find((item) => item.id === id);
        if (row) openModal(row);
        return;
      }

      const connectedProductAction = event.target.closest(".connected-product-action");
      if (connectedProductAction) {
        openConnectedProductModal(Number(connectedProductAction.dataset.id));
        return;
      }

      const orderAction = event.target.closest(".order-record-action");
      if (orderAction) {
        openOrderRecordModal(Number(orderAction.dataset.id));
        return;
      }

      const deleteAction = event.target.closest(".delete-action");
      if (deleteAction) {
        deleteCreatorRecord(Number(deleteAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const stageAction = event.target.closest(".stage-action");
      if (!stageAction) return;
      updateStage(Number(stageAction.dataset.id), stageAction.dataset.stage)
        .catch((error) => showToast(error.message, true));
    });

    $("#searchCards").addEventListener("click", (event) => {
      const aiAnalyzeAction = event.target.closest(".ai-analyze-action");
      if (aiAnalyzeAction) {
        analyzeSearchRow(aiAnalyzeAction.dataset.key)
          .catch((error) => showToast(error.message, true));
        return;
      }

      const detailAction = event.target.closest(".detail-action");
      if (detailAction) {
        openCreatorDetail(Number(detailAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const hubstudioInviteAction = event.target.closest(".hubstudio-invite-action");
      if (hubstudioInviteAction) {
        inviteHubstudioCreator(hubstudioInviteAction)
          .catch((error) => showToast(error.message, true));
        return;
      }
      const hubstudioAction = event.target.closest(".hubstudio-foreground-action");
      if (hubstudioAction) {
        foregroundHubstudio(hubstudioAction.dataset.containerCode)
          .catch((error) => showToast(error.message, true));
        return;
      }
      const inviteAction = event.target.closest(".invite-action");
      if (inviteAction) {
        openMessageModal(Number(inviteAction.dataset.id), "invite");
        return;
      }
      const messageAction = event.target.closest(".message-action");
      if (messageAction) {
        openMessageModal(Number(messageAction.dataset.id), "message");
      }
    });

    $("#searchCards").addEventListener("change", (event) => {
      const checkbox = event.target.closest(".hubstudio-select-input");
      if (!checkbox) return;
      if (checkbox.checked) {
        state.hubstudioSelected.add(checkbox.dataset.account);
      } else {
        state.hubstudioSelected.delete(checkbox.dataset.account);
      }
      updateHubstudioBatchControls();
    });

    $("#selectAllHubstudio").addEventListener("click", () => {
      state.searchRows
        .filter((row) => row.source === "hubstudio" && row.account)
        .forEach((row) => state.hubstudioSelected.add(row.account));
      renderSearchCards();
    });

    $("#clearHubstudioSelection").addEventListener("click", () => {
      state.hubstudioSelected.clear();
      renderSearchCards();
    });

    $("#batchAiAnalyze").addEventListener("click", () => {
      analyzeSelectedHubstudioRows().catch((error) => showToast(error.message, true));
    });

    $("#batchHubstudioInvite").addEventListener("click", () => {
      batchInviteHubstudioCreators().catch((error) => showToast(error.message, true));
    });

    $("#sampleRows").addEventListener("click", (event) => {
      const detailAction = event.target.closest(".detail-action");
      if (detailAction) {
        openCreatorDetail(Number(detailAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const editAction = event.target.closest(".edit-action");
      if (editAction) {
        const id = Number(editAction.dataset.id);
        const row = state.sampleRows.find((item) => item.id === id);
        if (row) openModal(row);
        return;
      }

      const approveAction = event.target.closest(".approve-action");
      if (approveAction) {
        decideSampleRequest(Number(approveAction.dataset.id), "approve")
          .catch((error) => showToast(error.message, true));
        return;
      }

      const rejectAction = event.target.closest(".reject-action");
      if (rejectAction) {
        decideSampleRequest(Number(rejectAction.dataset.id), "reject")
          .catch((error) => showToast(error.message, true));
        return;
      }

      const assignAction = event.target.closest(".assign-bd-action");
      if (assignAction) {
        assignSampleBd(Number(assignAction.dataset.id))
          .catch((error) => showToast(error.message, true));
        return;
      }

      const hideAction = event.target.closest(".hide-action");
      if (hideAction) {
        updateHidden(Number(hideAction.dataset.id), hideAction.dataset.hidden === "1")
          .catch((error) => showToast(error.message, true));
      }
    });

    $("#closeMessageModal").addEventListener("click", closeMessageModal);
    $("#cancelMessage").addEventListener("click", closeMessageModal);
    $("#messageModal").addEventListener("click", (event) => {
      if (event.target.id === "messageModal") closeMessageModal();
    });
    $("#closeFollowUpModal").addEventListener("click", closeFollowUpModal);
    $("#cancelFollowUp").addEventListener("click", closeFollowUpModal);
    $("#followUpModal").addEventListener("click", (event) => {
      if (event.target.id === "followUpModal") closeFollowUpModal();
    });
    $("#followUpForm").addEventListener("submit", (event) => {
      saveFollowUp(event).catch((error) => showToast(error.message, true));
    });
    $("#closeCreatorDetailModal").addEventListener("click", closeCreatorDetail);
    $("#creatorDetailModal").addEventListener("click", (event) => {
      if (event.target.id === "creatorDetailModal") closeCreatorDetail();
    });
    $("#creatorDetailBody").addEventListener("click", (event) => {
      const editButton = event.target.closest("#detailEditButton");
      if (editButton && state.detailCreator) {
        const row = state.detailCreator;
        closeCreatorDetail();
        openModal(row);
        return;
      }
      const followButton = event.target.closest("#detailFollowUpButton");
      if (followButton) {
        const id = Number(followButton.dataset.id);
        closeCreatorDetail();
        openFollowUpModal(id).catch((error) => showToast(error.message, true));
        return;
      }
      const connectedProductButton = event.target.closest(".connected-product-action");
      if (connectedProductButton) {
        const id = Number(connectedProductButton.dataset.id);
        openConnectedProductModal(id);
        return;
      }
      const orderButton = event.target.closest(".order-record-action");
      if (orderButton) {
        const id = Number(orderButton.dataset.id);
        openOrderRecordModal(id);
      }
    });
    $("#closeOrderRecordModal").addEventListener("click", closeOrderRecordModal);
    $("#cancelOrderRecord").addEventListener("click", closeOrderRecordModal);
    $("#orderRecordModal").addEventListener("click", (event) => {
      if (event.target.id === "orderRecordModal") closeOrderRecordModal();
    });
    $("#orderRecordForm").addEventListener("submit", (event) => {
      saveOrderRecord(event).catch((error) => showToast(error.message, true));
    });
    $("#closeConnectedProductModal").addEventListener("click", closeConnectedProductModal);
    $("#cancelConnectedProduct").addEventListener("click", closeConnectedProductModal);
    $("#connectedProductModal").addEventListener("click", (event) => {
      if (event.target.id === "connectedProductModal") closeConnectedProductModal();
    });
    $("#connectedProductForm").addEventListener("submit", (event) => {
      saveConnectedProduct(event).catch((error) => showToast(error.message, true));
    });
    $("#copyMessage").addEventListener("click", () => {
      copyMessageText().catch((error) => showToast(error.message, true));
    });
    $("#recordMessage").addEventListener("click", () => {
      recordMessage().catch((error) => showToast(error.message, true));
    });

    $("#creatorRows").addEventListener("change", (event) => {
      const checkbox = event.target.closest(".row-check");
      if (!checkbox) return;
      const id = Number(checkbox.dataset.id);
      if (checkbox.checked) {
        state.selected.add(id);
      } else {
        state.selected.delete(id);
      }
      renderRows();
    });

    $("#selectAll").addEventListener("change", (event) => {
      if (event.target.checked) {
        state.rows.forEach((row) => state.selected.add(row.id));
      } else {
        state.selected.clear();
      }
      renderRows();
    });

    $("#batchFollow").addEventListener("click", () => {
      batchUpdate("跟进中").catch((error) => showToast(error.message, true));
    });
    $("#batchConnected").addEventListener("click", () => {
      batchUpdate("已建联").catch((error) => showToast(error.message, true));
    });
    $("#downloadImportTemplate").addEventListener("click", () => {
      window.location.href = "/api/creators/import-template";
    });
    $("#importConnectedCreators").addEventListener("click", () => {
      $("#connectedCreatorImportFile").click();
    });
    $("#connectedCreatorImportFile").addEventListener("change", (event) => {
      const file = event.target.files?.[0];
      importConnectedCreatorFile(file)
        .catch((error) => showToast(error.message, true))
        .finally(() => {
          event.target.value = "";
        });
    });

    $("#aiProvider").addEventListener("change", applyAiProviderPreset);
    $("#aiConfigForm").addEventListener("submit", (event) => {
      saveAiConfig(event).catch((error) => showToast(error.message, true));
    });
    $("#testAiConfig").addEventListener("click", () => {
      testAiConfig().catch((error) => {
        $("#aiTestResult").textContent = error.message;
        showToast(error.message, true);
      });
    });
    $("#clearAiKey").addEventListener("click", () => {
      clearAiKey().catch((error) => showToast(error.message, true));
    });

    $("#aiChatForm").addEventListener("submit", (event) => {
      sendAiChat(event).catch((error) => showToast(error.message, true));
    });
    $("#clearAiChat").addEventListener("click", clearAiChat);
    $("#aiChatInput").addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        $("#aiChatForm").requestSubmit();
      }
    });

    $("#loginForm").addEventListener("submit", (event) => {
      login(event).catch((error) => showToast(error.message, true));
    });
    $("#savePasswordButton").addEventListener("click", () => {
      showToast("浏览器会在登录成功后提示是否保存密码");
    });
    $("#changePasswordButton").addEventListener("click", () => {
      showToast("修改密码功能待接入");
    });
    $("#logoutButton").addEventListener("click", () => {
      logout().catch((error) => showToast(error.message, true));
    });
    $("#notificationButton").addEventListener("click", () => {
      const panel = $("#notificationPanel");
      panel.hidden = !panel.hidden;
      if (!panel.hidden) loadNotifications().catch((error) => showToast(error.message, true));
    });
    $("#markAllNotificationsRead").addEventListener("click", () => {
      markAllNotificationsRead().catch((error) => showToast(error.message, true));
    });
    $("#notificationList").addEventListener("click", (event) => {
      const item = event.target.closest(".notification-item");
      if (!item) return;
      const notificationId = Number(item.dataset.notificationId || 0);
      const creatorId = Number(item.dataset.creatorId || 0);
      markNotificationRead(notificationId)
        .then(() => {
          $("#notificationPanel").hidden = true;
          if (creatorId) return openCreatorDetail(creatorId);
          return null;
        })
        .catch((error) => showToast(error.message, true));
    });
    document.addEventListener("click", (event) => {
      const box = event.target.closest(".notification-box");
      if (!box) $("#notificationPanel").hidden = true;
    });

    initApp().catch((error) => {
      showLogin();
      showToast(error.message, true);
    });
  </script>
</body>
</html>
"""


class CreatorUIHandler(BaseHTTPRequestHandler):
    server_version = "CreatorOpsUI/1.0"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self._send_html(INDEX_HTML)
            return
        if parsed.path.startswith("/assets/"):
            self._handle_asset(parsed.path)
            return
        if parsed.path == "/api/me":
            self._send_json(_me_payload(self._current_user()))
            return
        if parsed.path == "/api/ai/config":
            user = self._require_user()
            if user is None:
                return
            self._handle_ai_config(user)
            return
        if parsed.path == "/api/hubstudio/sample-requests/auto-sync":
            if self._require_user() is None:
                return
            self._send_json(_sample_request_auto_sync_status_payload())
            return
        if parsed.path == "/api/follow-up/dashboard":
            user = self._require_user()
            if user is None:
                return
            self._handle_follow_up_dashboard(parsed.query, user)
            return
        if parsed.path == "/api/notifications":
            user = self._require_user()
            if user is None:
                return
            self._handle_notifications(parsed.query, user)
            return
        if parsed.path == "/api/creators":
            if self._require_user() is None:
                return
            self._handle_list_creators(parsed.query)
            return
        if parsed.path == "/api/creators/import-template":
            user = self._require_user()
            if user is None:
                return
            try:
                _require_boss(user)
                self._send_bytes(
                    _connected_import_template_xlsx(),
                    XLSX_CONTENT_TYPE,
                    headers=[("Content-Disposition", 'attachment; filename="connected-creators-template.xlsx"')],
                )
            except PermissionError as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        parts = parsed.path.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "detail":
            user = self._require_user()
            if user is None:
                return
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_creator_detail(creator_id, user)
            return
        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "follow-up-logs":
            user = self._require_user()
            if user is None:
                return
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_follow_up_logs(creator_id, user)
            return
        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "order-records":
            user = self._require_user()
            if user is None:
                return
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_order_records(creator_id)
            return
        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "connected-products":
            user = self._require_user()
            if user is None:
                return
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_connected_products(creator_id)
            return
        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/login":
            self._handle_login()
            return
        if parsed.path == "/api/logout":
            self._handle_logout()
            return

        user = self._require_user()
        if user is None:
            return

        if parsed.path == "/api/creators":
            self._handle_add_creator()
            return
        if parsed.path == "/api/custom-groups":
            self._handle_add_custom_group(user)
            return
        if parsed.path == "/api/creators/import-connected":
            self._handle_import_connected_creators(user)
            return
        if parsed.path == "/api/ai/config":
            self._handle_save_ai_config(user)
            return
        if parsed.path == "/api/ai/test":
            self._handle_test_ai_config(user)
            return
        if parsed.path == "/api/ai/chat":
            self._handle_ai_chat(user)
            return
        if parsed.path == "/api/ai/analyze-creators":
            self._handle_analyze_creators(user)
            return
        if parsed.path == "/api/hubstudio/search":
            self._handle_hubstudio_search()
            return
        if parsed.path == "/api/hubstudio/sample-requests":
            self._handle_hubstudio_sample_requests()
            return
        if parsed.path == "/api/hubstudio/invite":
            self._handle_hubstudio_invite()
            return
        if parsed.path == "/api/hubstudio/batch-invite":
            self._handle_hubstudio_batch_invite()
            return
        if parsed.path == "/api/hubstudio/foreground":
            self._handle_hubstudio_foreground()
            return
        if parsed.path == "/api/notifications/read-all":
            self._handle_mark_all_notifications_read(user)
            return

        parts = parsed.path.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "notifications"] and parts[3] == "read":
            try:
                notification_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid notification id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_mark_notification_read(notification_id, user)
            return
        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "stage":
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_update_stage(creator_id)
            return

        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "sample-decision":
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_sample_decision(creator_id, user)
            return

        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "assign-bd":
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_assign_bd(creator_id, user)
            return

        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "follow-up-logs":
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_add_follow_up_log(creator_id, user)
            return

        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "order-records":
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_add_order_record(creator_id, user)
            return

        if len(parts) == 4 and parts[:2] == ["api", "creators"] and parts[3] == "connected-products":
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_add_connected_product(creator_id, user)
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:
        parsed = urlparse(self.path)
        user = self._require_user()
        if user is None:
            return
        parts = parsed.path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "creators"]:
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_update_creator(creator_id, user)
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        if self._require_user() is None:
            return
        parts = parsed.path.strip("/").split("/")
        if len(parts) == 3 and parts[:2] == ["api", "creators"]:
            try:
                creator_id = int(parts[2])
            except ValueError:
                self._send_json({"error": "Invalid creator id"}, HTTPStatus.BAD_REQUEST)
                return
            self._handle_delete_creator(creator_id)
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: object) -> None:
        _safe_print(f"{self.address_string()} - {format % args}")

    def _current_session_token(self) -> str | None:
        return _session_token_from_cookie_header(self.headers.get("Cookie"))

    def _current_user(self) -> dict[str, object] | None:
        return _user_from_session_token(self._current_session_token())

    def _require_user(self) -> dict[str, object] | None:
        user = self._current_user()
        if user is None:
            self._send_json({"error": "请先登录"}, HTTPStatus.UNAUTHORIZED)
            return None
        return user

    def _handle_login(self) -> None:
        try:
            payload = self._read_json()
            user = authenticate_user(str(payload.get("username", "")), str(payload.get("password", "")))
            if user is None:
                self._send_json({"error": "账号或密码错误"}, HTTPStatus.UNAUTHORIZED)
                return
            token = _create_session(user)
            self._send_json(
                {"user": user, "bd_users": _bd_users_payload()},
                headers=[("Set-Cookie", _session_cookie(token))],
            )
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_logout(self) -> None:
        _drop_session(self._current_session_token())
        self._send_json({"ok": True}, headers=[("Set-Cookie", _clear_session_cookie())])

    def _handle_list_creators(self, query: str) -> None:
        try:
            self._send_json(_list_creators_payload(query, self._current_user()))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_add_creator(self) -> None:
        try:
            self._send_json(_add_creator_payload(self._read_json()), HTTPStatus.CREATED)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_add_custom_group(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_add_custom_group_payload(self._read_json(), user), HTTPStatus.CREATED)
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_import_connected_creators(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_import_connected_creators_payload(self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_ai_config(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_ai_config_response_payload(user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_save_ai_config(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_save_ai_config_payload(self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_test_ai_config(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_test_ai_config_payload(self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_ai_chat(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_ai_chat_payload(self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_analyze_creators(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_analyze_creators_payload(self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_update_creator(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_update_creator_payload(creator_id, self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_update_stage(self, creator_id: int) -> None:
        try:
            self._send_json(_update_stage_payload(creator_id, self._read_json()))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_delete_creator(self, creator_id: int) -> None:
        try:
            self._send_json(_delete_creator_payload(creator_id))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_sample_decision(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_sample_decision_payload(creator_id, self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_assign_bd(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_assign_bd_payload(creator_id, self._read_json(), user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_follow_up_dashboard(self, query: str, user: dict[str, object]) -> None:
        try:
            self._send_json(_follow_up_dashboard_payload(query, user))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_creator_detail(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_creator_detail_payload(creator_id, user))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_notifications(self, query: str, user: dict[str, object]) -> None:
        try:
            self._send_json(_notifications_payload(query, user))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_mark_notification_read(self, notification_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_mark_notification_read_payload(notification_id, user))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_mark_all_notifications_read(self, user: dict[str, object]) -> None:
        try:
            self._send_json(_mark_all_notifications_read_payload(user))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_follow_up_logs(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_follow_up_logs_payload(creator_id, user))
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_add_follow_up_log(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_add_follow_up_log_payload(creator_id, self._read_json(), user), HTTPStatus.CREATED)
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_order_records(self, creator_id: int) -> None:
        try:
            self._send_json(_order_records_payload(creator_id))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_add_order_record(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_add_order_record_payload(creator_id, self._read_json(), user), HTTPStatus.CREATED)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_connected_products(self, creator_id: int) -> None:
        try:
            self._send_json(_connected_products_payload(creator_id))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_add_connected_product(self, creator_id: int, user: dict[str, object]) -> None:
        try:
            self._send_json(_add_connected_product_payload(creator_id, self._read_json(), user), HTTPStatus.CREATED)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_hubstudio_search(self) -> None:
        try:
            self._send_json(_hubstudio_search_payload(self._read_json()))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_hubstudio_sample_requests(self) -> None:
        try:
            self._send_json(_hubstudio_sample_requests_payload(self._read_json()))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_hubstudio_foreground(self) -> None:
        try:
            self._send_json(_hubstudio_foreground_payload(self._read_json()))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_hubstudio_invite(self) -> None:
        try:
            self._send_json(_hubstudio_invite_payload(self._read_json()))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_hubstudio_batch_invite(self) -> None:
        try:
            self._send_json(_hubstudio_batch_invite_payload(self._read_json()))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_asset(self, path: str) -> None:
        asset = _asset_path_from_url_path(path)
        if asset is None:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        self._send_file(asset, ASSET_CONTENT_TYPES[asset.suffix.lower()])

    def _read_json(self) -> dict[str, object]:
        length = int(self.headers.get("Content-Length") or 0)
        if length == 0:
            return {}
        body = self.rfile.read(length).decode("utf-8")
        return json.loads(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path, content_type: str) -> None:
        body = path.read_bytes()
        self._send_bytes(body, content_type)

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(
        self,
        payload: dict[str, object],
        status: HTTPStatus = HTTPStatus.OK,
        headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for key, value in headers or []:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)


def _single(params: dict[str, list[str]], key: str, default: str) -> str:
    values = params.get(key)
    return values[0] if values else default


def _asset_path_from_url_path(path: str) -> Path | None:
    asset_name = Path(path).name
    if not asset_name:
        return None
    asset = (ASSET_DIR / asset_name).resolve()
    asset_dir = ASSET_DIR.resolve()
    if asset.parent != asset_dir:
        return None
    if asset.suffix.lower() not in ASSET_CONTENT_TYPES:
        return None
    if not asset.is_file():
        return None
    return asset


def _list_creators_payload(query: str, user: dict[str, object] | None = None) -> dict[str, object]:
    init_creator_library()
    params = parse_qs(query)
    brand = _single(params, "brand", BRAND_MIR)
    stage = _single(params, "stage", "all")
    search = _single(params, "q", "").strip() or None
    platform = _single(params, "platform", "").strip()
    star_rating = _single(params, "star_rating", "").strip()
    custom_group = _single(params, "custom_group", "").strip()
    hidden_filter = _single(params, "hidden", "visible").strip()
    country = _single(params, "country", "").strip().lower()

    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")
    if hidden_filter not in {"visible", "hidden", "all"}:
        hidden_filter = "visible"
    if hidden_filter != "visible" and (user is None or user.get("role") != ROLE_BOSS):
        raise PermissionError("只有 BOSS 账号可以查看隐藏样品申请")

    stage_filter = None if stage == "all" else stage
    creators = list_creators(brand=brand, stage=stage_filter, search=search, hidden=hidden_filter)
    if platform:
        creators = [row for row in creators if row.get("platform") == platform]
    if star_rating and star_rating not in {"1", "2", "3", "4", "5", "unrated"}:
        star_rating = ""
    if star_rating == "unrated":
        creators = [row for row in creators if not row.get("star_rating")]
    elif star_rating:
        creators = [row for row in creators if int(row.get("star_rating") or 0) == int(star_rating)]
    if custom_group == "__ungrouped__":
        creators = [row for row in creators if not str(row.get("custom_group") or "").strip()]
    elif custom_group:
        creators = [row for row in creators if str(row.get("custom_group") or "") == custom_group]
    if country:
        creators = [
            row for row in creators
            if country in str(row.get("country_or_region") or "").lower()
        ]
    for row in creators:
        row["connected_products"] = list_connected_products(int(row["id"]))

    return {
        "creators": creators,
        "counts": creator_counts(brand=brand, hidden=hidden_filter),
        "counts_by_brand": {
            BRAND_MIR: creator_counts(brand=BRAND_MIR)["全部"],
            BRAND_OKUYOSHI: creator_counts(brand=BRAND_OKUYOSHI)["全部"],
        },
        "sample_counts_by_brand": {
            BRAND_MIR: creator_counts(brand=BRAND_MIR)[STAGE_SAMPLE_REQUEST],
            BRAND_OKUYOSHI: creator_counts(brand=BRAND_OKUYOSHI)[STAGE_SAMPLE_REQUEST],
        },
        "options": _get_options(brand),
    }


CONNECTED_IMPORT_COLUMNS = [
    ("brand", "业务标签"),
    ("account", "达人账号"),
    ("name", "达人昵称"),
    ("followers", "粉丝数"),
    ("gmv_range", "GMV"),
    ("cooperation_stage", "合作阶段"),
    ("sample_product", "建联产品"),
    ("connected_at", "建联时间"),
    ("assigned_bd_user_id", "跟进BD"),
    ("order_notes", "出单备注"),
    ("cooperation_type", "建联状态"),
]

XLSX_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _xlsx_col_name(index: int) -> str:
    name = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        name = chr(65 + remainder) + name
    return name


def _xml_escape(value: object) -> str:
    return (
        str(value if value is not None else "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _xlsx_row_xml(row_index: int, values: list[object], style_index: int = 0) -> str:
    cells = []
    for col_index, value in enumerate(values, start=1):
        ref = f"{_xlsx_col_name(col_index)}{row_index}"
        text = _xml_escape(value)
        style_attr = f' s="{style_index}"' if style_index else ""
        cells.append(f'<c r="{ref}" t="inlineStr"{style_attr}><is><t>{text}</t></is></c>')
    return f'<row r="{row_index}">{"".join(cells)}</row>'


def _connected_import_template_xlsx() -> bytes:
    headers = [label for _, label in CONNECTED_IMPORT_COLUMNS]
    rows_xml = "\n".join([
        _xlsx_row_xml(1, headers, 1),
    ])
    cols_xml = "".join(
        f'<col min="{idx}" max="{idx}" width="{width}" customWidth="1"/>'
        for idx, width in enumerate([14, 22, 18, 12, 18, 18, 24, 18, 18, 24, 14], start=1)
    )
    cooperation_type_col = _xlsx_col_name(
        next(
            idx
            for idx, (key, _) in enumerate(CONNECTED_IMPORT_COLUMNS, start=1)
            if key == "cooperation_type"
        )
    )
    data_validations_xml = (
        '<dataValidations count="1">'
        f'<dataValidation type="list" allowBlank="1" showErrorMessage="1" sqref="{cooperation_type_col}2:{cooperation_type_col}500">'
        '<formula1>"定向,公开,机构"</formula1>'
        '</dataValidation>'
        '</dataValidations>'
    )
    sheet_xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <cols>{cols_xml}</cols>
  <sheetData>{rows_xml}</sheetData>
  {data_validations_xml}
</worksheet>"""
    workbook_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
 xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="已建联达人导入模板" sheetId="1" r:id="rId1"/></sheets>
</workbook>"""
    styles_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="3">
    <font><sz val="11"/><color theme="1"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>
    <font><i/><sz val="10"/><color rgb="FF64748B"/><name val="Calibri"/></font>
  </fonts>
  <fills count="3">
    <fill><patternFill patternType="none"/></fill>
    <fill><patternFill patternType="gray125"/></fill>
    <fill><patternFill patternType="solid"><fgColor rgb="FF6D28D9"/><bgColor indexed="64"/></patternFill></fill>
  </fills>
  <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="3">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>
    <xf numFmtId="0" fontId="2" fillId="0" borderId="0" xfId="0" applyFont="1"/>
  </cellXfs>
</styleSheet>"""
    rels_root = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""
    workbook_rels = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>"""
    content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", rels_root)
        archive.writestr("xl/workbook.xml", workbook_xml)
        archive.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        archive.writestr("xl/styles.xml", styles_xml)
        archive.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buffer.getvalue()


def _xlsx_cell_column(cell_ref: str) -> int:
    letters = "".join(ch for ch in cell_ref if ch.isalpha()).upper()
    value = 0
    for ch in letters:
        value = value * 26 + (ord(ch) - 64)
    return max(1, value)


def _xlsx_shared_strings(archive: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in archive.namelist():
        return []
    root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    strings: list[str] = []
    for si in root.findall("m:si", ns):
        parts = [node.text or "" for node in si.findall(".//m:t", ns)]
        strings.append("".join(parts))
    return strings


def _xlsx_sheet_rows(data: bytes) -> list[list[str]]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        shared = _xlsx_shared_strings(archive)
        sheet_name = "xl/worksheets/sheet1.xml"
        if sheet_name not in archive.namelist():
            raise ValueError("Excel文件缺少第一个工作表")
        root = ET.fromstring(archive.read(sheet_name))
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    rows: list[list[str]] = []
    for row in root.findall(".//m:sheetData/m:row", ns):
        values: list[str] = []
        for cell in row.findall("m:c", ns):
            column = _xlsx_cell_column(cell.get("r") or "A1")
            while len(values) < column - 1:
                values.append("")
            cell_type = cell.get("t")
            value = ""
            if cell_type == "inlineStr":
                value = "".join(node.text or "" for node in cell.findall(".//m:t", ns))
            else:
                raw = cell.find("m:v", ns)
                if raw is not None and raw.text is not None:
                    if cell_type == "s":
                        index = int(raw.text)
                        value = shared[index] if index < len(shared) else ""
                    else:
                        value = raw.text
            values.append(value.strip())
        rows.append(values)
    return rows


def _import_header_key(value: str) -> str | None:
    normalized = re.sub(r"\s+", "", str(value or "")).lower()
    aliases = {
        "业务标签": "brand",
        "品牌": "brand",
        "brand": "brand",
        "达人昵称": "name",
        "昵称": "name",
        "name": "name",
        "达人账号": "account",
        "账号": "account",
        "account": "account",
        "平台": "platform",
        "platform": "platform",
        "国家/地区": "country_or_region",
        "国家": "country_or_region",
        "地区": "country_or_region",
        "达人类型/类目": "category",
        "达人类型": "category",
        "类目": "category",
        "category": "category",
        "自定义分组": "custom_group",
        "分组": "custom_group",
        "customgroup": "custom_group",
        "粉丝数": "followers",
        "粉丝": "followers",
        "followers": "followers",
        "星级": "star_rating",
        "达人星级": "star_rating",
        "gmv区间": "gmv_range",
        "gmv": "gmv_range",
        "平均视频播放": "avg_video_views",
        "平均播放": "avg_video_views",
        "主页链接": "profile_url",
        "profileurl": "profile_url",
        "联系方式类型": "contact_method",
        "联系方式": "contact_value",
        "合作阶段": "cooperation_stage",
        "建联产品": "sample_product",
        "合作产品": "sample_product",
        "产品": "sample_product",
        "产品名称": "sample_product",
        "sampleproduct": "sample_product",
        "建联时间": "connected_at",
        "建联日期": "connected_at",
        "合作时间": "connected_at",
        "connectedat": "connected_at",
        "建联状态": "cooperation_type",
        "合作类型": "cooperation_type",
        "合作方式": "cooperation_type",
        "cooperationtype": "cooperation_type",
        "跟进bd": "assigned_bd_user_id",
        "负责bd": "assigned_bd_user_id",
        "bd": "assigned_bd_user_id",
        "负责人": "assigned_bd_user_id",
        "平台状态": "platform_status",
        "最近同步时间": "progress_synced_at",
        "同步时间": "progress_synced_at",
        "异常提醒": "progress_alert",
        "出单备注": "order_notes",
        "订单备注": "order_notes",
        "ordernotes": "order_notes",
        "备注": "notes",
    }
    return aliases.get(normalized)


def _import_int(value: object) -> int | None:
    text = str(value or "").replace(",", "").replace("，", "").strip()
    if not text:
        return None
    match = re.search(r"\d+(?:\.\d+)?", text)
    if not match:
        return None
    number = float(match.group(0))
    lowered = text.lower()
    if "万" in text:
        number *= 10000
    elif "千" in text:
        number *= 1000
    elif "k" in lowered:
        number *= 1000
    elif "m" in lowered:
        number *= 1000000
    return int(round(number))


def _normalize_import_brand(value: object, default: str) -> str:
    brand = str(value or default or BRAND_MIR).strip().upper()
    if brand in {"MIR HOME", "MIRHOME"}:
        brand = BRAND_MIR
    if brand not in VALID_BRANDS:
        return default if default in VALID_BRANDS else BRAND_MIR
    return brand


def _normalize_import_cooperation_type(value: object) -> str:
    text = str(value or "").strip()
    normalized = re.sub(r"\s+", "", text)
    aliases = {
        "定向": "定向合作",
        "定向合作": "定向合作",
        "公开": "公开合作",
        "公开合作": "公开合作",
        "机构": "机构",
        "其他": "其他",
        "未填写": "未填写",
    }
    if normalized in aliases:
        return aliases[normalized]
    if "定向" in normalized:
        return "定向合作"
    if "公开" in normalized:
        return "公开合作"
    if "机构" in normalized:
        return "机构"
    return "其他"


def _normalize_import_datetime(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if re.fullmatch(r"\d+(?:\.\d+)?", text):
        serial = float(text)
        if 1 <= serial <= 60000:
            return (datetime(1899, 12, 30) + timedelta(days=serial)).strftime("%Y-%m-%d")
    cleaned = text.replace("/", "-").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y.%m.%d", "%Y年%m月%d日"):
        try:
            parsed = datetime.strptime(cleaned, fmt)
            has_time = bool(parsed.hour or parsed.minute or parsed.second)
            return parsed.strftime("%Y-%m-%d %H:%M" if has_time else "%Y-%m-%d")
        except ValueError:
            continue
    return text


def _normalize_bd_lookup_text(value: object) -> str:
    return re.sub(r"\s+", "", str(value or "")).strip().upper()


def _bd_lookup_keys(value: object) -> set[str]:
    text = str(value or "").strip()
    normalized = _normalize_bd_lookup_text(text)
    keys = {normalized} if normalized else set()
    for part in re.split(r"[-－—_/|｜,，;；\s]+", text):
        part_key = _normalize_bd_lookup_text(part)
        if part_key:
            keys.add(part_key)
    match = re.search(r"BD\s*0*(\d+)", text, flags=re.IGNORECASE)
    if match:
        number = int(match.group(1))
        keys.add(f"BD{number:02d}")
        keys.add(f"MOMOBD{number:02d}")
    return keys


def _resolve_import_bd_user_id(value: object) -> int | None:
    text = str(value or "").strip()
    if not text or text in {"-", "--", "无", "未分配"}:
        return None
    lookup_keys = _bd_lookup_keys(text)
    with closing(connect()) as conn, conn:
        if text.isdigit():
            row = conn.execute(
                "SELECT id FROM users WHERE id = ? AND role = ? AND active = 1",
                (int(text), ROLE_EMPLOYEE),
            ).fetchone()
            if row:
                return int(row["id"])

        row = conn.execute(
            """
            SELECT id
            FROM users
            WHERE role = ?
              AND active = 1
              AND (username = ? COLLATE NOCASE OR display_name = ? COLLATE NOCASE)
            """,
            (ROLE_EMPLOYEE, text, text),
        ).fetchone()
        if row:
            return int(row["id"])

        lookup = _normalize_bd_lookup_text(text)
        candidates = [
            dict(row)
            for row in conn.execute(
                """
                SELECT id, username, display_name
                FROM users
                WHERE role = ? AND active = 1
                """,
                (ROLE_EMPLOYEE,),
            )
        ]
    for user in candidates:
        username_keys = _bd_lookup_keys(user.get("username"))
        display_name_keys = _bd_lookup_keys(user.get("display_name"))
        candidate_keys = username_keys | display_name_keys
        if lookup_keys & candidate_keys:
            return int(user["id"])
    raise ValueError(f"跟进BD不存在或不是员工账号：{text}")


def _set_imported_creator_bd(creator_id: int, bd_user_id: int | None) -> None:
    with closing(connect()) as conn, conn:
        conn.execute(
            """
            UPDATE creators
            SET
                assigned_bd_user_id = ?,
                follow_up_status = CASE
                    WHEN ? IS NULL THEN follow_up_status
                    WHEN follow_up_status IS NULL OR follow_up_status = '' THEN '待跟进'
                    ELSE follow_up_status
                END,
                follow_up_priority = CASE
                    WHEN ? IS NULL THEN follow_up_priority
                    WHEN follow_up_priority IS NULL OR follow_up_priority = '' THEN '普通'
                    ELSE follow_up_priority
                END,
                next_follow_up_at = CASE
                    WHEN ? IS NULL THEN next_follow_up_at
                    ELSE COALESCE(next_follow_up_at, CURRENT_TIMESTAMP)
                END
            WHERE id = ?
            """,
            (bd_user_id, bd_user_id, bd_user_id, bd_user_id, creator_id),
        )


def _find_existing_creator_id(brand: str, account: str, platform: str | None = None) -> int | None:
    if not account:
        return None
    with closing(connect()) as conn, conn:
        params: list[object] = [brand, account]
        sql = "SELECT id FROM creators WHERE brand = ? AND account = ?"
        if platform:
            sql += " AND (platform = ? OR platform IS NULL OR platform = '')"
            params.append(platform)
        sql += " ORDER BY id DESC LIMIT 1"
        row = conn.execute(sql, params).fetchone()
        return int(row["id"]) if row else None


def _import_connected_creators_payload(payload: dict[str, object], user: dict[str, object]) -> dict[str, object]:
    _require_boss(user)
    init_creator_library()
    filename = str(payload.get("filename") or "")
    if not filename.lower().endswith(".xlsx"):
        raise ValueError("请上传 .xlsx Excel 文件")
    encoded = str(payload.get("content_base64") or "")
    if not encoded:
        raise ValueError("上传文件为空")
    data = base64.b64decode(encoded)
    rows = _xlsx_sheet_rows(data)
    if not rows:
        raise ValueError("Excel表格为空")
    header_index = 0
    headers = [_import_header_key(cell) for cell in rows[header_index]]
    if not any(headers):
        raise ValueError("未识别到模板表头，请先下载并使用系统模板")

    default_brand = str(payload.get("brand") or BRAND_MIR).upper()
    if default_brand not in VALID_BRANDS:
        default_brand = BRAND_MIR
    created = 0
    updated = 0
    skipped = 0
    errors: list[dict[str, object]] = []
    warnings: list[dict[str, object]] = []
    for row_number, values in enumerate(rows[header_index + 1 :], start=2):
        record: dict[str, object] = {}
        for index, key in enumerate(headers):
            if not key or index >= len(values):
                continue
            value = values[index].strip()
            if value:
                record[key] = value
        if (
            not record
            or str(record.get("name") or "").startswith("必填")
            or str(record.get("account") or "") == "@example_creator"
            or str(record.get("notes") or "").startswith("模板示例行")
        ):
            skipped += 1
            continue
        try:
            record["brand"] = _normalize_import_brand(record.get("brand"), default_brand)
            record["stage"] = STAGE_CONNECTED
            if not record.get("name") and not record.get("account"):
                raise ValueError("达人昵称和账号至少填写一个")
            has_bd_assignment = "assigned_bd_user_id" in record
            bd_user_id = None
            bd_warning = ""
            if has_bd_assignment:
                try:
                    bd_user_id = _resolve_import_bd_user_id(record.pop("assigned_bd_user_id", None))
                except ValueError as exc:
                    bd_warning = str(exc)
            for numeric_field in ("followers", "avg_video_views", "star_rating"):
                if numeric_field in record:
                    record[numeric_field] = _import_int(record.get(numeric_field))
            if "cooperation_type" in record:
                record["cooperation_type"] = _normalize_import_cooperation_type(record.get("cooperation_type"))
            if "connected_at" in record:
                record["connected_at"] = _normalize_import_datetime(record.get("connected_at"))
            existing_id = _find_existing_creator_id(
                str(record["brand"]),
                str(record.get("account") or "").strip(),
                str(record.get("platform") or "").strip() or None,
            )
            cleaned = _clean_creator_payload(record, keep_empty=True)
            if existing_id:
                update_creator(existing_id, **cleaned)
                creator_id = existing_id
                updated += 1
            else:
                creator_id = add_creator(**cleaned)
                created += 1
            if str(record.get("sample_product") or "").strip():
                add_connected_product(
                    creator_id=creator_id,
                    recorded_by_user_id=int(user["id"]),
                    product_name=str(record.get("sample_product") or ""),
                    connected_at=str(record.get("connected_at") or ""),
                    note="导入模板",
                )
            if has_bd_assignment and bd_user_id is not None:
                _set_imported_creator_bd(creator_id, bd_user_id)
            if bd_warning:
                warnings.append({"row": row_number, "warning": f"{bd_warning}，已先导入达人但未分配BD"})
        except Exception as exc:
            errors.append({"row": row_number, "error": str(exc)})
    return {
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "errors": errors[:20],
        "error_count": len(errors),
        "warnings": warnings[:20],
        "warning_count": len(warnings),
    }


def _add_creator_payload(payload: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    cleaned = _clean_creator_payload(payload)
    creator_id = add_creator(**cleaned)
    return {"id": creator_id}


def _add_custom_group_payload(payload: dict[str, object], user: dict[str, object]) -> dict[str, object]:
    _require_boss(user)
    init_creator_library()
    brand = str(payload.get("brand") or BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")
    name = add_custom_group(brand, str(payload.get("name") or ""))
    return {
        "ok": True,
        "brand": brand,
        "name": name,
        "options": _get_options(brand),
    }


def _update_creator_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object] | None = None,
) -> dict[str, object]:
    init_creator_library()
    cleaned = _clean_creator_payload(payload, keep_empty=True)
    if (
        user is not None
        and user.get("role") != ROLE_BOSS
        and cleaned.get("sample_status") in {SAMPLE_STATUS_APPROVED, SAMPLE_STATUS_REJECTED}
    ):
        raise PermissionError("只有 BOSS 账号可以同意或拒绝样品申请")
    if user is not None and user.get("role") != ROLE_BOSS and "is_hidden" in cleaned:
        raise PermissionError("只有 BOSS 账号可以隐藏样品申请")
    update_creator(creator_id, **cleaned)
    return {"ok": True}


def _update_stage_payload(creator_id: int, payload: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    stage = str(payload.get("stage", ""))
    if stage not in VALID_STAGES:
        raise ValueError("stage must be 跟进中, 已建联, or 样品申请")
    update_stage(creator_id, stage)
    return {"ok": True}


def _delete_creator_payload(creator_id: int) -> dict[str, object]:
    init_creator_library()
    delete_creator(creator_id)
    return {"ok": True}


def _sample_decision_creator(creator_id: int) -> dict[str, object]:
    with closing(connect()) as conn, conn:
        row = conn.execute(
            """
            SELECT
                id,
                brand,
                stage,
                sample_status,
                account,
                sample_product,
                sample_product_id,
                sample_product_sku
            FROM creators
            WHERE id = ?
            """,
            (creator_id,),
        ).fetchone()
    if row is None:
        raise ValueError(f"creator {creator_id} not found")
    return dict(row)


def _sample_decision_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object],
) -> dict[str, object]:
    init_creator_library()
    _require_boss(user)
    decision = str(payload.get("decision", ""))
    sync_result: dict[str, object] | None = None
    sync_remote = str(payload.get("sync_remote", "true")).strip().lower() not in {"0", "false", "no", "off"}
    if decision == "approve" and sync_remote:
        creator = _sample_decision_creator(creator_id)
        if creator.get("stage") != STAGE_SAMPLE_REQUEST:
            raise ValueError("only sample requests can be approved or rejected")
        if creator.get("sample_status") != SAMPLE_STATUS_PENDING_SHIPMENT:
            sync_result = _hubstudio_sample_decision_payload(creator, decision)
    update_sample_decision(creator_id, decision, int(user["id"]))
    return {"ok": True, "remote_sync": sync_result or {"skipped": not sync_remote}}


def _assign_bd_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object],
) -> dict[str, object]:
    init_creator_library()
    _require_boss(user)
    bd_user_id = int(payload.get("bd_user_id") or 0)
    assign_creator_to_bd(creator_id, bd_user_id)
    return {"ok": True}


def _require_follow_up_access(creator_id: int, user: dict[str, object]) -> dict[str, object]:
    creator = get_creator(creator_id)
    if creator is None:
        raise ValueError(f"creator {creator_id} not found")
    if user.get("role") == ROLE_BOSS:
        return creator
    if int(creator.get("assigned_bd_user_id") or 0) != int(user.get("id") or 0):
        raise PermissionError("只能查看或记录分配给自己的达人")
    return creator


def _follow_up_dashboard_payload(query: str, user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    params = parse_qs(query)
    filter_name = _single(params, "filter", "active")
    if filter_name not in {"active", "all", "today", "overdue", "untouched"}:
        filter_name = "active"
    brand = _single(params, "brand", BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        brand = BRAND_MIR
    payload = follow_up_dashboard(
        user_id=int(user["id"]),
        user_role=str(user["role"]),
        filter_name=filter_name,
        brand=brand,
    )
    payload["brand"] = brand
    payload["role"] = user.get("role")
    return payload


def _ai_config_response_payload(user: dict[str, object]) -> dict[str, object]:
    _require_boss(user)
    return get_ai_config()


def _save_ai_config_payload(payload: dict[str, object], user: dict[str, object]) -> dict[str, object]:
    _require_boss(user)
    return save_ai_config(payload, user_id=int(user["id"]))


def _merge_ai_runtime_config(payload: dict[str, object]) -> dict[str, object]:
    saved = get_ai_config(include_secret=True)
    provider = str(payload.get("provider") or saved.get("provider") or "custom").strip().lower()
    base_url = str(payload.get("base_url") or saved.get("base_url") or "").strip().rstrip("/")
    model = str(payload.get("model") or saved.get("model") or "").strip()
    api_key = str(payload.get("api_key") or saved.get("api_key") or "").strip()
    try:
        temperature = float(payload.get("temperature", saved.get("temperature", 0.2)))
    except (TypeError, ValueError):
        temperature = 0.2
    if not base_url.startswith(("http://", "https://")):
        raise ValueError("Base URL 必须以 http:// 或 https:// 开头")
    if not model:
        raise ValueError("请先填写模型名称")
    return {
        "provider": provider,
        "base_url": base_url,
        "model": model,
        "api_key": api_key,
        "temperature": min(2.0, max(0.0, temperature)),
    }


def _chat_completions_url(base_url: str) -> str:
    normalized = base_url.rstrip("/")
    if normalized.endswith("/chat/completions"):
        return normalized
    return f"{normalized}/chat/completions"


def _extract_ai_text(payload: dict[str, object]) -> str:
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        choice = choices[0]
        if isinstance(choice, dict):
            message = choice.get("message")
            if isinstance(message, dict):
                content = message.get("content")
                if isinstance(content, str):
                    return content.strip()
                if isinstance(content, list):
                    parts = [
                        str(part.get("text") or "")
                        for part in content
                        if isinstance(part, dict)
                    ]
                    return "".join(parts).strip()
            text = choice.get("text")
            if isinstance(text, str):
                return text.strip()
    output_text = payload.get("output_text")
    if isinstance(output_text, str):
        return output_text.strip()
    return ""


def _call_openai_compatible_chat(
    config: dict[str, object],
    messages: list[dict[str, str]],
    max_tokens: int = 120,
) -> dict[str, object]:
    body = {
        "model": config["model"],
        "messages": messages,
        "temperature": config["temperature"],
        "max_tokens": max_tokens,
    }
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "MOMOOps/1.0",
    }
    api_key = str(config.get("api_key") or "")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if config.get("provider") == "openrouter":
        headers["HTTP-Referer"] = "http://127.0.0.1:8000/"
        headers["X-Title"] = "MOMOOps"
    req = urlrequest.Request(
        _chat_completions_url(str(config["base_url"])),
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urlrequest.urlopen(req, timeout=30) as response:
            raw = response.read().decode("utf-8", errors="replace")
    except HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"AI平台返回错误 {exc.code}: {detail[:500]}") from exc
    except URLError as exc:
        raise RuntimeError(f"AI平台连接失败：{exc.reason}") from exc
    result = json.loads(raw)
    return {
        "provider": config["provider"],
        "model": config["model"],
        "text": _extract_ai_text(result),
        "raw": result,
    }


def _test_ai_config_payload(payload: dict[str, object], user: dict[str, object]) -> dict[str, object]:
    _require_boss(user)
    config = _merge_ai_runtime_config(payload)
    result = _call_openai_compatible_chat(
        config,
        [
            {"role": "system", "content": "You are a concise API connectivity test assistant."},
            {"role": "user", "content": "Reply with exactly: MOMOOps AI OK"},
        ],
    )
    result.pop("raw", None)
    if not result.get("text"):
        result["text"] = "OK"
    return result


def _is_local_ai_base_url(base_url: str) -> bool:
    host = (urlparse(base_url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1"}


def _enabled_ai_runtime_config() -> dict[str, object]:
    saved = get_ai_config(include_secret=True)
    if not saved.get("enabled"):
        raise ValueError("请先在AI设置里启用AI功能")
    config = _merge_ai_runtime_config({})
    if not config.get("api_key") and not _is_local_ai_base_url(str(config.get("base_url") or "")):
        raise ValueError("请先在AI设置里保存API Key")
    return config


def _normalize_ai_chat_history(messages: object) -> list[dict[str, str]]:
    if not isinstance(messages, list):
        return []
    normalized: list[dict[str, str]] = []
    for item in messages[-12:]:
        if not isinstance(item, dict):
            continue
        role = str(item.get("role") or "").strip().lower()
        if role not in {"user", "assistant"}:
            continue
        content = str(item.get("content") or "").strip()
        if not content:
            continue
        normalized.append({"role": role, "content": content[:2000]})
    return normalized


def _ai_chat_payload(payload: dict[str, object], user: dict[str, object]) -> dict[str, object]:
    config = _enabled_ai_runtime_config()
    message = str(payload.get("message") or "").strip()
    if not message:
        raise ValueError("请输入要询问AI的内容")
    if len(message) > 4000:
        raise ValueError("单次提问最多4000个字符")

    context = payload.get("context") if isinstance(payload.get("context"), dict) else {}
    safe_context = {
        key: str(value)[:120]
        for key, value in context.items()
        if key in {"view", "nav_target", "brand", "stage", "sample_status", "workbench_filter", "user_role", "user_name"}
    }
    safe_context["login_role"] = str(user.get("role") or "")
    safe_context["login_user"] = str(user.get("display_name") or user.get("username") or "")[:120]

    messages: list[dict[str, str]] = [
        {
            "role": "system",
            "content": (
                "你是 MOMOOps 达人营销管理系统里的AI助手，主要帮助TikTok达人营销团队处理达人筛选、"
                "建联跟进、邀约话术、样品申请和运营复盘。请用简洁中文回答，给出可以直接执行的建议。"
                "如果用户要求查询你没有拿到的具体数据，请说明需要用户提供数据或回到系统列表中确认；"
                "不要声称已经修改系统数据。"
            ),
        },
        {
            "role": "system",
            "content": "当前页面上下文：" + json.dumps(safe_context, ensure_ascii=False),
        },
    ]
    messages.extend(_normalize_ai_chat_history(payload.get("messages")))
    messages.append({"role": "user", "content": message})

    result = _call_openai_compatible_chat(config, messages, max_tokens=1200)
    result.pop("raw", None)
    if not result.get("text"):
        result["text"] = "AI没有返回内容，请稍后重试。"
    return result


def _parse_metric_number(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text or text in {"--", "-", "未知", "未填写"}:
        return None
    normalized = text.replace(",", "").replace("，", "").replace(" ", "")
    match = re.search(r"(\d+(?:\.\d+)?)", normalized)
    if not match:
        return None
    number = float(match.group(1))
    suffix = normalized[match.end() : match.end() + 8].lower()
    if suffix.startswith(("m", "million")):
        number *= 1_000_000
    elif suffix.startswith(("k",)):
        number *= 1_000
    elif suffix.startswith(("亿", "億")):
        number *= 100_000_000
    elif suffix.startswith(("百万", "百萬", "百万円")):
        number *= 1_000_000
    elif suffix.startswith(("万", "萬", "万円")):
        number *= 10_000
    elif suffix.startswith(("千", "千円")):
        number *= 1_000
    return number


def _parse_gmv_metric(value: object) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text or text in {"--", "-", "未知", "Follower size"}:
        return None
    normalized = text.replace(",", "").replace("，", "").replace(" ", "")
    values: list[float] = []
    for match in re.finditer(r"(\d+(?:\.\d+)?)(百万円|百万|百萬|万円|万|萬|千円|千|円|元|日元|k|K|m|M)?", normalized):
        number = float(match.group(1))
        unit = (match.group(2) or "").lower()
        if unit in {"m"}:
            number *= 1_000_000
        elif unit in {"k"}:
            number *= 1_000
        elif unit in {"百万円", "百万", "百萬"}:
            number *= 1_000_000
        elif unit in {"万円", "万", "萬"}:
            number *= 10_000
        elif unit in {"千円", "千"}:
            number *= 1_000
        values.append(number)
    if not values:
        return None
    if any(token in normalized for token in ("以上", "以 上", "+", "plus", "over", "above")):
        return max(values)
    if len(values) > 1:
        return sum(values) / len(values)
    return values[0]


def _follower_level(value: object) -> dict[str, object]:
    number = _parse_metric_number(value)
    if number is None or number <= 0:
        return {
            "level": "未知",
            "value": None,
            "summary": "粉丝量缺失，暂不能按规则分级",
        }
    if number < 5_000:
        level = "低"
    elif number < 10_000:
        level = "中等"
    else:
        level = "高"
    return {
        "level": level,
        "value": round(number),
        "summary": "低：1,000-5,000；中等：5,000-10,000；高：10,000以上",
    }


def _gmv_level(value: object) -> dict[str, object]:
    number = _parse_gmv_metric(value)
    if number is None or number < 0:
        return {
            "level": "未知",
            "value": None,
            "summary": "GMV缺失或不是金额，暂不能按规则分级",
        }
    if number < 500_000:
        level = "低"
    elif number < 1_000_000:
        level = "中等"
    else:
        level = "高"
    return {
        "level": level,
        "value": round(number),
        "summary": "低：0-50万；中等：50万-100万；高：100万以上",
    }


def _compact_creator_for_ai(creator: dict[str, object], index: int) -> dict[str, object]:
    client_id = str(creator.get("client_id") or creator.get("id") or creator.get("account") or f"creator-{index + 1}")
    follower_level = _follower_level(creator.get("followers"))
    gmv_level = _gmv_level(creator.get("gmv_range"))
    return {
        "client_id": client_id,
        "id": creator.get("id"),
        "name": creator.get("name"),
        "account": creator.get("account"),
        "platform": creator.get("platform"),
        "brand": creator.get("brand"),
        "category": creator.get("category"),
        "country_or_region": creator.get("country_or_region"),
        "custom_group": creator.get("custom_group"),
        "followers": creator.get("followers"),
        "follower_level": follower_level["level"],
        "follower_level_value": follower_level["value"],
        "follower_level_summary": follower_level["summary"],
        "star_rating": creator.get("star_rating"),
        "gmv_range": creator.get("gmv_range"),
        "gmv_level": gmv_level["level"],
        "gmv_level_value": gmv_level["value"],
        "gmv_level_summary": gmv_level["summary"],
        "expected_publish_rate": creator.get("expected_publish_rate"),
        "avg_video_views": creator.get("avg_video_views"),
        "contact_method": creator.get("contact_method"),
        "order_notes": creator.get("order_notes"),
        "notes": creator.get("notes"),
    }


def _load_ai_json(text: str) -> dict[str, object]:
    stripped = text.strip()
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        start = stripped.find("{")
        end = stripped.rfind("}")
        if start < 0 or end <= start:
            raise
        parsed = json.loads(stripped[start : end + 1])
    if isinstance(parsed, list):
        return {"results": parsed}
    if not isinstance(parsed, dict):
        raise ValueError("AI返回内容不是JSON对象")
    return parsed


def _bounded_int(value: object, default: int, minimum: int, maximum: int) -> int:
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError):
        number = default
    return max(minimum, min(maximum, number))


def _normalize_ai_text_list(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()][:3]
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    return []


def _normalize_ai_analysis_result(item: object, fallback_creator: dict[str, object]) -> dict[str, object]:
    data = item if isinstance(item, dict) else {}
    score = _bounded_int(data.get("match_score"), 50, 0, 100)
    brand_score = _bounded_int(data.get("brand_match_score"), score, 0, 100)
    star = _bounded_int(data.get("suggested_star"), 3, 1, 5)
    action = str(data.get("action") or ("优先跟进" if score >= 75 else "观察" if score >= 45 else "跳过")).strip()
    return {
        "client_id": str(data.get("client_id") or fallback_creator.get("client_id") or ""),
        "id": data.get("id") or fallback_creator.get("id"),
        "account": data.get("account") or fallback_creator.get("account"),
        "match_score": score,
        "brand_match_score": brand_score,
        "follower_level": fallback_creator.get("follower_level") or data.get("follower_level") or "未知",
        "follower_level_value": fallback_creator.get("follower_level_value"),
        "follower_level_summary": fallback_creator.get("follower_level_summary") or "低：1,000-5,000；中等：5,000-10,000；高：10,000以上",
        "gmv_level": fallback_creator.get("gmv_level") or data.get("gmv_level") or "未知",
        "gmv_level_value": fallback_creator.get("gmv_level_value"),
        "gmv_level_summary": fallback_creator.get("gmv_level_summary") or "低：0-50万；中等：50万-100万；高：100万以上",
        "suggested_star": star,
        "action": action,
        "summary": str(data.get("summary") or "AI已完成匹配判断，请结合达人主页复核。").strip()[:220],
        "brand_fit_summary": str(data.get("brand_fit_summary") or "根据当前品牌定位和达人类目综合判断。").strip()[:180],
        "reasons": _normalize_ai_text_list(data.get("reasons")),
        "risks": _normalize_ai_text_list(data.get("risks")),
    }


def _brand_profile_for_ai(brand: str) -> dict[str, object]:
    normalized = str(brand or BRAND_MIR).upper()
    if normalized == BRAND_OKUYOSHI:
        return {
            "brand": BRAND_OKUYOSHI,
            "positioning": "OKUYOSHI 是卖健身用品的店铺。",
            "best_fit_categories": ["健身", "运动", "训练器材", "瑜伽", "塑形", "运动恢复", "家庭健身"],
            "lower_fit_categories": ["玩具", "家居杂货", "美妆", "食品", "宠物"],
        }
    return {
        "brand": BRAND_MIR,
        "display_name": "MIR HOME",
        "positioning": "MIR HOME 是卖玩具和杂货类产品的店铺。",
        "best_fit_categories": ["玩具", "亲子", "儿童用品", "家居杂货", "日用百货", "创意小物", "收纳", "生活方式"],
        "lower_fit_categories": ["健身器材", "专业运动训练", "成人美妆", "高客单电子产品"],
    }


def _analyze_creators_payload(payload: dict[str, object], user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    creators = [item for item in (payload.get("creators") or []) if isinstance(item, dict)]
    if not creators:
        raise ValueError("请先选择要分析的达人")
    if len(creators) > 20:
        raise ValueError("一次最多分析20个达人")

    config = _enabled_ai_runtime_config()
    compact_creators = [_compact_creator_for_ai(creator, index) for index, creator in enumerate(creators)]
    search_context = payload.get("search") if isinstance(payload.get("search"), dict) else {}
    brand = str(payload.get("brand") or search_context.get("brand") or compact_creators[0].get("brand") or BRAND_MIR)
    prompt_payload = {
        "brand": brand,
        "brand_profile": _brand_profile_for_ai(brand),
        "search_context": search_context,
        "creators": compact_creators,
    }
    result = _call_openai_compatible_chat(
        config,
        [
            {
                "role": "system",
                "content": (
                    "你是TikTok达人营销BD筛选助手。请根据达人资料判断品牌匹配度。"
                    "品牌定位必须作为单独评分维度：MIR HOME卖玩具和杂货类产品；OKUYOSHI卖健身用品。"
                    "粉丝量等级由系统字段follower_level给出：1,000-5,000为低，5,000-10,000为中等，10,000以上为高。"
                    "GMV等级由系统字段gmv_level给出：0-50万为低，50万-100万为中等，100万以上为高。"
                    "分析时必须参考这两个等级，但不要自行改写等级。"
                    "如果达人类目、内容或GMV方向与品牌品类不匹配，品牌匹配度要明显降低，即使播放或GMV较好也要提示风险。"
                    "只输出JSON，不要输出解释文字。JSON格式："
                    "{\"results\":[{\"client_id\":\"...\",\"match_score\":0-100,"
                    "\"brand_match_score\":0-100,\"follower_level\":\"低/中等/高/未知\","
                    "\"gmv_level\":\"低/中等/高/未知\",\"suggested_star\":1-5,"
                    "\"action\":\"优先跟进/观察/跳过\",\"summary\":\"一句话总结\","
                    "\"brand_fit_summary\":\"一句话说明为什么匹配或不匹配当前品牌\","
                    "\"reasons\":[\"理由1\"],\"risks\":[\"风险1\"]}]}"
                ),
            },
            {
                "role": "user",
                "content": json.dumps(prompt_payload, ensure_ascii=False),
            },
        ],
        max_tokens=1800,
    )
    try:
        parsed = _load_ai_json(str(result.get("text") or ""))
        ai_results = parsed.get("results") if isinstance(parsed.get("results"), list) else []
    except Exception:
        ai_results = []

    by_key: dict[str, object] = {}
    for item in ai_results:
        if not isinstance(item, dict):
            continue
        for key in (item.get("client_id"), item.get("id"), item.get("account")):
            if key is not None:
                by_key[str(key)] = item

    normalized: list[dict[str, object]] = []
    for creator in compact_creators:
        item = by_key.get(str(creator.get("client_id"))) or by_key.get(str(creator.get("account")))
        if item is None:
            item = {
                "client_id": creator.get("client_id"),
                "account": creator.get("account"),
                "match_score": 50,
                "brand_match_score": 50,
                "suggested_star": 3,
                "action": "观察",
                "summary": (str(result.get("text") or "").strip()[:180] or "AI没有返回这个达人的结构化结果，请重新分析或复核配置。"),
                "brand_fit_summary": "AI返回格式不完整，品牌匹配度需要人工复核。",
                "reasons": [],
                "risks": ["AI返回格式不完整"],
            }
        normalized.append(_normalize_ai_analysis_result(item, creator))

    return {
        "provider": config.get("provider"),
        "model": config.get("model"),
        "results": normalized,
    }


def _can_access_follow_up(creator: dict[str, object], user: dict[str, object]) -> bool:
    return user.get("role") == ROLE_BOSS or int(creator.get("assigned_bd_user_id") or 0) == int(user.get("id") or 0)


def _creator_detail_payload(creator_id: int, user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    creator = get_creator(creator_id)
    if creator is None:
        raise ValueError(f"creator {creator_id} not found")
    can_access_follow_up = _can_access_follow_up(creator, user)
    return {
        "creator": creator,
        "connected_products": list_connected_products(creator_id),
        "follow_up_logs": list_follow_up_logs(creator_id) if can_access_follow_up else [],
        "order_records": list_order_records(creator_id),
        "order_summary": order_record_summary(creator_id),
        "can_view_follow_up": can_access_follow_up,
        "can_record_follow_up": can_access_follow_up,
    }


def _notifications_payload(query: str, user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    params = parse_qs(query)
    unread_only = _single(params, "unread", "0").strip().lower() in {"1", "true", "yes"}
    try:
        limit = max(1, min(100, int(_single(params, "limit", "30"))))
    except ValueError:
        limit = 30
    return list_notifications(int(user["id"]), unread_only=unread_only, limit=limit)


def _mark_notification_read_payload(notification_id: int, user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    mark_notification_read(notification_id, int(user["id"]))
    return {"ok": True}


def _mark_all_notifications_read_payload(user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    updated = mark_all_notifications_read(int(user["id"]))
    return {"ok": True, "updated": updated}


def _follow_up_logs_payload(creator_id: int, user: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    creator = _require_follow_up_access(creator_id, user)
    return {
        "creator": creator,
        "logs": list_follow_up_logs(creator_id),
    }


def _add_follow_up_log_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object],
) -> dict[str, object]:
    init_creator_library()
    _require_follow_up_access(creator_id, user)
    log_id = add_follow_up_log(
        creator_id=creator_id,
        bd_user_id=int(user["id"]),
        contact_method=str(payload.get("contact_method") or ""),
        result=str(payload.get("result") or ""),
        note=str(payload.get("note") or ""),
        next_follow_up_at=str(payload.get("next_follow_up_at") or ""),
        follow_up_priority=str(payload.get("follow_up_priority") or ""),
    )
    return {"ok": True, "id": log_id}


def _order_records_payload(creator_id: int) -> dict[str, object]:
    init_creator_library()
    if get_creator(creator_id) is None:
        raise ValueError(f"creator {creator_id} not found")
    return {
        "records": list_order_records(creator_id),
        "summary": order_record_summary(creator_id),
    }


def _connected_products_payload(creator_id: int) -> dict[str, object]:
    init_creator_library()
    if get_creator(creator_id) is None:
        raise ValueError(f"creator {creator_id} not found")
    return {
        "records": list_connected_products(creator_id),
        "creator": get_creator(creator_id),
    }


def _add_connected_product_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object],
) -> dict[str, object]:
    init_creator_library()
    record_id = add_connected_product(
        creator_id=creator_id,
        recorded_by_user_id=int(user["id"]),
        product_name=str(payload.get("product_name") or ""),
        connected_at=str(payload.get("connected_at") or ""),
        note=str(payload.get("note") or ""),
    )
    return {
        "ok": True,
        "id": record_id,
        "records": list_connected_products(creator_id),
        "creator": get_creator(creator_id),
    }


def _add_order_record_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object],
) -> dict[str, object]:
    init_creator_library()
    record_id = add_order_record(
        creator_id=creator_id,
        recorded_by_user_id=int(user["id"]),
        order_date=payload.get("order_date"),
        order_count=payload.get("order_count") or 1,
        order_amount=payload.get("order_amount"),
        currency=str(payload.get("currency") or "JPY"),
        note=str(payload.get("note") or ""),
    )
    return {
        "ok": True,
        "id": record_id,
        "records": list_order_records(creator_id),
        "summary": order_record_summary(creator_id),
        "creator": get_creator(creator_id),
    }


def _hubstudio_api_post(path: str, payload: dict[str, object], timeout: int = 20) -> dict[str, object]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urlrequest.Request(
        f"{HUBSTUDIO_BASE_URL}{path}",
        data=body,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlrequest.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except URLError as exc:
        raise RuntimeError("Hubstudio 本地服务连接失败，请确认 Hubstudio 客户端已打开") from exc


def _hubstudio_success(payload: dict[str, object]) -> bool:
    return str(payload.get("code")) == "0"


def _hubstudio_brand_container_code(brand: str) -> str:
    env_key = f"HUBSTUDIO_{brand}_CONTAINER"
    configured = os.environ.get(env_key)
    if configured:
        return configured

    payload = _hubstudio_api_post("/api/v1/env/list", {"current": 1, "size": 200})
    if not _hubstudio_success(payload):
        raise RuntimeError(str(payload.get("msg") or "Hubstudio 环境列表读取失败"))

    items = dict(payload.get("data") or {}).get("list") or []
    brand_text = brand.upper()
    for item in items:
        name = str(item.get("containerName") or "").upper()
        if brand_text in name:
            return str(item.get("containerCode"))

    raise RuntimeError(f"没有找到包含 {brand} 的 Hubstudio 浏览器环境")


def _payload_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "y", "是"}
    return bool(value)


def _node_executable() -> str:
    configured = os.environ.get("HUBSTUDIO_NODE")
    if configured:
        return configured
    bundled = (
        Path.home()
        / ".cache"
        / "codex-runtimes"
        / "codex-primary-runtime"
        / "dependencies"
        / "node"
        / "bin"
        / "node.exe"
    )
    if bundled.exists():
        return str(bundled)
    found = shutil.which("node")
    if found:
        return found
    raise RuntimeError("未找到 Node.js，无法连接 Hubstudio 浏览器调试端口")


def _node_environment() -> dict[str, str]:
    env = os.environ.copy()
    bundled_node_modules = (
        Path.home()
        / ".cache"
        / "codex-runtimes"
        / "codex-primary-runtime"
        / "dependencies"
        / "node"
        / "node_modules"
    )
    if bundled_node_modules.exists():
        current_node_path = env.get("NODE_PATH")
        pnpm_node_modules = bundled_node_modules / ".pnpm" / "node_modules"
        paths = [str(bundled_node_modules)]
        if pnpm_node_modules.exists():
            paths.insert(0, str(pnpm_node_modules))
        if current_node_path:
            paths.append(current_node_path)
        env["NODE_PATH"] = os.pathsep.join(paths)
    return env


def _run_hubstudio_search_script(
    *,
    debugging_port: int,
    container_code: str,
    brand: str,
    payload: dict[str, object],
    action: str = "search",
) -> dict[str, object]:
    if not HUBSTUDIO_SEARCH_SCRIPT.exists():
        raise RuntimeError("缺少 Hubstudio 搜索脚本")

    args = {
        "action": action,
        "debuggingPort": debugging_port,
        "containerCode": container_code,
        "brand": brand,
        "query": str(payload.get("q") or "").strip(),
        "searchTarget": str(payload.get("search_target") or payload.get("searchTarget") or "creator").strip(),
        "account": str(payload.get("account") or "").strip(),
        "accounts": list(payload.get("accounts") or []),
        "decision": str(payload.get("decision") or "").strip(),
        "sampleProduct": str(payload.get("sample_product") or payload.get("sampleProduct") or "").strip(),
        "sampleProductId": str(payload.get("sample_product_id") or payload.get("sampleProductId") or "").strip(),
        "sampleProductSku": str(payload.get("sample_product_sku") or payload.get("sampleProductSku") or "").strip(),
        "invitationName": str(payload.get("invitation_name") or payload.get("invitationName") or "").strip(),
        "confirmSend": _payload_bool(payload.get("confirm_send") or payload.get("confirmSend")),
        "limit": int(payload.get("limit") or (500 if action == "sampleRequests" else 30)),
    }
    completed = subprocess.run(
        [_node_executable(), str(HUBSTUDIO_SEARCH_SCRIPT), json.dumps(args, ensure_ascii=False)],
        cwd=str(Path(__file__).parent),
        env=_node_environment(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=HUBSTUDIO_DEFAULT_TIMEOUT,
    )
    if completed.returncode != 0:
        message = (completed.stderr or completed.stdout or "Hubstudio 搜索脚本执行失败").strip()
        raise RuntimeError(message)
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Hubstudio 搜索脚本返回了无法解析的数据") from exc


def _hubstudio_search_payload(payload: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    brand = str(payload.get("brand") or BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")

    container_code = str(payload.get("container_code") or _hubstudio_brand_container_code(brand))
    start_payload = _hubstudio_api_post(
        "/api/v1/browser/start",
        {
            "containerCode": container_code,
            "skipSystemResourceCheck": True,
            "shouldCloseTabsOnOpen": False,
        },
        timeout=30,
    )
    if not _hubstudio_success(start_payload):
        raise RuntimeError(str(start_payload.get("msg") or "Hubstudio 浏览器环境启动失败"))

    data = dict(start_payload.get("data") or {})
    debugging_port = int(data.get("debuggingPort") or 0)
    if not debugging_port:
        raise RuntimeError("Hubstudio 没有返回浏览器调试端口")

    search_result = _run_hubstudio_search_script(
        debugging_port=debugging_port,
        container_code=container_code,
        brand=brand,
        payload=payload,
    )
    try:
        _hubstudio_api_post("/api/v1/browser/foreground", {"containerCode": container_code}, timeout=10)
    except Exception:
        pass

    return {
        "ok": True,
        "brand": brand,
        "container_code": container_code,
        "debugging_port": debugging_port,
        "opened_url": search_result.get("url"),
        "creators": search_result.get("creators") or [],
        "counts_by_brand": {
            BRAND_MIR: creator_counts(brand=BRAND_MIR)["全部"],
            BRAND_OKUYOSHI: creator_counts(brand=BRAND_OKUYOSHI)["全部"],
        },
        "sample_counts_by_brand": {
            BRAND_MIR: creator_counts(brand=BRAND_MIR)[STAGE_SAMPLE_REQUEST],
            BRAND_OKUYOSHI: creator_counts(brand=BRAND_OKUYOSHI)[STAGE_SAMPLE_REQUEST],
        },
        "options": _get_options(brand),
    }


def _hubstudio_sample_requests_payload(payload: dict[str, object]) -> dict[str, object]:
    if not SAMPLE_REQUEST_SYNC_LOCK.acquire(blocking=False):
        raise RuntimeError("样品申请同步正在进行，请稍后再试")
    try:
        return _hubstudio_sample_requests_payload_unlocked(payload)
    finally:
        SAMPLE_REQUEST_SYNC_LOCK.release()


def _hubstudio_sample_requests_payload_unlocked(payload: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    brand = str(payload.get("brand") or BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")

    container_code = str(payload.get("container_code") or _hubstudio_brand_container_code(brand))
    start_payload = _hubstudio_api_post(
        "/api/v1/browser/start",
        {
            "containerCode": container_code,
            "skipSystemResourceCheck": True,
            "shouldCloseTabsOnOpen": False,
        },
        timeout=30,
    )
    if not _hubstudio_success(start_payload):
        raise RuntimeError(str(start_payload.get("msg") or "Hubstudio 浏览器环境启动失败"))

    data = dict(start_payload.get("data") or {})
    debugging_port = int(data.get("debuggingPort") or 0)
    if not debugging_port:
        raise RuntimeError("Hubstudio 没有返回浏览器调试端口")

    scrape_result = _run_hubstudio_search_script(
        debugging_port=debugging_port,
        container_code=container_code,
        brand=brand,
        payload=payload,
        action="sampleRequests",
    )
    imported = import_sample_requests(brand, list(scrape_result.get("sample_requests") or []))
    snapshot = reconcile_sample_request_snapshot(brand, list(imported.get("ids") or []))
    try:
        _hubstudio_api_post("/api/v1/browser/foreground", {"containerCode": container_code}, timeout=10)
    except Exception:
        pass

    return {
        "ok": True,
        "brand": brand,
        "container_code": container_code,
        "debugging_port": debugging_port,
        "opened_url": scrape_result.get("url"),
        "sample_requests": scrape_result.get("sample_requests") or [],
        "imported": imported,
        "snapshot": snapshot,
        "counts_by_brand": {
            BRAND_MIR: creator_counts(brand=BRAND_MIR)["全部"],
            BRAND_OKUYOSHI: creator_counts(brand=BRAND_OKUYOSHI)["全部"],
        },
        "sample_counts_by_brand": {
            BRAND_MIR: creator_counts(brand=BRAND_MIR)[STAGE_SAMPLE_REQUEST],
            BRAND_OKUYOSHI: creator_counts(brand=BRAND_OKUYOSHI)[STAGE_SAMPLE_REQUEST],
        },
        "options": _get_options(brand),
    }


def _hubstudio_sample_decision_payload(
    creator: dict[str, object],
    decision: str,
) -> dict[str, object]:
    if decision != "approve":
        return {"skipped": True}

    brand = str(creator.get("brand") or BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")

    account = str(creator.get("account") or "").strip()
    sample_product = str(creator.get("sample_product") or "").strip()
    sample_product_id = str(creator.get("sample_product_id") or "").strip()
    sample_product_sku = str(creator.get("sample_product_sku") or "").strip()
    if not account:
        raise RuntimeError("缺少达人账号，无法同步点击 TikTok 样品同意")
    if not (sample_product_id or sample_product_sku or sample_product):
        raise RuntimeError("缺少产品 ID / SKU / 产品名，无法安全定位 TikTok 样品申请")

    if not SAMPLE_REQUEST_SYNC_LOCK.acquire(blocking=False):
        raise RuntimeError("样品申请同步正在进行，请稍后再试")
    try:
        return _hubstudio_sample_decision_payload_unlocked(
            {
                "brand": brand,
                "decision": decision,
                "account": account,
                "sample_product": sample_product,
                "sample_product_id": sample_product_id,
                "sample_product_sku": sample_product_sku,
            }
        )
    finally:
        SAMPLE_REQUEST_SYNC_LOCK.release()


def _hubstudio_sample_decision_payload_unlocked(payload: dict[str, object]) -> dict[str, object]:
    brand = str(payload.get("brand") or BRAND_MIR).upper()
    container_code = str(payload.get("container_code") or _hubstudio_brand_container_code(brand))
    start_payload = _hubstudio_api_post(
        "/api/v1/browser/start",
        {
            "containerCode": container_code,
            "skipSystemResourceCheck": True,
            "shouldCloseTabsOnOpen": False,
        },
        timeout=30,
    )
    if not _hubstudio_success(start_payload):
        raise RuntimeError(str(start_payload.get("msg") or "Hubstudio 浏览器环境启动失败"))

    data = dict(start_payload.get("data") or {})
    debugging_port = int(data.get("debuggingPort") or 0)
    if not debugging_port:
        raise RuntimeError("Hubstudio 没有返回浏览器调试端口")

    result = _run_hubstudio_search_script(
        debugging_port=debugging_port,
        container_code=container_code,
        brand=brand,
        payload=payload,
        action="sampleDecision",
    )
    try:
        _hubstudio_api_post("/api/v1/browser/foreground", {"containerCode": container_code}, timeout=10)
    except Exception:
        pass

    return {
        "ok": True,
        "brand": brand,
        "container_code": container_code,
        "debugging_port": debugging_port,
        "opened_url": result.get("url"),
        "message": result.get("message") or "已同步 TikTok 样品申请同意",
        "already_approved": bool(result.get("already_approved")),
        "confirmed": bool(result.get("confirmed")),
    }


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _sample_request_auto_sync_brands() -> list[str]:
    configured = os.environ.get("SAMPLE_REQUEST_AUTO_SYNC_BRANDS", "").strip()
    if not configured:
        return list(VALID_BRANDS)

    brands: list[str] = []
    for token in configured.split(","):
        brand = token.strip().upper()
        if brand in VALID_BRANDS and brand not in brands:
            brands.append(brand)
    return brands


def _sample_request_auto_sync_status_payload() -> dict[str, object]:
    with SAMPLE_REQUEST_AUTO_SYNC_LOCK:
        status = dict(SAMPLE_REQUEST_AUTO_SYNC_STATUS)
    status["brands"] = _sample_request_auto_sync_brands()
    return {"auto_sync": status}


def _run_sample_request_auto_sync_once() -> None:
    brands = _sample_request_auto_sync_brands()
    started_at = _now_iso()
    started_monotonic = time.monotonic()
    results: dict[str, object] = {}
    errors: dict[str, str] = {}

    with SAMPLE_REQUEST_AUTO_SYNC_LOCK:
        SAMPLE_REQUEST_AUTO_SYNC_STATUS.update(
            {
                "running": True,
                "last_started_at": started_at,
                "last_finished_at": None,
                "last_error": None,
            }
        )

    if not brands:
        errors["brands"] = "No valid brands configured for sample request auto sync"

    for brand in brands:
        if SAMPLE_REQUEST_AUTO_SYNC_STOP.is_set():
            break
        try:
            payload = _hubstudio_sample_requests_payload({"brand": brand, "limit": 500, "_auto_sync": True})
            imported = dict(payload.get("imported") or {})
            sample_requests = list(payload.get("sample_requests") or [])
            results[brand] = {
                "created": imported.get("created", 0),
                "updated": imported.get("updated", 0),
                "skipped": imported.get("skipped", 0),
                "stale_hidden": dict(payload.get("snapshot") or {}).get("stale_hidden", 0),
                "total": len(sample_requests),
            }
            _safe_print(f"[sample-request-auto-sync] {brand} imported {results[brand]}")
        except Exception as exc:
            errors[brand] = str(exc)
            _safe_print(f"[sample-request-auto-sync] {brand} failed: {exc}")

    finished_at = _now_iso()
    duration_seconds = round(time.monotonic() - started_monotonic, 2)
    error_text = "; ".join(f"{brand}: {message}" for brand, message in errors.items()) or None
    with SAMPLE_REQUEST_AUTO_SYNC_LOCK:
        SAMPLE_REQUEST_AUTO_SYNC_STATUS.update(
            {
                "running": False,
                "last_finished_at": finished_at,
                "last_error": error_text,
                "last_results": results,
                "duration_seconds": duration_seconds,
            }
        )


def _sample_request_auto_sync_loop() -> None:
    if SAMPLE_REQUEST_AUTO_SYNC_STOP.wait(SAMPLE_REQUEST_AUTO_SYNC_INITIAL_DELAY_SECONDS):
        return

    while not SAMPLE_REQUEST_AUTO_SYNC_STOP.is_set():
        _run_sample_request_auto_sync_once()
        if SAMPLE_REQUEST_AUTO_SYNC_STOP.wait(SAMPLE_REQUEST_AUTO_SYNC_INTERVAL_SECONDS):
            return


def _start_sample_request_auto_sync() -> None:
    if not SAMPLE_REQUEST_AUTO_SYNC_ENABLED:
        return

    global SAMPLE_REQUEST_AUTO_SYNC_THREAD
    with SAMPLE_REQUEST_AUTO_SYNC_LOCK:
        if SAMPLE_REQUEST_AUTO_SYNC_THREAD is not None and SAMPLE_REQUEST_AUTO_SYNC_THREAD.is_alive():
            return
        SAMPLE_REQUEST_AUTO_SYNC_STOP.clear()
        SAMPLE_REQUEST_AUTO_SYNC_THREAD = threading.Thread(
            target=_sample_request_auto_sync_loop,
            name="sample-request-auto-sync",
            daemon=True,
        )
        SAMPLE_REQUEST_AUTO_SYNC_THREAD.start()
        _safe_print(
            "[sample-request-auto-sync] started; "
            f"interval={SAMPLE_REQUEST_AUTO_SYNC_INTERVAL_SECONDS}s; "
            f"brands={','.join(_sample_request_auto_sync_brands())}"
        )


def _stop_sample_request_auto_sync() -> None:
    global SAMPLE_REQUEST_AUTO_SYNC_THREAD
    with SAMPLE_REQUEST_AUTO_SYNC_LOCK:
        thread = SAMPLE_REQUEST_AUTO_SYNC_THREAD
        if thread is None:
            return
        SAMPLE_REQUEST_AUTO_SYNC_STOP.set()

    if thread.is_alive():
        thread.join(timeout=5)

    with SAMPLE_REQUEST_AUTO_SYNC_LOCK:
        if SAMPLE_REQUEST_AUTO_SYNC_THREAD is thread:
            SAMPLE_REQUEST_AUTO_SYNC_THREAD = None


def _hubstudio_invite_payload(payload: dict[str, object]) -> dict[str, object]:
    brand = str(payload.get("brand") or BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")
    account = str(payload.get("account") or "").strip()
    if not account:
        raise ValueError("缺少达人账号")

    container_code = str(payload.get("container_code") or _hubstudio_brand_container_code(brand))
    start_payload = _hubstudio_api_post(
        "/api/v1/browser/start",
        {
            "containerCode": container_code,
            "skipSystemResourceCheck": True,
            "shouldCloseTabsOnOpen": False,
        },
        timeout=30,
    )
    if not _hubstudio_success(start_payload):
        raise RuntimeError(str(start_payload.get("msg") or "Hubstudio 浏览器环境启动失败"))

    data = dict(start_payload.get("data") or {})
    debugging_port = int(data.get("debuggingPort") or 0)
    if not debugging_port:
        raise RuntimeError("Hubstudio 没有返回浏览器调试端口")

    result = _run_hubstudio_search_script(
        debugging_port=debugging_port,
        container_code=container_code,
        brand=brand,
        payload=payload,
        action="invite",
    )
    _hubstudio_api_post("/api/v1/browser/foreground", {"containerCode": container_code}, timeout=10)
    return {
        "ok": True,
        "container_code": container_code,
        "account": account,
        "opened_url": result.get("url"),
        "message": result.get("message") or "已打开 Hubstudio 邀请窗口，请在弹窗中选择商品并确认发送",
    }


def _hubstudio_batch_invite_payload(payload: dict[str, object]) -> dict[str, object]:
    brand = str(payload.get("brand") or BRAND_MIR).upper()
    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")

    accounts = [
        str(account).strip()
        for account in (payload.get("accounts") or [])
        if str(account).strip()
    ]
    if not accounts:
        raise ValueError("请先选择要批量邀请的达人")
    if len(accounts) > 50:
        raise ValueError("TikTok Shop 每次最多选择 50 位达人")

    container_code = str(payload.get("container_code") or _hubstudio_brand_container_code(brand))
    start_payload = _hubstudio_api_post(
        "/api/v1/browser/start",
        {
            "containerCode": container_code,
            "skipSystemResourceCheck": True,
            "shouldCloseTabsOnOpen": False,
        },
        timeout=30,
    )
    if not _hubstudio_success(start_payload):
        raise RuntimeError(str(start_payload.get("msg") or "Hubstudio 浏览器环境启动失败"))

    data = dict(start_payload.get("data") or {})
    debugging_port = int(data.get("debuggingPort") or 0)
    if not debugging_port:
        raise RuntimeError("Hubstudio 没有返回浏览器调试端口")

    result = _run_hubstudio_search_script(
        debugging_port=debugging_port,
        container_code=container_code,
        brand=brand,
        payload={**payload, "accounts": accounts},
        action="batchInvite",
    )
    _hubstudio_api_post("/api/v1/browser/foreground", {"containerCode": container_code}, timeout=10)
    return {
        "ok": True,
        "container_code": container_code,
        "selected_count": result.get("selected_count", len(accounts)),
        "missing_accounts": result.get("missing_accounts") or [],
        "invitation_name": result.get("invitation_name") or "",
        "sent": bool(result.get("sent")),
        "opened_url": result.get("url"),
        "message": result.get("message")
        or f"已打开 {len(accounts)} 个达人的批量邀请窗口，请选择商品并确认发送",
    }


def _hubstudio_foreground_payload(payload: dict[str, object]) -> dict[str, object]:
    container_code = str(payload.get("container_code") or payload.get("containerCode") or "")
    if not container_code:
        raise ValueError("缺少 Hubstudio 环境编号")
    result = _hubstudio_api_post("/api/v1/browser/foreground", {"containerCode": container_code}, timeout=10)
    if not _hubstudio_success(result):
        raise RuntimeError(str(result.get("msg") or "Hubstudio 窗口切换失败"))
    return {"ok": True}


def _clean_creator_payload(
    payload: dict[str, object],
    *,
    keep_empty: bool = False,
) -> dict[str, object]:
    allowed = {
        "brand",
        "stage",
        "name",
        "platform",
        "account",
        "profile_url",
        "contact_method",
        "contact_value",
        "category",
        "country_or_region",
        "custom_group",
        "is_hidden",
        "followers",
        "star_rating",
        "gmv_range",
        "expected_publish_rate",
        "avg_video_views",
        "sample_status",
        "cooperation_type",
        "sample_product",
        "connected_at",
        "sample_product_id",
        "sample_product_sku",
        "sample_commission",
        "sample_valid_remaining",
        "cooperation_stage",
        "platform_status",
        "progress_synced_at",
        "progress_alert",
        "follow_up_status",
        "next_follow_up_at",
        "last_follow_up_at",
        "follow_up_priority",
        "order_notes",
        "notes",
    }
    cleaned = {
        key: value
        for key, value in payload.items()
        if key in allowed and value is not None and (keep_empty or value != "")
    }
    for numeric_field in ("followers", "avg_video_views", "star_rating", "is_hidden"):
        if numeric_field in cleaned:
            cleaned[numeric_field] = None if cleaned[numeric_field] == "" else int(cleaned[numeric_field])
    if "is_hidden" in cleaned:
        cleaned["is_hidden"] = 1 if int(cleaned["is_hidden"] or 0) else 0
    return cleaned


def _get_options(brand: str) -> dict[str, list[str]]:
    with closing(connect()) as conn, conn:
        platforms = [
            row["platform"]
            for row in conn.execute(
                """
                SELECT DISTINCT platform
                FROM creators
                WHERE brand = ? AND platform IS NOT NULL AND platform != ''
                ORDER BY platform
                """,
                (brand,),
            )
        ]
        custom_groups = [
            row["name"]
            for row in conn.execute(
                """
                SELECT name
                FROM custom_groups
                WHERE brand = ?
                ORDER BY name
                """,
                (brand,),
            )
        ]
        creator_groups = [
            row["custom_group"]
            for row in conn.execute(
                """
                SELECT DISTINCT custom_group
                FROM creators
                WHERE brand = ? AND custom_group IS NOT NULL AND custom_group != ''
                ORDER BY custom_group
                """,
                (brand,),
            )
        ]
        custom_groups = sorted({*custom_groups, *creator_groups}, key=str.lower)
    return {"platforms": platforms, "custom_groups": custom_groups}


def _asgi_header(scope: dict[str, object], name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            return value.decode("utf-8")
    return None


def _asgi_session_token(scope: dict[str, object]) -> str | None:
    return _session_token_from_cookie_header(_asgi_header(scope, b"cookie"))


def _asgi_current_user(scope: dict[str, object]) -> dict[str, object] | None:
    return _user_from_session_token(_asgi_session_token(scope))


async def app(scope: dict[str, object], receive: object, send: object) -> None:
    """Minimal ASGI entry used by the desktop launcher: uvicorn ui_app:app."""
    if scope["type"] == "lifespan":
        await _handle_lifespan(receive, send)
        return

    if scope["type"] != "http":
        await _asgi_json(send, {"error": "Unsupported scope"}, HTTPStatus.BAD_REQUEST)
        return

    method = str(scope.get("method", "GET")).upper()
    path = str(scope.get("path", "/"))
    query = bytes(scope.get("query_string", b"")).decode("utf-8")
    user = _asgi_current_user(scope)

    try:
        if method == "GET" and path in {"/", "/index.html"}:
            await _asgi_html(send, INDEX_HTML)
            return
        if method == "GET" and path.startswith("/assets/"):
            asset = _asset_path_from_url_path(path)
            if asset is None:
                await _asgi_json(send, {"error": "Not found"}, HTTPStatus.NOT_FOUND)
                return
            await _asgi_response(
                send,
                HTTPStatus.OK,
                asset.read_bytes(),
                ASSET_CONTENT_TYPES[asset.suffix.lower()],
            )
            return
        if method == "GET" and path == "/api/me":
            await _asgi_json(send, _me_payload(user))
            return
        if method == "POST" and path == "/api/login":
            payload = await _asgi_read_json(receive)
            logged_in_user = authenticate_user(
                str(payload.get("username", "")),
                str(payload.get("password", "")),
            )
            if logged_in_user is None:
                await _asgi_json(send, {"error": "账号或密码错误"}, HTTPStatus.UNAUTHORIZED)
                return
            token = _create_session(logged_in_user)
            await _asgi_json(
                send,
                {"user": logged_in_user, "bd_users": _bd_users_payload()},
                headers=[(b"set-cookie", _session_cookie(token).encode("utf-8"))],
            )
            return
        if method == "POST" and path == "/api/logout":
            _drop_session(_asgi_session_token(scope))
            await _asgi_json(
                send,
                {"ok": True},
                headers=[(b"set-cookie", _clear_session_cookie().encode("utf-8"))],
            )
            return

        if path.startswith("/api/") and user is None:
            await _asgi_json(send, {"error": "请先登录"}, HTTPStatus.UNAUTHORIZED)
            return

        if method == "GET" and path == "/api/ai/config":
            await _asgi_json(send, _ai_config_response_payload(user))
            return
        if method == "POST" and path == "/api/ai/config":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _save_ai_config_payload(payload, user))
            return
        if method == "POST" and path == "/api/ai/test":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _test_ai_config_payload(payload, user))
            return
        if method == "POST" and path == "/api/ai/chat":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _ai_chat_payload(payload, user))
            return
        if method == "POST" and path == "/api/ai/analyze-creators":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _analyze_creators_payload(payload, user))
            return
        if method == "GET" and path == "/api/hubstudio/sample-requests/auto-sync":
            await _asgi_json(send, _sample_request_auto_sync_status_payload())
            return
        if method == "GET" and path == "/api/follow-up/dashboard":
            await _asgi_json(send, _follow_up_dashboard_payload(query, user))
            return
        if method == "GET" and path == "/api/notifications":
            await _asgi_json(send, _notifications_payload(query, user))
            return
        if method == "GET" and path == "/api/creators":
            await _asgi_json(send, _list_creators_payload(query, user))
            return
        if method == "GET" and path == "/api/creators/import-template":
            _require_boss(user)
            await _asgi_response(
                send,
                HTTPStatus.OK,
                _connected_import_template_xlsx(),
                XLSX_CONTENT_TYPE,
                headers=[(b"content-disposition", b'attachment; filename="connected-creators-template.xlsx"')],
            )
            return
        if method == "POST" and path == "/api/creators":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _add_creator_payload(payload), HTTPStatus.CREATED)
            return
        if method == "POST" and path == "/api/custom-groups":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _add_custom_group_payload(payload, user), HTTPStatus.CREATED)
            return
        if method == "POST" and path == "/api/creators/import-connected":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _import_connected_creators_payload(payload, user))
            return
        if method == "POST" and path == "/api/hubstudio/search":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _hubstudio_search_payload(payload))
            return
        if method == "POST" and path == "/api/hubstudio/sample-requests":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _hubstudio_sample_requests_payload(payload))
            return
        if method == "POST" and path == "/api/hubstudio/invite":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _hubstudio_invite_payload(payload))
            return
        if method == "POST" and path == "/api/hubstudio/batch-invite":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _hubstudio_batch_invite_payload(payload))
            return
        if method == "POST" and path == "/api/hubstudio/foreground":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _hubstudio_foreground_payload(payload))
            return
        if method == "POST" and path == "/api/notifications/read-all":
            await _asgi_json(send, _mark_all_notifications_read_payload(user))
            return

        parts = path.strip("/").split("/")
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "notifications"]
            and parts[3] == "read"
        ):
            await _asgi_json(send, _mark_notification_read_payload(int(parts[2]), user))
            return
        if (
            method == "GET"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "detail"
        ):
            await _asgi_json(send, _creator_detail_payload(int(parts[2]), user))
            return
        if method == "PUT" and len(parts) == 3 and parts[:2] == ["api", "creators"]:
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _update_creator_payload(int(parts[2]), payload, user))
            return
        if method == "DELETE" and len(parts) == 3 and parts[:2] == ["api", "creators"]:
            await _asgi_json(send, _delete_creator_payload(int(parts[2])))
            return
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "stage"
        ):
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _update_stage_payload(int(parts[2]), payload))
            return
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "sample-decision"
        ):
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _sample_decision_payload(int(parts[2]), payload, user))
            return
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "assign-bd"
        ):
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _assign_bd_payload(int(parts[2]), payload, user))
            return
        if (
            method == "GET"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "follow-up-logs"
        ):
            await _asgi_json(send, _follow_up_logs_payload(int(parts[2]), user))
            return
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "follow-up-logs"
        ):
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _add_follow_up_log_payload(int(parts[2]), payload, user), HTTPStatus.CREATED)
            return
        if (
            method == "GET"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "order-records"
        ):
            await _asgi_json(send, _order_records_payload(int(parts[2])))
            return
        if (
            method == "GET"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "connected-products"
        ):
            await _asgi_json(send, _connected_products_payload(int(parts[2])))
            return
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "order-records"
        ):
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _add_order_record_payload(int(parts[2]), payload, user), HTTPStatus.CREATED)
            return
        if (
            method == "POST"
            and len(parts) == 4
            and parts[:2] == ["api", "creators"]
            and parts[3] == "connected-products"
        ):
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _add_connected_product_payload(int(parts[2]), payload, user), HTTPStatus.CREATED)
            return

        await _asgi_json(send, {"error": "Not found"}, HTTPStatus.NOT_FOUND)
    except PermissionError as exc:
        await _asgi_json(send, {"error": str(exc)}, HTTPStatus.FORBIDDEN)
    except Exception as exc:
        await _asgi_json(send, {"error": str(exc)}, HTTPStatus.BAD_REQUEST)


async def _handle_lifespan(receive: object, send: object) -> None:
    while True:
        message = await receive()
        if message["type"] == "lifespan.startup":
            init_creator_library()
            _start_sample_request_auto_sync()
            await send({"type": "lifespan.startup.complete"})
        elif message["type"] == "lifespan.shutdown":
            _stop_sample_request_auto_sync()
            await send({"type": "lifespan.shutdown.complete"})
            return


async def _asgi_read_json(receive: object) -> dict[str, object]:
    chunks: list[bytes] = []
    more_body = True
    while more_body:
        message = await receive()
        if message["type"] == "http.disconnect":
            break
        chunks.append(message.get("body", b""))
        more_body = bool(message.get("more_body", False))
    body = b"".join(chunks)
    return json.loads(body.decode("utf-8")) if body else {}


async def _asgi_html(send: object, html: str) -> None:
    await _asgi_response(send, HTTPStatus.OK, html.encode("utf-8"), "text/html; charset=utf-8")


async def _asgi_json(
    send: object,
    payload: dict[str, object],
    status: HTTPStatus = HTTPStatus.OK,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    await _asgi_response(send, status, body, "application/json; charset=utf-8", headers=headers)


async def _asgi_response(
    send: object,
    status: HTTPStatus,
    body: bytes,
    content_type: str,
    headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    response_headers = [
        (b"content-type", content_type.encode("utf-8")),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    response_headers.extend(headers or [])
    await send(
        {
            "type": "http.response.start",
            "status": int(status),
            "headers": response_headers,
        }
    )
    await send({"type": "http.response.body", "body": body})


def run_server(host: str = "127.0.0.1", port: int = 8000) -> None:
    init_creator_library()
    _start_sample_request_auto_sync()
    server = ThreadingHTTPServer((host, port), CreatorUIHandler)
    _safe_print(f"达人营销管理台已启动：http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _safe_print("\n服务器已停止")
    finally:
        _stop_sample_request_auto_sync()
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="启动达人营销管理台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
