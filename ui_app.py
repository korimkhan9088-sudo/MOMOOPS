from __future__ import annotations

import argparse
import json
import secrets
from contextlib import closing
from http.cookies import SimpleCookie
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from creator_library import (
    BRAND_MIR,
    BRAND_OKUYOSHI,
    ROLE_BOSS,
    ROLE_EMPLOYEE,
    SAMPLE_STATUS_APPROVED,
    SAMPLE_STATUS_REJECTED,
    STAGE_CONNECTED,
    STAGE_FOLLOWING_UP,
    STAGE_SAMPLE_REQUEST,
    VALID_BRANDS,
    VALID_STAGES,
    add_creator,
    assign_creator_to_bd,
    authenticate_user,
    connect,
    creator_counts,
    delete_creator,
    get_user,
    init_creator_library,
    list_creators,
    list_users,
    update_creator,
    update_sample_decision,
    update_stage,
)


SESSION_COOKIE_NAME = "creatorops_session"
SESSION_MAX_AGE = 60 * 60 * 12
SESSIONS: dict[str, int] = {}
ASSET_DIR = Path(__file__).with_name("assets")
ASSET_CONTENT_TYPES = {
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".webp": "image/webp",
}


def _create_session(user: dict[str, object]) -> str:
    token = secrets.token_urlsafe(32)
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
        return None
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
      grid-template-columns: minmax(320px, 420px) minmax(180px, 280px);
      gap: 14px;
      padding: 0 24px 22px;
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
      min-width: 920px;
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

    .table-wrap {
      padding: 0 20px 18px;
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      min-width: 980px;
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
    .stage-badge {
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

      .login-card {
        justify-self: stretch;
      }

      .sidebar {
        display: none;
      }

      .filter-grid,
      .metrics {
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
        <div class="brand-dot">C</div>
        <div>
          <div class="brand-name">CreatorOps</div>
          <div class="muted">达人营销管理</div>
        </div>
      </div>
      <nav class="nav">
        <button class="nav-item active" data-nav-target="search" type="button">达人搜索</button>
        <button class="nav-item" data-nav-target="all" type="button">达人管理</button>
        <button class="nav-item" data-nav-target="sample" type="button">样品申请</button>
        <button class="nav-item" data-nav-target="overview" type="button">数据概览</button>
      </nav>
    </aside>

    <main class="main">
      <header class="topbar">
        <h1 class="page-title" id="pageTitle">达人搜索</h1>
        <div class="topbar-meta">
          <span id="currentUserMeta">未登录</span>
          <button class="btn" id="logoutButton" type="button">退出</button>
        </div>
      </header>

      <section class="workspace">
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
              <input id="searchInput" name="q" placeholder="达人ID / 昵称 / 账号 / 联系方式">
            </div>
            <div class="field">
              <label for="platformFilter">平台</label>
              <select id="platformFilter" name="platform">
                <option value="">全部平台</option>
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
            <div class="toolbar-actions">
              <button class="btn soft" id="batchFollow" type="button">批量设为跟进中</button>
              <button class="btn soft" id="batchConnected" type="button">批量设为已建联</button>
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
                  <th>建联信息</th>
                  <th>联系方式</th>
                  <th>阶段</th>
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

        <section class="workspace-view active" id="searchView">
          <div class="brand-tabs">
            <button class="brand-tab active" data-search-brand-tab="MIR" type="button">
              <div>
                <strong>MIR</strong>
                <span>当前业务线</span>
              </div>
              <b id="searchMirCount">0</b>
            </button>
            <button class="brand-tab" data-search-brand-tab="OKUYOSHI" type="button">
              <div>
                <strong>OKUYOSHI</strong>
                <span>当前业务线</span>
              </div>
              <b id="searchOkuyoshiCount">0</b>
            </button>
          </div>
          <input id="searchBrand" name="brand" type="hidden" value="MIR">

          <div class="search-heading">
            <div>
              <h2>达人搜索</h2>
              <p>搜索达人库，查看卡片，生成邀约文案，并记录邀请进展。</p>
            </div>
            <button class="btn primary" id="openCreatorFromSearch" type="button">新增达人</button>
          </div>

          <form class="filter-panel" id="creatorSearchForm">
            <div class="filter-grid search-filter-grid">
              <div class="field">
                <label for="creatorSearchKeyword">达人搜索</label>
                <input id="creatorSearchKeyword" name="q" placeholder="昵称 / 账号 / 平台 / 联系方式 / 备注">
              </div>
              <div class="field">
                <label for="creatorSearchPlatform">平台</label>
                <select id="creatorSearchPlatform" name="platform">
                  <option value="">全部平台</option>
                </select>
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
                <label for="creatorSearchMinViews">最低平均视频播放</label>
                <input id="creatorSearchMinViews" name="min_avg_video_views" type="number" min="0" placeholder="1000">
              </div>
              <div class="field">
                <label for="creatorSearchContentType">搜索内容类型</label>
                <select id="creatorSearchContentType" name="content_type">
                  <option value="all">全部数据</option>
                  <option value="video">视频数据</option>
                  <option value="live">直播数据</option>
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
            </div>
          </div>

          <div class="creator-card-grid" id="searchCards"></div>
          <div class="empty" id="searchEmpty">暂无匹配达人。先新增达人，或调整搜索条件。</div>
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
                <select aria-label="搜索字段">
                  <option value="name">达人昵称</option>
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
            </form>
            <div class="sample-list" id="sampleRows"></div>
            <div class="empty" id="sampleEmpty">当前状态暂无样品申请</div>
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
              <option value="其他">其他</option>
            </select>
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

  <div class="toast" id="toast"></div>

  <script>
    const MANAGEMENT_STAGES = ["跟进中", "已建联"];
    const ALL_STAGES = ["跟进中", "已建联", "样品申请"];
    const SAMPLE_STAGE = "样品申请";
    const SAMPLE_STATUS_ALL = "全部";
    const SAMPLE_STATUSES = ["待审核", "已同意", "已拒绝", "待发货", "已发货", "处理中", "已完成", "已取消"];
    const state = {
      brand: "MIR",
      stage: "跟进中",
      sampleStatus: SAMPLE_STATUS_ALL,
      view: "search",
      navTarget: "search",
      currentUser: null,
      bdUsers: [],
      rows: [],
      searchRows: [],
      sampleRows: [],
      selected: new Set(),
      editingId: null,
      messageCreatorId: null,
      messageMode: "message"
    };

    const $ = (selector) => document.querySelector(selector);
    const $$ = (selector) => Array.from(document.querySelectorAll(selector));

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

    function isBoss() {
      return state.currentUser?.role === "boss";
    }

    function roleLabel(role) {
      return role === "boss" ? "BOSS端" : "员工端";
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
    }

    async function initApp() {
      const payload = await request("/api/me");
      if (!payload.authenticated) {
        showLogin();
        return;
      }
      state.currentUser = payload.user;
      state.bdUsers = payload.bd_users || [];
      applyCurrentUser();
      showApp();
      await loadSearchCreators();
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
        applyCurrentUser();
        showApp();
        showToast("登录成功");
        await loadSearchCreators();
      } catch (error) {
        $("#loginError").textContent = error.message;
      }
    }

    async function logout() {
      await request("/api/logout", { method: "POST" });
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

    function initials(row) {
      const raw = row.name || row.account || row.platform || "?";
      return Array.from(String(raw).trim())[0]?.toUpperCase() || "?";
    }

    function stageClass(stage) {
      if (stage === "已建联") return "connected";
      if (stage === "样品申请") return "sample";
      return "follow";
    }

    function updateBrandTabs(countsByBrand, sampleCountsByBrand = null) {
      const sampleCounts = sampleCountsByBrand || countsByBrand;
      $("#mirCount").textContent = countsByBrand.MIR || 0;
      $("#okuyoshiCount").textContent = countsByBrand.OKUYOSHI || 0;
      $("#searchMirCount").textContent = countsByBrand.MIR || 0;
      $("#searchOkuyoshiCount").textContent = countsByBrand.OKUYOSHI || 0;
      $("#sampleMirCount").textContent = sampleCounts.MIR || 0;
      $("#sampleOkuyoshiCount").textContent = sampleCounts.OKUYOSHI || 0;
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
      $("#managementView").classList.toggle("active", view === "management");
      $("#searchView").classList.toggle("active", view === "search");
      $("#sampleView").classList.toggle("active", view === "sample");
      $("#pageTitle").textContent = {
        search: "达人搜索",
        sample: "样品申请",
        management: "达人营销管理台"
      }[view] || "达人营销管理台";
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

    function updateSearchPlatformOptions(options) {
      const select = $("#creatorSearchPlatform");
      const selected = select.value;
      const platforms = options.platforms || [];
      select.innerHTML = '<option value="">全部平台</option>' + platforms
        .map((platform) => `<option value="${escapeAttr(platform)}">${escapeHtml(platform)}</option>`)
        .join("");
      if (platforms.includes(selected)) {
        select.value = selected;
      }
    }

    function renderRows() {
      const tbody = $("#creatorRows");
      $("#resultCount").textContent = `共 ${state.rows.length} 条`;
      $("#selectedCount").textContent = `已选 ${state.selected.size} 条`;
      $("#selectAll").checked = state.rows.length > 0 && state.rows.every((row) => state.selected.has(row.id));
      $("#contentPanel").classList.toggle("is-empty", state.rows.length === 0);

      tbody.innerHTML = state.rows.map((row) => {
        const profileLink = row.profile_url
          ? `<a href="${escapeAttr(row.profile_url)}" target="_blank" rel="noreferrer">打开主页</a>`
          : '<span class="muted">未填写</span>';
        const stageActions = ALL_STAGES
          .filter((stage) => stage !== row.stage)
          .map((stage) => `<button class="text-btn stage-action" data-id="${row.id}" data-stage="${stage}" type="button">设为${stage}</button>`)
          .join("");
        const actions = `
          <button class="text-btn edit-action" data-id="${row.id}" type="button">编辑</button>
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
                <div class="avatar">${escapeHtml(initials(row))}</div>
                <div>
                  <div class="creator-name">${escapeHtml(row.name || "未命名达人")}</div>
                  <div class="muted">ID ${row.id} · ${escapeHtml(row.account || "未填写账号")}</div>
                  <div class="mini-tags">
                    <span class="mini-tag">${escapeHtml(row.platform || "未填平台")}</span>
                    <span class="mini-tag">粉丝 ${escapeHtml(formatFollowers(row.followers))}</span>
                    <span class="mini-tag">${profileLink}</span>
                  </div>
                </div>
              </div>
            </td>
            <td><span class="type-tag">${escapeHtml(row.category || "未分类")}</span></td>
            <td>
              <div>所属国家：${escapeHtml(row.country_or_region || "--")}</div>
              <div class="muted">业务标签：${escapeHtml(row.brand || state.brand)}</div>
            </td>
            <td>
              <div>${escapeHtml(row.contact_method || "--")}</div>
              <div class="muted">${escapeHtml(row.contact_value || "未填写")}</div>
            </td>
            <td><span class="stage-badge ${stageClass(row.stage)}">${escapeHtml(row.stage)}</span></td>
            <td><span class="muted">${escapeHtml(row.updated_at || "--")}</span></td>
            <td><div class="action-stack">${actions}</div></td>
          </tr>
        `;
      }).join("");
    }

    function findCreatorById(id) {
      return [...state.searchRows, ...state.rows, ...state.sampleRows].find((row) => row.id === id);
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

    function renderSearchCards() {
      const cards = $("#searchCards");
      $("#searchResultCount").textContent = `共 ${state.searchRows.length} 张卡片`;
      $("#searchEmpty").style.display = state.searchRows.length ? "none" : "block";

      cards.innerHTML = state.searchRows.map((row) => {
        const profileAction = row.profile_url
          ? `<a class="btn" href="${escapeAttr(row.profile_url)}" target="_blank" rel="noreferrer">打开主页</a>`
          : "";
        return `
          <article class="creator-card" data-id="${row.id}">
            <div class="creator-card-head">
              <div class="avatar">${escapeHtml(initials(row))}</div>
              <div class="creator-card-title">
                <h3>${escapeHtml(row.name || "未命名达人")}</h3>
                <div class="muted">ID ${row.id} · ${escapeHtml(row.account || "未填写账号")}</div>
              </div>
              <span class="stage-badge ${stageClass(row.stage)}">${escapeHtml(row.stage)}</span>
            </div>
            <div class="creator-card-meta">
              <div>平台：${escapeHtml(row.platform || "--")}</div>
              <div>类型：${escapeHtml(row.category || "--")}</div>
              <div>地区：${escapeHtml(row.country_or_region || "--")}</div>
              <div>粉丝：${escapeHtml(formatFollowers(row.followers))}</div>
              <div>GMV：${escapeHtml(row.gmv_range || "--")}</div>
              <div>平均视频播放：${escapeHtml(formatMetric(row.avg_video_views))}</div>
              <div>联系方式：${escapeHtml(row.contact_method || "--")} ${escapeHtml(row.contact_value || "")}</div>
            </div>
            <div class="creator-card-notes">${escapeHtml(row.notes || "暂无备注")}</div>
            <div class="creator-card-actions">
              ${profileAction}
              <button class="btn soft invite-action" data-id="${row.id}" type="button">邀请</button>
              <button class="btn primary message-action" data-id="${row.id}" type="button">发送信息</button>
            </div>
          </article>
        `;
      }).join("");
    }

    function gmvGroupMatches(row, selectedGroup) {
      if (!selectedGroup) return true;
      return normalizeText(row.gmv_range).includes(normalizeText(selectedGroup));
    }

    function creatorMatchesSearchFilters(row) {
      const category = normalizeText($("#creatorSearchCategory").value);
      const minFollowers = normalizeMetric($("#creatorSearchMinFollowers").value);
      const maxFollowers = normalizeMetric($("#creatorSearchMaxFollowers").value);
      const gmvGroup = $("#creatorSearchGmv").value;
      const minViews = normalizeMetric($("#creatorSearchMinViews").value);
      const contentType = $("#creatorSearchContentType").value;
      const rowCategory = normalizeText(row.category);
      const followers = normalizeMetric(row.followers);
      const avgVideoViews = normalizeMetric(row.avg_video_views);

      if (category && !rowCategory.includes(category)) return false;
      if (minFollowers && followers < minFollowers) return false;
      if (maxFollowers && followers > maxFollowers) return false;
      if (!gmvGroupMatches(row, gmvGroup)) return false;
      if (minViews && avgVideoViews < minViews) return false;
      if (contentType === "video" && !avgVideoViews) return false;
      if (contentType === "live") return false;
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

    function renderBdOptions(selectedId) {
      const normalizedSelectedId = Number(selectedId || 0);
      const options = ['<option value="">选择BD</option>'];
      state.bdUsers.forEach((user) => {
        const selected = Number(user.id) === normalizedSelectedId ? "selected" : "";
        options.push(`<option value="${user.id}" ${selected}>${escapeHtml(user.display_name || user.username)}</option>`);
      });
      return options.join("");
    }

    function renderSampleStatusOptions(row) {
      const current = sampleStatusFor(row);
      const restrictedStatuses = isBoss()
        ? SAMPLE_STATUSES
        : SAMPLE_STATUSES.filter((status) => !["已同意", "已拒绝"].includes(status));
      const statuses = restrictedStatuses.includes(current)
        ? restrictedStatuses
        : [current, ...restrictedStatuses];
      return statuses
        .map((status) => `<option value="${status}" ${current === status ? "selected" : ""}>${status}</option>`)
        .join("");
    }

    function renderSampleActions(row) {
      const actions = [`<button class="text-btn edit-action" data-id="${row.id}" type="button">编辑</button>`];
      if (!isBoss()) return actions.join("");

      const status = sampleStatusFor(row);
      if (status === "待审核") {
        actions.push(`
          <div class="action-row">
            <button class="text-btn approve-action" data-id="${row.id}" type="button">同意</button>
            <button class="text-btn danger reject-action" data-id="${row.id}" type="button">拒绝</button>
          </div>
        `);
      }
      if (status === "已同意" && row.cooperation_type === "公开合作") {
        actions.push(`
          <div class="bd-assignment">
            <select class="bd-assign-select" data-id="${row.id}" aria-label="分配BD">
              ${renderBdOptions(row.assigned_bd_user_id)}
            </select>
            <button class="text-btn assign-bd-action" data-id="${row.id}" type="button">分配BD</button>
          </div>
        `);
      }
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
              <th>账号 / 平台</th>
              <th>业务线</th>
              <th>合作 / BD</th>
              <th>样品状态</th>
              <th>联系信息</th>
              <th>更新时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            ${rows.map((row) => `
              <tr>
                <td>
                  <div class="creator-cell">
                    <div class="avatar">${escapeHtml(initials(row))}</div>
                    <div>
                      <div class="creator-name">${escapeHtml(row.name || "未命名达人")}</div>
                      <div class="muted">粉丝 ${escapeHtml(formatFollowers(row.followers))} · GMV ${escapeHtml(row.gmv_range || "--")}</div>
                    </div>
                  </div>
                </td>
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
                  <select class="sample-status-select" data-id="${row.id}" aria-label="样品状态">
                    ${renderSampleStatusOptions(row)}
                  </select>
                </td>
                <td>
                  <div>${escapeHtml(row.contact_method || "--")}</div>
                  <div class="muted">${escapeHtml(row.contact_value || "未填写")}</div>
                </td>
                <td><span class="muted">${escapeHtml(row.updated_at || "--")}</span></td>
                <td><div class="action-stack">${renderSampleActions(row)}</div></td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }

    async function loadSearchCreators() {
      state.brand = $("#searchBrand").value;
      const params = new URLSearchParams({
        brand: state.brand,
        stage: "all",
        q: $("#creatorSearchKeyword").value.trim(),
        platform: $("#creatorSearchPlatform").value,
        country: $("#creatorSearchCountry").value.trim()
      });
      const payload = await request(`/api/creators?${params}`);
      state.searchRows = payload.creators.filter(creatorMatchesSearchFilters);
      updateBrandTabs(payload.counts_by_brand);
      updateSearchPlatformOptions(payload.options);
      renderSearchCards();
    }

    async function loadSampleRequests() {
      const params = new URLSearchParams({
        brand: state.brand,
        stage: SAMPLE_STAGE
      });
      const payload = await request(`/api/creators?${params}`);
      const nameFilter = normalizeText($("#sampleSearchInput").value);
      const allRows = payload.creators.filter((row) => {
        if (!nameFilter) return true;
        return normalizeText(row.name).includes(nameFilter);
      });
      const counts = countSampleStatuses(allRows);
      state.sampleRows = allRows.filter((row) => {
        return state.sampleStatus === SAMPLE_STATUS_ALL || sampleStatusFor(row) === state.sampleStatus;
      });
      updateBrandTabs(payload.counts_by_brand, payload.sample_counts_by_brand);
      renderSampleStatusTabs(counts);
      renderSampleRows();
    }

    async function loadCreators() {
      const params = new URLSearchParams({
        brand: state.brand,
        stage: state.stage,
        q: $("#searchInput").value.trim(),
        platform: $("#platformFilter").value,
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
      renderRows();
    }

    function setBrand(brand) {
      setView("management");
      state.brand = brand;
      state.stage = "跟进中";
      state.navTarget = null;
      $("#searchInput").value = "";
      $("#platformFilter").value = "";
      $("#countryFilter").value = "";
      loadCreators().catch((error) => showToast(error.message, true));
    }

    function setSearchBrand(brand) {
      state.brand = brand;
      $("#searchBrand").value = brand;
      loadSearchCreators().catch((error) => showToast(error.message, true));
    }

    function setSampleBrand(brand) {
      state.brand = brand;
      loadSampleRequests().catch((error) => showToast(error.message, true));
    }

    function setStage(stage) {
      setView("management");
      state.stage = stage;
      state.navTarget = null;
      loadCreators().catch((error) => showToast(error.message, true));
    }

    function setSidebarTarget(target) {
      state.navTarget = target;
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
      setView("management");
      state.stage = "跟进中";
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
        "name",
        "account",
        "platform",
        "country_or_region",
        "contact_method",
        "contact_value",
        "category",
        "followers",
        "gmv_range",
        "avg_video_views",
        "sample_status",
        "cooperation_type",
        "profile_url",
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
      ["followers", "avg_video_views"].forEach((field) => {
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
      if (state.view === "search") {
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
      if (state.view === "sample") {
        await loadSampleRequests();
      } else {
        await loadCreators();
      }
    }

    async function decideSampleRequest(id, decision) {
      await request(`/api/creators/${id}/sample-decision`, {
        method: "POST",
        body: JSON.stringify({ decision })
      });
      showToast(decision === "approve" ? "样品申请已同意" : "样品申请已拒绝");
      await loadSampleRequests();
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
      if (state.view === "search") {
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

    $$("[data-brand-tab]").forEach((tab) => {
      tab.addEventListener("click", () => setBrand(tab.dataset.brandTab));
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

    $("#filterForm").addEventListener("submit", (event) => {
      event.preventDefault();
      loadCreators().catch((error) => showToast(error.message, true));
    });

    $("#resetFilters").addEventListener("click", () => {
      $("#searchInput").value = "";
      $("#platformFilter").value = "";
      $("#countryFilter").value = "";
      loadCreators().catch((error) => showToast(error.message, true));
    });

    $("#creatorSearchForm").addEventListener("submit", (event) => {
      event.preventDefault();
      loadSearchCreators().catch((error) => showToast(error.message, true));
    });

    $("#resetCreatorSearch").addEventListener("click", () => {
      $("#creatorSearchKeyword").value = "";
      $("#creatorSearchPlatform").value = "";
      $("#creatorSearchCategory").value = "";
      $("#creatorSearchMinFollowers").value = "";
      $("#creatorSearchMaxFollowers").value = "";
      $("#creatorSearchGmv").value = "";
      $("#creatorSearchMinViews").value = "";
      $("#creatorSearchContentType").value = "all";
      $("#creatorSearchCountry").value = "";
      loadSearchCreators().catch((error) => showToast(error.message, true));
    });

    $("#searchBrand").addEventListener("change", (event) => {
      state.brand = event.target.value;
      loadSearchCreators().catch((error) => showToast(error.message, true));
    });

    $("#sampleStatusTabs").addEventListener("click", (event) => {
      const tab = event.target.closest("[data-sample-status]");
      if (!tab) return;
      state.sampleStatus = tab.dataset.sampleStatus;
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#sampleFilterForm").addEventListener("submit", (event) => {
      event.preventDefault();
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#sampleStatusSelect").addEventListener("change", (event) => {
      state.sampleStatus = event.target.value;
      loadSampleRequests().catch((error) => showToast(error.message, true));
    });

    $("#openCreatorModal").addEventListener("click", openModal);
    $("#openCreatorFromSearch").addEventListener("click", () => openModal());
    $("#closeCreatorModal").addEventListener("click", closeModal);
    $("#cancelCreator").addEventListener("click", closeModal);
    $("#creatorModal").addEventListener("click", (event) => {
      if (event.target.id === "creatorModal") closeModal();
    });
    $("#creatorForm").addEventListener("submit", (event) => {
      saveCreator(event).catch((error) => showToast(error.message, true));
    });

    $("#creatorRows").addEventListener("click", (event) => {
      const editAction = event.target.closest(".edit-action");
      if (editAction) {
        const id = Number(editAction.dataset.id);
        const row = state.rows.find((item) => item.id === id);
        if (row) openModal(row);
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

    $("#sampleRows").addEventListener("click", (event) => {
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
      }
    });

    $("#sampleRows").addEventListener("change", (event) => {
      const select = event.target.closest(".sample-status-select");
      if (!select) return;
      request(`/api/creators/${Number(select.dataset.id)}`, {
        method: "PUT",
        body: JSON.stringify({ sample_status: select.value })
      })
        .then(() => {
          showToast("样品状态已更新");
          return loadSampleRequests();
        })
        .catch((error) => showToast(error.message, true));
    });

    $("#closeMessageModal").addEventListener("click", closeMessageModal);
    $("#cancelMessage").addEventListener("click", closeMessageModal);
    $("#messageModal").addEventListener("click", (event) => {
      if (event.target.id === "messageModal") closeMessageModal();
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
        if parsed.path == "/api/creators":
            if self._require_user() is None:
                return
            self._handle_list_creators(parsed.query)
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

        parts = parsed.path.strip("/").split("/")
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
        print(f"{self.address_string()} - {format % args}")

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
            self._send_json(_list_creators_payload(query))
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _handle_add_creator(self) -> None:
        try:
            self._send_json(_add_creator_payload(self._read_json()), HTTPStatus.CREATED)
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
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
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


def _list_creators_payload(query: str) -> dict[str, object]:
    init_creator_library()
    params = parse_qs(query)
    brand = _single(params, "brand", BRAND_MIR)
    stage = _single(params, "stage", "all")
    search = _single(params, "q", "").strip() or None
    platform = _single(params, "platform", "").strip()
    country = _single(params, "country", "").strip().lower()

    if brand not in VALID_BRANDS:
        raise ValueError("brand must be MIR or OKUYOSHI")

    stage_filter = None if stage == "all" else stage
    creators = list_creators(brand=brand, stage=stage_filter, search=search)
    if platform:
        creators = [row for row in creators if row.get("platform") == platform]
    if country:
        creators = [
            row for row in creators
            if country in str(row.get("country_or_region") or "").lower()
        ]

    return {
        "creators": creators,
        "counts": creator_counts(brand=brand),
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


def _add_creator_payload(payload: dict[str, object]) -> dict[str, object]:
    init_creator_library()
    cleaned = _clean_creator_payload(payload)
    creator_id = add_creator(**cleaned)
    return {"id": creator_id}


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


def _sample_decision_payload(
    creator_id: int,
    payload: dict[str, object],
    user: dict[str, object],
) -> dict[str, object]:
    init_creator_library()
    _require_boss(user)
    decision = str(payload.get("decision", ""))
    update_sample_decision(creator_id, decision, int(user["id"]))
    return {"ok": True}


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
        "followers",
        "gmv_range",
        "avg_video_views",
        "sample_status",
        "cooperation_type",
        "notes",
    }
    cleaned = {
        key: value
        for key, value in payload.items()
        if key in allowed and value is not None and (keep_empty or value != "")
    }
    for numeric_field in ("followers", "avg_video_views"):
        if numeric_field in cleaned:
            cleaned[numeric_field] = None if cleaned[numeric_field] == "" else int(cleaned[numeric_field])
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
    return {"platforms": platforms}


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

        if method == "GET" and path == "/api/creators":
            await _asgi_json(send, _list_creators_payload(query))
            return
        if method == "POST" and path == "/api/creators":
            payload = await _asgi_read_json(receive)
            await _asgi_json(send, _add_creator_payload(payload), HTTPStatus.CREATED)
            return

        parts = path.strip("/").split("/")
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
            await send({"type": "lifespan.startup.complete"})
        elif message["type"] == "lifespan.shutdown":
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
    server = ThreadingHTTPServer((host, port), CreatorUIHandler)
    print(f"达人营销管理台已启动：http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n服务器已停止")
    finally:
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="启动达人营销管理台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    run_server(host=args.host, port=args.port)


if __name__ == "__main__":
    main()
