#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
netcounter — Multi-vendor network device counter, configuration, and log
collector with automated reporting.

Connects to network devices via Telnet or SSH to collect port counters,
running-configurations, and system logs. Generates audit-ready reports
in PDF / XLSX / HTML formats, detects configuration changes via unified
diff, and notifies via desktop toast and SMTP email.

Supported vendors:
  Allied Telesis (AlliedWare Plus) / Cisco IOS / FortiGate / FortiSwitch
  Yamaha / Juniper (Junos) / Extreme (EXOS) / HP Aruba (ArubaOS-Switch)
  NEC IX / Fujitsu Si-R / Palo Alto / AlaxalA / Panasonic

UI theme: NET::WATCH style (black background / cyan / green / yellow)

Repository: https://github.com/chichirou/netcounter
"""

# Copyright 2026 Shinichiro Naito
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext
import socket
import threading
import json
import os
import re
import smtplib
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from pathlib import Path
from dataclasses import dataclass, field, asdict

# SSH 対応 (paramiko がなくても Telnet のみで動作)
try:
    import paramiko
    HAS_PARAMIKO = True
except ImportError:
    HAS_PARAMIKO = False

# タスクトレイ対応 (pystray がなくても動作)
try:
    import pystray
    from PIL import Image as PILImage
    HAS_PYSTRAY = True
except ImportError:
    HAS_PYSTRAY = False

from typing import Optional

# ============================================================
# 定数・テーマ
# ============================================================
VERSION   = "2.3.34"
APP_TITLE = "NET::COUNTER COLLECTOR"
GITHUB_REPO = "chichirou/netcounter"  # GitHub リポジトリ (owner/repo)

# NET::WATCH スタイル配色
BG_DARK   = "#0a0a0a"
BG_PANEL  = "#141414"
BG_INPUT  = "#1a1a1a"
BG_ROW1   = "#111111"
BG_ROW2   = "#161616"
FG_CYAN   = "#00d4ff"
FG_GREEN  = "#00ff88"
FG_YELLOW = "#ffcc00"
FG_RED    = "#ff4444"
FG_DIM    = "#607080"
FG_TEXT   = "#c8d8e8"
ACCENT    = "#00d4ff"
FONT_MONO = ("Courier New", 10)
FONT_TITLE = ("Courier New", 12, "bold")
FONT_SMALL = ("Courier New", 9)
FONT_HDR   = ("Courier New", 9, "bold")

MAX_LOG_LINES = 5000  # 結果欄の最大保持行数（超えたら先頭から削除）
CONFIG_DIR  = Path.home() / ".net_counter"
CONFIG_FILE = CONFIG_DIR / "config.json"


# ============================================================
# パスワード暗号化 (Fernet 対称鍵)
# ============================================================
class _PassCrypt:
    """
    config.json 内のパスワードフィールドを Fernet で暗号化する。
    鍵は ~/.net_counter/secret.key に保存し、なければ自動生成する。
    cryptography ライブラリが未インストールの場合は平文フォールバック。
    """
    KEY_FILE = CONFIG_DIR / "secret.key"
    _fernet = None
    _available = False

    @classmethod
    def _load(cls):
        if cls._fernet is not None or not cls._available:
            return
        try:
            from cryptography.fernet import Fernet
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            if cls.KEY_FILE.exists():
                key = cls.KEY_FILE.read_bytes()
            else:
                key = Fernet.generate_key()
                cls.KEY_FILE.write_bytes(key)
                # Windowsではキーファイルを隠し属性にする（ベストエフォート）
                try:
                    import subprocess as _sp, sys as _sys
                    if _sys.platform == "win32":
                        _sp.run(["attrib", "+H", str(cls.KEY_FILE)],
                                check=False, capture_output=True)
                except Exception:
                    pass
            cls._fernet = Fernet(key)
        except Exception:
            cls._fernet = None

    @classmethod
    def _init(cls):
        """cryptography が使えるか確認し、_available をセット"""
        try:
            from cryptography.fernet import Fernet
            cls._available = True
        except ImportError:
            cls._available = False

    @classmethod
    def encrypt(cls, plaintext: str) -> str:
        """平文を暗号化して "enc:" プレフィックス付き文字列で返す。
        cryptography 未インストール時は平文のまま返す。"""
        if not plaintext:
            return plaintext
        cls._init()
        if not cls._available:
            return plaintext
        cls._load()
        if cls._fernet is None:
            return plaintext
        try:
            token = cls._fernet.encrypt(plaintext.encode("utf-8"))
            return "enc:" + token.decode("ascii")
        except Exception:
            return plaintext

    @classmethod
    def decrypt(cls, value: str) -> str:
        """"enc:" プレフィックス付き文字列を復号して平文を返す。
        プレフィックスなし (旧平文) はそのまま返す。"""
        if not value or not value.startswith("enc:"):
            return value
        cls._init()
        if not cls._available:
            return value  # cryptography なし → 暗号文のまま（接続失敗になるが安全側）
        cls._load()
        if cls._fernet is None:
            return value
        try:
            return cls._fernet.decrypt(value[4:].encode("ascii")).decode("utf-8")
        except Exception:
            return value  # 復号失敗 → 元の値を返す（旧バージョンの鍵など）


# 暗号化対象フィールド
_ENCRYPT_DEVICE_FIELDS  = ("password", "enable_password")
_ENCRYPT_SMTP_FIELDS    = ("password",)
LOG_DIR     = CONFIG_DIR / "logs"
HISTORY_DIR = CONFIG_DIR / "history"
HISTORY_MAX = 1000   # 機器ごとの履歴保持件数
# exe版: exe の場所 / py版: スクリプトの場所
import sys as _sys
import subprocess
import webbrowser
_BASE_DIR   = Path(_sys.executable).parent if getattr(_sys, 'frozen', False) else Path(__file__).resolve().parent
REPORT_DIR  = _BASE_DIR / "reports"
CONFIGS_DIR = _BASE_DIR / "configs"  # running-config バックアップの保存先
LOGS_DIR    = _BASE_DIR / "device_logs"  # 機器のシステムログ(show log等)の保存先


def _find_app_icon():
    """net_counter.ico を実行環境に応じて探す。
    PyInstaller(onedir)では .ico が _internal\\ に入るため、exe直下だけでなく
    _internal とスクリプト同階層も探索する。見つからなければ None。"""
    cands = [
        _BASE_DIR / "net_counter.ico",
        _BASE_DIR / "_internal" / "net_counter.ico",
        Path(__file__).resolve().parent / "net_counter.ico",
    ]
    for p in cands:
        try:
            if p.exists():
                return p
        except Exception:
            pass
    return None


def _enable_dpi_awareness():
    """高DPIディスプレイでアイコン/文字がぼやけないようプロセスをDPI対応にする。
    PyInstaller製EXEは既定でDPI非対応のためビットマップ拡大されてぼやける。
    Windows以外・未対応OSでは何もしない。root生成より前に呼ぶこと。"""
    import sys
    if sys.platform != "win32":
        return
    try:
        import ctypes
        # System DPI Aware（Tkで最も安定。主モニタのDPIで鮮明に描画）
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
    except Exception:
        pass


_SINGLE_INSTANCE_MUTEX = None


def _set_app_user_model_id():
    """タスクバーがホスト(python.exe)ではなく本アプリのアイコンを使うようにする。"""
    import sys
    if sys.platform != "win32":
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "Chichirou.NetCounterCollector")
    except Exception:
        pass


def _acquire_single_instance():
    """二重起動防止。既に起動中なら False。取得できたら True（ハンドルを保持）。
    Windowsは名前付きMutex、それ以外は常にTrue（許可）。"""
    import sys
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        from ctypes import wintypes
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        handle = kernel32.CreateMutexW(
            None, False, "NetCounterCollector_SingleInstance_Mutex")
        ERROR_ALREADY_EXISTS = 183
        if kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
            if handle:
                kernel32.CloseHandle(handle)
            return False
        global _SINGLE_INSTANCE_MUTEX
        _SINGLE_INSTANCE_MUTEX = handle
        return True
    except Exception:
        return True  # 失敗時は安全側で起動を許可


def _release_single_instance():
    """保持中のMutexを解放（自己再起動の直前に呼ぶ）。"""
    global _SINGLE_INSTANCE_MUTEX
    try:
        if _SINGLE_INSTANCE_MUTEX:
            import ctypes
            ctypes.windll.kernel32.ReleaseMutex(_SINGLE_INSTANCE_MUTEX)
            ctypes.windll.kernel32.CloseHandle(_SINGLE_INSTANCE_MUTEX)
            _SINGLE_INSTANCE_MUTEX = None
    except Exception:
        pass


def _focus_existing_window():
    """既に起動中の本アプリのウィンドウを前面に出す。"""
    import sys
    if sys.platform != "win32":
        return
    try:
        import ctypes
        hwnd = ctypes.windll.user32.FindWindowW(None, APP_TITLE)
        if hwnd:
            SW_RESTORE = 9
            ctypes.windll.user32.ShowWindow(hwnd, SW_RESTORE)
            ctypes.windll.user32.SetForegroundWindow(hwnd)
    except Exception:
        pass


def _open_folder(path: Path):
    """指定フォルダをOSのファイルマネージャーで開く（なければ作成）"""
    import subprocess, sys as _sys
    path.mkdir(parents=True, exist_ok=True)
    try:
        if _sys.platform == "win32":
            subprocess.Popen(["explorer", str(path)])
        elif _sys.platform == "darwin":
            subprocess.Popen(["open", str(path)])
        else:
            subprocess.Popen(["xdg-open", str(path)])
    except Exception as e:
        print(f"[_open_folder] フォルダを開けませんでした: {e}")

# Telnet のタイムアウト(秒)
TELNET_TIMEOUT  = 10
READ_TIMEOUT    = 15
COMMAND_WAIT    = 2

# ============================================================
# 取得進捗の可視化: ステージ定義
# ============================================================
# 各機器の処理段階: 待機 → Ping → 接続 → コマンド → configバックアップ → 完了 / 失敗
STAGE_LABELS = {
    "wait":   "待機",
    "ping":   "Ping",
    "conn":   "接続",
    "cmd":    "コマンド",
    "backup": "保存",
    "done":   "完了",
    "error":  "失敗",
}
STAGE_ICONS = {
    "wait":   "⏸",
    "ping":   "🔍",
    "conn":   "🔗",
    "cmd":    "⚙",
    "backup": "💾",
    "done":   "✔",
    "error":  "✘",
}
STAGE_COLORS = {
    "wait":   FG_DIM,
    "ping":   "#66aaff",
    "conn":   FG_YELLOW,
    "cmd":    "#ffaa66",
    "backup": FG_CYAN,
    "done":   FG_GREEN,
    "error":  FG_RED,
}
# ログメッセージの「[機器名] 本文」をパースする正規表現
_LOG_DEV_RE = re.compile(r"^\s*\[([^\]]+)\]\s+(.+)$")

# ============================================================
# 日本の祝日判定 (holidays ライブラリ + 内蔵フォールバック)
# ============================================================
try:
    import holidays as _holidays_mod
    _JP_HOLIDAYS = _holidays_mod.Japan()
    _HOLIDAYS_AVAILABLE = True
except ImportError:
    _JP_HOLIDAYS = None
    _HOLIDAYS_AVAILABLE = False


# --- 内蔵フォールバック (2020年以降の制度に準拠) ---
def _calc_jp_holidays_fallback(year: int) -> dict:
    """
    指定年の日本の祝日を {date: name} で返す。
    2020年以降の祝日制度に準拠。1900-2099年で使用可能。
    """
    from datetime import date as _date, timedelta as _td

    result = {}

    # 固定日祝日
    fixed = [
        (1, 1,  "元日"),
        (2, 11, "建国記念の日"),
        (2, 23, "天皇誕生日"),    # 2020年以降
        (4, 29, "昭和の日"),
        (5, 3,  "憲法記念日"),
        (5, 4,  "みどりの日"),
        (5, 5,  "こどもの日"),
        (8, 11, "山の日"),
        (11, 3, "文化の日"),
        (11, 23, "勤労感謝の日"),
    ]
    for m, d, name in fixed:
        try:
            result[_date(year, m, d)] = name
        except ValueError:
            pass

    # ハッピーマンデー (n週目の月曜)
    def nth_monday(y, m, n):
        d = _date(y, m, 1)
        # 月初から最初の月曜までの日数 (0=月曜)
        first_mon = d + _td(days=(0 - d.weekday()) % 7)
        return first_mon + _td(weeks=n - 1)

    try:
        result[nth_monday(year, 1, 2)]  = "成人の日"
        result[nth_monday(year, 7, 3)]  = "海の日"
        result[nth_monday(year, 9, 3)]  = "敬老の日"
        result[nth_monday(year, 10, 2)] = "スポーツの日"
    except ValueError:
        pass

    # 春分の日・秋分の日 (天文計算近似式、1900-2099年で有効)
    try:
        sp = int(20.8431 + 0.242194 * (year - 1980) - (year - 1980) // 4)
        result[_date(year, 3, sp)] = "春分の日"
    except (ValueError, OverflowError):
        pass
    try:
        au = int(23.2488 + 0.242194 * (year - 1980) - (year - 1980) // 4)
        result[_date(year, 9, au)] = "秋分の日"
    except (ValueError, OverflowError):
        pass

    # 振替休日 (祝日が日曜なら次の非祝日平日を振替に)
    substitutes = {}
    for d in sorted(result.keys()):
        if d.weekday() == 6:  # 日曜
            nxt = d + _td(days=1)
            while nxt in result or nxt in substitutes:
                nxt += _td(days=1)
            substitutes[nxt] = "振替休日"
    result.update(substitutes)

    # 国民の休日 (祝日に挟まれた非日曜の平日)
    dates_sorted = sorted(result.keys())
    extra = {}
    for i in range(len(dates_sorted) - 1):
        d1 = dates_sorted[i]
        d2 = dates_sorted[i + 1]
        if (d2 - d1).days == 2:
            mid = d1 + _td(days=1)
            if mid.weekday() != 6 and mid not in result:
                extra[mid] = "国民の休日"
    result.update(extra)

    return result


# 年ごとのフォールバック結果をキャッシュ
_FALLBACK_HOLIDAYS_CACHE = {}


def _fallback_holidays_for(year: int) -> dict:
    if year not in _FALLBACK_HOLIDAYS_CACHE:
        _FALLBACK_HOLIDAYS_CACHE[year] = _calc_jp_holidays_fallback(year)
    return _FALLBACK_HOLIDAYS_CACHE[year]


def is_jp_holiday(d) -> bool:
    """指定日が日本の祝日ならTrue。holidaysライブラリ未導入でも内蔵計算で動作。"""
    if d is None:
        return False
    # 優先順: holidays ライブラリ → 内蔵フォールバック
    if _JP_HOLIDAYS is not None:
        try:
            return d in _JP_HOLIDAYS
        except Exception:
            pass
    try:
        return d in _fallback_holidays_for(d.year)
    except Exception:
        return False


def jp_holiday_name(d) -> str:
    """祝日名を取得。非祝日なら空文字。"""
    if d is None:
        return ""
    if _JP_HOLIDAYS is not None:
        try:
            return _JP_HOLIDAYS.get(d, "") or ""
        except Exception:
            pass
    try:
        return _fallback_holidays_for(d.year).get(d, "")
    except Exception:
        return ""


# ============================================================
# ICMP Ping ヘルパー
# ============================================================
def ping_host(host: str, timeout_sec: int = 2) -> bool:
    """
    ICMP ping で host に到達可能か確認。
    True = 応答あり、False = 応答なし/エラー
    Windowsではコマンドウィンドウを出さない。
    """
    if not host:
        return False
    try:
        if _sys.platform.startswith('win'):
            cmd = ['ping', '-n', '1', '-w', str(int(timeout_sec * 1000)), host]
            creationflags = 0x08000000  # CREATE_NO_WINDOW
        else:
            cmd = ['ping', '-c', '1', '-W', str(int(timeout_sec)), host]
            creationflags = 0
        r = subprocess.run(cmd, capture_output=True,
                            timeout=timeout_sec + 1,
                            creationflags=creationflags)
        return r.returncode == 0
    except Exception:
        return False


# ============================================================
# システムトレイ通知 (Windows PowerShell BalloonTip)
# ============================================================
def show_notification(title: str, message: str, duration_ms: int = 5000):
    """
    デスクトップ通知を表示。
    Windows: PowerShell NotifyIcon (外部依存なし)
    その他のOS: 無視
    """
    if not _sys.platform.startswith('win'):
        return
    try:
        # 長すぎる文字列を切り詰め
        t = (title or "")[:100]
        m = (message or "")[:300]
        # PowerShell用にダブルクォートをエスケープ
        t_esc = t.replace('"', '``"').replace("`", "``")
        m_esc = m.replace('"', '``"').replace("`", "``")
        ps = (
            'Add-Type -AssemblyName System.Windows.Forms;'
            '$n = New-Object System.Windows.Forms.NotifyIcon;'
            '$n.Icon = [System.Drawing.SystemIcons]::Information;'
            '$n.BalloonTipTitle = "' + t_esc + '";'
            '$n.BalloonTipText = "' + m_esc + '";'
            '$n.Visible = $true;'
            '$n.ShowBalloonTip(' + str(duration_ms) + ');'
            'Start-Sleep -Milliseconds ' + str(duration_ms + 500) + ';'
            '$n.Dispose()'
        )
        subprocess.Popen(
            ['powershell', '-NoProfile', '-WindowStyle', 'Hidden',
             '-Command', ps],
            creationflags=0x08000000,  # CREATE_NO_WINDOW
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


# ============================================================
# 実行ログ (集計ビュー用)
# ============================================================
class ExecutionLogger:
    """全ての取得実行 (成功/失敗) を JSONL 形式で記録"""

    LOG_FILE = CONFIG_DIR / "exec_log.jsonl"
    MAX_ENTRIES = 50000

    @staticmethod
    def append(result: dict):
        """TelnetWorkerの結果をログに追記"""
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": result.get("timestamp", ""),
                "dev": result.get("device", ""),
                "host": result.get("host", ""),
                "vendor": result.get("vendor", ""),
                "proto": result.get("protocol", ""),
                "status": result.get("status", "error"),
                "elapsed": round(result.get("elapsed", 0) or 0, 2),
                "error": (result.get("error", "") or "")[:200],
            }
            with open(ExecutionLogger.LOG_FILE, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception:
            pass

    @staticmethod
    def append_many(results: list):
        """複数結果をまとめて記録"""
        for r in results:
            ExecutionLogger.append(r)
        ExecutionLogger._prune_if_needed()

    @staticmethod
    def _prune_if_needed():
        """MAX_ENTRIES超過時に古いものを削除"""
        try:
            if not ExecutionLogger.LOG_FILE.exists():
                return
            # ファイルサイズで簡易判定 (目安: 1行200bytesとして)
            sz = ExecutionLogger.LOG_FILE.stat().st_size
            if sz < ExecutionLogger.MAX_ENTRIES * 200:
                return
            with open(ExecutionLogger.LOG_FILE, "r", encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) > ExecutionLogger.MAX_ENTRIES:
                lines = lines[-ExecutionLogger.MAX_ENTRIES:]
                with open(ExecutionLogger.LOG_FILE, "w", encoding="utf-8") as f:
                    f.writelines(lines)
        except Exception:
            pass

    @staticmethod
    def load(since: Optional[datetime] = None) -> list:
        """since以降のエントリを返す。since=Noneなら全件"""
        entries = []
        if not ExecutionLogger.LOG_FILE.exists():
            return entries
        try:
            with open(ExecutionLogger.LOG_FILE, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        e = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if since is not None:
                        try:
                            ts = datetime.strptime(
                                e.get("ts", ""), "%Y-%m-%d %H:%M:%S")
                            if ts < since:
                                continue
                        except ValueError:
                            continue
                    entries.append(e)
        except Exception:
            pass
        return entries


# ============================================================
# ベンダー定義
# ============================================================
VENDORS = {
    "allied_telesis": {
        "name": "Allied Telesis",
        "command": "show platform port counters",
        "paging_off": "terminal length 0",
        "enable_cmd": "enable",
        "backup_command": "show running-config",
        "log_command": "show log",
        "tech_command": "show tech-support",
        "info_command": ("show system\n"
                          "show system environment\n"
                          "show interface brief\n"
                          "show cpu history\n"
                          "show memory\n"
                          "show vlan brief"),
        "route_command": "show ip route",
        "fdb_command":   "show mac address-table",
    },
    "cisco_ios": {
        "name": "Cisco IOS",
        "command": "show interfaces counters errors",
        "paging_off": "terminal length 0",
        "enable_cmd": "enable",
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show inventory\n"
                          "show interfaces status\n"
                          "show ip interface brief\n"
                          "show cdp neighbors\n"
                          "show processes cpu sorted | exclude 0.00"),
        "route_command": "show ip route",
        "fdb_command":   "show mac address-table",
    },
    "cisco_nxos": {
        "name": "Cisco NX-OS",
        "command": "show interface counters errors",
        "paging_off": "terminal length 0",
        "enable_cmd": "",   # NX-OS はログイン直後から特権 exec。enable 無し
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show inventory\n"
                          "show interface status\n"
                          "show ip interface brief\n"
                          "show cdp neighbors\n"
                          "show processes cpu sort"),
        "route_command": "show ip route",
        "fdb_command":   "show mac address-table",
    },
    "arista": {
        "name": "Arista EOS",
        "command": "show interfaces counters errors",
        "paging_off": "terminal length 0",
        "enable_cmd": "enable",
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show inventory\n"
                          "show interfaces status\n"
                          "show ip interface brief\n"
                          "show lldp neighbors\n"
                          "show processes top once"),
        "route_command": "show ip route",
        "fdb_command":   "show mac address-table",
    },
    "fortigate": {
        "name": "FortiGate",
        "command": "diagnose netlink interface list\ndiagnose hardware deviceinfo nic",
        "paging_off": "config system console\nset output standard\nend",
        "enable_cmd": "",
        "backup_command": "show full-configuration",
        # イベントログ(category 1) を最大200件取得
        # category 0=traffic, 1=event, 2=utm, 3=anomaly, 4=voip
        "log_command": ("execute log filter category 1\n"
                        "execute log filter lines-per-view 200\n"
                        "execute log display"),
        "tech_command": "diagnose debug crashlog read",
        "info_command": ("get system status\n"
                          "get system performance status\n"
                          "get hardware status\n"
                          "diagnose sys top-summary\n"
                          "get router info routing-table summary\n"
                          "get system ha status"),
        # フルテーブル (info_command の summary とは別に取得)
        "route_command": "get router info routing-table all",
        "fdb_command":   "diagnose ip arp list",
    },
    "yamaha": {
        "name": "Yamaha",
        "command": "show status lan1",
        "paging_off": "console lines infinity",
        "enable_cmd": "administrator",
        "backup_command": "show config",
        "log_command": "show log",
        "tech_command": "show techinfo",
        "info_command": ("show environment\n"
                          "show status lan\n"
                          "show ip route\n"
                          "show arp"),
        "route_command": "show ip route",
        "fdb_command":   "show arp",   # Yamaha はL3ルーター。ARPテーブルで代替
    },
    "juniper": {
        "name": "Juniper (Junos)",
        "command": "show interfaces extensive",
        "paging_off": "set cli screen-length 0",
        "enable_cmd": "",
        "backup_command": "show configuration",
        "log_command": "show log messages",
        "tech_command": "show system information | no-more",
        "info_command": ("show version\n"
                          "show chassis hardware\n"
                          "show interfaces terse\n"
                          "show route summary\n"
                          "show system uptime"),
        # info_command はサマリーのみ → ここでフルテーブルを取得
        "route_command": "show route",
        "fdb_command":   "show ethernet-switching table",
    },
    "extreme": {
        "name": "Extreme (EXOS)",
        "command": "show ports statistics no-refresh",
        "paging_off": "disable clipaging",
        "enable_cmd": "",
        "backup_command": "show configuration",
        "log_command": "show log",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show switch\n"
                          "show ports no-refresh\n"
                          "show vlan\n"
                          "show iproute"),
        "route_command": "show iproute",
        "fdb_command":   "show fdb",
    },
    "hp_aruba": {
        "name": "HP / Aruba",
        "command": "show interfaces",
        "paging_off": "no page",
        "enable_cmd": "enable",
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech",
        "info_command": ("show version\n"
                          "show system\n"
                          "show interfaces brief\n"
                          "show vlan\n"
                          "show ip route"),
        "route_command": "show ip route",
        "fdb_command":   "show mac-address",
    },
    "nec_ix": {
        "name": "NEC IX",
        "command": "show interface\nshow device GigaEthernet2",
        "paging_off": "terminal length 0",
        "enable_cmd": "enable-config",
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show environment\n"
                          "show interface summary\n"
                          "show ip route"),
        "route_command": "show ip route",
        "fdb_command":   "show arp",   # NEC IX はL3ルーター。ARPテーブルで代替
    },
    "fujitsu_sir": {
        "name": "富士通 Si-R",
        "command": "show status ether 0",
        "paging_off": "terminal pager disable",
        "enable_cmd": "admin",
        "backup_command": "show config",
        "log_command": "show syslog",
        "tech_command": "show tech-support",
        "info_command": ("show system information\n"
                          "show status ether\n"
                          "show ip route"),
        "route_command": "show ip route",
        "fdb_command":   "show arp",   # Si-R はL3ルーター。ARPテーブルで代替
    },
    "paloalto": {
        "name": "Palo Alto (PAN-OS)",
        "command": "show counter interface all",
        "paging_off": "set cli pager off",
        "enable_cmd": "",
        "backup_command": "show config running",
        "log_command": "show log system",
        "tech_command": "show system info",
        "info_command": ("show system info\n"
                          "show interface all\n"
                          "show arp all\n"
                          "show routing route\n"
                          "show system resources"),
        "route_command": "show routing route",
        "fdb_command":   "show mac all",
    },
    "fortiswitch": {
        "name": "Fortinet FortiSwitch",
        "command": "diagnose switch physical-ports summary",
        "paging_off": "config system console\nset output standard\nend",
        "enable_cmd": "",
        "backup_command": "show full-configuration",
        "log_command": ("execute log filter category 1\n"
                        "execute log filter lines-per-view 200\n"
                        "execute log display"),
        "tech_command": "diagnose debug crashlog read",
        "info_command": ("get system status\n"
                          "get system performance status\n"
                          "diagnose switch trunk list\n"
                          "diagnose switch vlan list"),
        "route_command": "get router info routing-table all",
        "fdb_command":   "diagnose switch mac-address list",
    },
    "alaxala": {
        "name": "アラクサラ (AX Series)",
        "command": "show interfaces",
        "paging_off": "terminal length 0",
        "enable_cmd": "enable",
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show environment\n"
                          "show interfaces brief\n"
                          "show vlan\n"
                          "show ip route"),
        "route_command": "show ip route",
        "fdb_command":   "show mac-address-table",
    },
    "panasonic": {
        "name": "パナソニック (PN Series)",
        "command": "show interfaces counters errors",
        "paging_off": "terminal length 0",
        "enable_cmd": "enable",
        "backup_command": "show running-config",
        "log_command": "show logging",
        "tech_command": "show tech-support",
        "info_command": ("show version\n"
                          "show system\n"
                          "show interfaces status\n"
                          "show vlan brief\n"
                          "show ip route"),
        "route_command": "show ip route",
        "fdb_command":   "show mac-address-table",
    },
}
# ドロップダウン用の順序付きリスト
VENDOR_IDS = list(VENDORS.keys())
VENDOR_NAMES = [VENDORS[v]["name"] for v in VENDOR_IDS]

def _expand_subject_template(template: str, now: datetime) -> str:
    """
    件名テンプレートのプレースホルダーを展開する。
    対応プレースホルダー:
      {datetime}  → "2026-05-11 09:00"
      {date}      → "2026-05-11"
      {time}      → "09:00"
      {year}      → "2026"
      {month}     → "05"
      {day}       → "11"
    """
    try:
        return template.format(
            datetime=now.strftime("%Y-%m-%d %H:%M"),
            date=now.strftime("%Y-%m-%d"),
            time=now.strftime("%H:%M"),
            year=now.strftime("%Y"),
            month=now.strftime("%m"),
            day=now.strftime("%d"),
        )
    except (KeyError, ValueError):
        return template


def _port_sort_key(name):
    """ポート名の自然ソート用キー。

    数字ソート（port1.0.2 < port1.0.10）+ プレフィックス優先度を考慮。
    優先度: port* → eth* → xe* → ge* → wan* → x* → dmz* → trust* → mgmt* → ha* → その他
    """
    # プレフィックス優先度（小さいほど上位）
    prefix_priority = [
        (re.compile(r'^port\d', re.IGNORECASE), 10),
        (re.compile(r'^eth\d', re.IGNORECASE), 20),
        (re.compile(r'^xe', re.IGNORECASE), 25),
        (re.compile(r'^ge', re.IGNORECASE), 26),
        (re.compile(r'^gi', re.IGNORECASE), 27),
        (re.compile(r'^te', re.IGNORECASE), 28),
        (re.compile(r'^fa', re.IGNORECASE), 29),
        (re.compile(r'^lan\d', re.IGNORECASE), 30),
        (re.compile(r'^wan\d', re.IGNORECASE), 40),
        (re.compile(r'^x\d', re.IGNORECASE), 50),
        (re.compile(r'^dmz', re.IGNORECASE), 60),
        (re.compile(r'^trust', re.IGNORECASE), 70),
        (re.compile(r'^untrust', re.IGNORECASE), 71),
        (re.compile(r'^internal', re.IGNORECASE), 75),
        (re.compile(r'^external', re.IGNORECASE), 76),
        (re.compile(r'^mgmt', re.IGNORECASE), 80),
        (re.compile(r'^ha\d', re.IGNORECASE), 90),
    ]
    priority = 999
    for pat, p in prefix_priority:
        if pat.match(name):
            priority = p
            break
    # 数字を抽出
    nums = [int(n) for n in re.findall(r'\d+', name)]
    if not nums:
        nums = [0]
    # プレフィックス文字列（数字を除いたもの）も比較キーに含める
    # そうしないと "port1" と "ports1" が区別できない
    prefix_str = re.sub(r'\d+', '', name).lower()
    return (priority, prefix_str, nums, name.lower())


def _counter_sort_key(name):
    """カウンター名のソートキー。エラー系を上位に、通常カウンターを下位に配置。

    優先度:
     10: FCS/CRC エラー（最重要、一番上に）
     20: その他のエラー系 (Errors, Err, Dropped, Discard, Collisions, Frame, Fifo等)
     30: Rx/Tx パケット数（Rx_Pkts, Tx_Pkts, Host_Rx_Pkts 等）
     40: マルチキャスト、ブロードキャスト等の統計
     50: その他（np_rx_*, sw_rx_* 等の内部カウンター）
    """
    low = name.lower()
    # FCS/CRC エラー (最優先)
    if "crc" in low or "fcs" in low:
        priority = 10
    # その他のエラー系
    elif any(k in low for k in (
        "error", "err", "drop", "dropped", "discard",
        "collision", "frame", "fifo", "overrun", "missed",
        "aborted", "heartbeat", "window", "carrier",
        "oversize", "undersize", "runt", "giant",
        "fragment", "jabber", "alignment"
    )):
        priority = 20
    # 基本パケット数
    elif low in ("rx_pkts", "tx_pkts") or low.startswith("rx_pkts_") or low.startswith("tx_pkts_"):
        priority = 30
    elif low.startswith("host_rx_pkts") or low.startswith("host_tx_pkts") or low.startswith("host_"):
        priority = 31
    # マルチキャスト・ブロードキャスト等
    elif "multicast" in low or "broadcast" in low:
        priority = 40
    # その他内部カウンター (np_rx_*, sw_rx_*, Frag* 等)
    else:
        priority = 50
    return (priority, name.lower())

# ============================================================
# データクラス
# ============================================================
@dataclass
class DeviceConfig:
    """ネットワーク機器の設定"""
    name: str = ""
    host: str = ""
    port: int = 23
    protocol: str = "telnet"     # "telnet" | "ssh"
    username: str = ""
    password: str = ""
    enable_password: str = ""
    vendor: str = "allied_telesis"
    command: str = "show platform port counters"
    enabled: bool = True
    group: str = ""              # グループ名（空文字列 = 未分類）
    source_ip: str = ""          # 送信元IP（空=全般設定を使用）
    location: str = ""           # 設置場所（完成図書用）
    purpose: str = ""            # 使用用途（完成図書用）

@dataclass
class SmtpConfig:
    """メール送信設定"""
    preset: str = "gmail"        # "gmail" | "internal"
    server: str = "smtp.gmail.com"
    port: int = 587
    use_tls: bool = True
    username: str = ""
    password: str = ""
    from_addr: str = ""
    to_addrs: str = ""           # カンマ区切り
    subject_prefix: str = "[NET::COUNTER]"
    subject_template: str = "ポートカウンターレポート {datetime}"
    subject_auto_template: str = "【自動】ポートカウンターレポート {datetime}"
    report_format: str = "pdf"   # "pdf" | "xlsx"

@dataclass
class ScheduleConfig:
    """スケジュール設定"""
    enabled: bool = False
    mode: str = "fixed"          # "fixed" | "interval" | "periodic" | "calendar"
    hour: int = 9
    minute: int = 0
    days: list = field(default_factory=lambda: [0, 1, 2, 3, 4])  # 0=月〜6=日
    interval_minutes: int = 120  # インターバルモード: 実行間隔(分)
    interval_start: str = "08:00"  # インターバル開始時刻
    interval_end: str = "18:00"    # インターバル終了時刻
    times: str = ""              # 複数時刻モード: "09:00,12:00,17:00" (カンマ区切り)
    # --- 定期実行モード (periodic): N日/週/月ごとに1回 ---
    period_unit: str = "days"    # "days" | "weeks" | "months"
    period_value: int = 3        # 3日ごと / 1週ごと / 2週ごと / 1ヶ月ごと など
    period_base_date: str = ""   # "YYYY-MM-DD" 基準日(空なら初回表示時に今日をセット)
    period_hour: int = 9         # 実行時刻(時)
    period_minute: int = 0       # 実行時刻(分)
    period_last_fired: str = ""  # "YYYY-MM-DD" 最後に実行した日(同日二重実行防止)
    # --- カレンダー指定モード (calendar): 明示的な実行日リスト ---
    calendar_dates: str = ""     # "2026-04-20,2026-04-23,..." (YYYY-MM-DD カンマ区切り)
    calendar_hour: int = 9       # 実行時刻(時)
    calendar_minute: int = 0     # 実行時刻(分)
    calendar_last_fired: str = ""  # "YYYY-MM-DD" 最後に実行した日(同日二重実行防止)
    # --- 全モード共通 ---
    skip_holidays: bool = False  # True=日本の祝日はスキップ(曜日ベース/定期実行のみ適用)

@dataclass
class GeneralConfig:
    """全般設定（取得動作など）"""
    parallel_workers: int = 5    # 同時接続数 (1=順次, 最大20)
    source_ip: str = ""          # 送信元IPのデフォルト（空=OS自動選択）
    ping_before_collect: bool = False  # True=各機器に Ping して応答あるものだけ取得
    ping_timeout: int = 2        # Ping タイムアウト(秒)
    notify_on_complete: bool = False  # True=自動実行完了時にデスクトップ通知
    config_backup_mode: str = "off"   # "off"|"always"|"daily"|"weekly"|"monthly"
    log_retrieve_mode: str = "off"    # "off"|"always"|"daily"|"weekly"|"monthly"  - show log 等のシステムログ取得
    tech_retrieve_mode: str = "off"   # "off"|"always"|"daily"|"weekly"|"monthly"  - show tech-support 等の詳細診断ログ取得
    info_retrieve_mode: str = "off"   # "off"|"always"|"daily"|"weekly"|"monthly"  - show system 等の診断情報取得
    route_retrieve_mode: str = "off"  # "off"|"always"|"daily"|"weekly"|"monthly"  - ルートテーブル取得
    fdb_retrieve_mode: str = "off"    # "off"|"always"|"daily"|"weekly"|"monthly"  - FDB/MACアドレステーブル取得
    retry_count: int = 1         # 接続失敗時のリトライ回数 (0=リトライなし, 最大3)
    retry_interval: int = 5      # リトライ間隔(秒)
    update_check_interval: int = 6  # アップデート確認間隔(時間) 0=無効

# ============================================================
# Telnet クライアント (socket ベース — telnetlib 廃止対応)
# ============================================================
# Telnet IAC 定数
IAC  = bytes([255])   # Interpret As Command
DONT = bytes([254])
DO   = bytes([253])
WONT = bytes([252])
WILL = bytes([251])
SB   = bytes([250])   # Sub-negotiation Begin
SE   = bytes([240])   # Sub-negotiation End


# ============================================================
# 送信元IP (source IP) 関連ヘルパー
# ============================================================
def _validate_source_ip(ip: str) -> bool:
    """IPv4/IPv6として正しい形式か検証（空文字列は True=未指定扱い）"""
    if not ip:
        return True
    try:
        import ipaddress
        ipaddress.ip_address(ip.strip())
        return True
    except (ValueError, ImportError):
        return False


def _resolve_source_ip(device_src: str, global_src: str) -> Optional[str]:
    """
    機器別設定と全般設定から、実際に使う送信元IPを決定する。
    - 機器別が空なら全般設定を使用
    - どちらも空なら None (OS自動選択)
    """
    dev = (device_src or "").strip()
    if dev:
        return dev
    glb = (global_src or "").strip()
    if glb:
        return glb
    return None


def _get_local_ipv4_addresses() -> list:
    """自機に割り当てられた IPv4 アドレスのリストを返す（ループバック除外）"""
    ips = set()
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    # 追加戦略: 外部への UDP ソケット作成で「アクティブな」IPを取得
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.1)
        # 送信は行わない（connectでルーティングテーブルに基づくローカルIPを取得）
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return sorted(ips)


class SimpleTelnet:
    """
    Python 3.13+ 対応の軽量 Telnet クライアント。
    telnetlib 廃止に伴い socket + IAC ネゴシエーションを自前実装。
    """

    def __init__(self, host: str, port: int = 23, timeout: float = 10,
                 source_ip: Optional[str] = None):
        # 送信元IPが指定されている場合は bind
        source_address = (source_ip, 0) if source_ip else None
        try:
            self.sock = socket.create_connection(
                (host, port), timeout=timeout,
                source_address=source_address)
        except OSError as e:
            # 送信元IPのバインド失敗は原因を明示（Windows: WinError 10049 等）
            if source_address is not None and (
                    "requested address" in str(e).lower()
                    or "10049" in str(e)
                    or "cannot assign" in str(e).lower()):
                raise OSError(
                    f"送信元IP {source_ip} をバインドできません。"
                    f"このPCに割り当てられていないIPの可能性があります。"
                    f"(元エラー: {e})") from e
            raise
        self.sock.settimeout(timeout)
        self._buf = b""
        # デバッグログ
        self._debug_log = []
        src_info = f" (src={source_ip})" if source_ip else ""
        self._debug_log.append(f"=== CONNECT {host}:{port}{src_info} ===")

    def close(self):
        # デバッグログをファイルに保存
        try:
            log_dir = Path.home() / ".net_counter" / "logs"
            log_dir.mkdir(parents=True, exist_ok=True)
            log_path = log_dir / f"telnet_debug_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
            with open(log_path, "w", encoding="utf-8") as f:
                f.write("\n".join(self._debug_log))
        except Exception:
            pass
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass

    def _dbg(self, direction: str, data: bytes):
        """デバッグログに記録"""
        self._debug_log.append(
            f"[{direction}] {data!r}"
        )

    # ---------- 低レベル I/O ----------

    def _recv(self, timeout: float = None) -> bytes:
        """ソケットから読み取り、IAC シーケンスを処理して除去。
        最初の recv でブロックした後、続けてノンブロッキングで
        カーネルバッファに残っているデータを全て吸い出す。
        """
        old_to = self.sock.gettimeout()
        if timeout is not None:
            self.sock.settimeout(timeout)
        try:
            try:
                data = self.sock.recv(4096)
            except (socket.timeout, TimeoutError):
                return b""
            except OSError:
                return b""
            # 追加: カーネルバッファに残りがあれば全部吸い出す (ノンブロッキング)
            if data:
                self.sock.settimeout(0.0)
                try:
                    while True:
                        try:
                            more = self.sock.recv(65536)
                        except (BlockingIOError, socket.timeout, TimeoutError):
                            break
                        except OSError:
                            break
                        if not more:
                            break
                        data += more
                        if len(data) > 1_000_000:  # 安全上限 1MB
                            break
                except Exception:
                    pass
        finally:
            self.sock.settimeout(old_to)
        self._dbg("RAW_RECV", data)
        clean = self._strip_iac(data)
        if clean:
            self._dbg("CLEAN_RECV", clean)
        return clean

    def _strip_iac(self, data: bytes) -> bytes:
        """IAC コマンドを処理し、クリーンなデータのみ返す"""
        clean = b""
        i = 0
        while i < len(data):
            if data[i:i+1] == IAC:
                if i + 1 >= len(data):
                    break
                cmd = data[i+1:i+2]
                if cmd in (DO, DONT):
                    if i + 2 < len(data):
                        opt = data[i+2:i+3]
                        try:
                            self.sock.sendall(IAC + WONT + opt)
                        except Exception:
                            pass
                    i += 3
                elif cmd in (WILL, WONT):
                    if i + 2 < len(data):
                        opt = data[i+2:i+3]
                        try:
                            self.sock.sendall(IAC + DONT + opt)
                        except Exception:
                            pass
                    i += 3
                elif cmd == SB:
                    se_pos = data.find(IAC + SE, i)
                    if se_pos >= 0:
                        i = se_pos + 2
                    else:
                        break
                elif cmd == IAC:
                    clean += IAC
                    i += 2
                else:
                    i += 2
            else:
                clean += data[i:i+1]
                i += 1
        return clean

    def write(self, data: bytes):
        """送信"""
        self._dbg("SEND", data)
        self.sock.sendall(data)

    def read_until(self, patterns: list[bytes], timeout: float = 15) -> tuple[int, bytes]:
        """
        patterns のいずれかが buf 内に見つかるまで読み取る。
        戻り値: (見つかったパターンのインデックス, 読み取ったデータ全体)
                 タイムアウト時は (-1, 読み取ったデータ)
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            for idx, pat in enumerate(patterns):
                if pat in self._buf:
                    pos = self._buf.find(pat)
                    data = self._buf[:pos + len(pat)]
                    self._buf = self._buf[pos + len(pat):]
                    self._dbg("READ_UNTIL_MATCH", data)
                    self._dbg("BUF_REMAIN", self._buf[:100])
                    return (idx, data)
            remaining = max(0.1, deadline - time.time())
            chunk = self._recv(timeout=min(remaining, 2.0))
            if chunk:
                self._buf += chunk
            else:
                time.sleep(0.1)
        data = self._buf
        self._buf = b""
        self._dbg("READ_UNTIL_TIMEOUT", data)
        return (-1, data)

    def read_all_available(self, wait: float = 1.0) -> bytes:
        """現在バッファにあるデータ + 短時間待って追加データを返す"""
        deadline = time.time() + wait
        while time.time() < deadline:
            chunk = self._recv(timeout=0.3)
            if chunk:
                self._buf += chunk
            else:
                time.sleep(0.1)
        data = self._buf
        self._buf = b""
        return data

    def read_until_prompt(self, timeout: float = 15) -> bytes:
        """プロンプト (> または #) が来るまで読む。
        --More-- が検出されたらスペースを送ってページ送りする。"""
        deadline = time.time() + timeout
        while time.time() < deadline:
            # --More-- 検出 → スペース送信でページ送り
            if b"--More--" in self._buf:
                # --More-- プロンプトを除去
                self._buf = self._buf.replace(b"--More--", b"")
                # \x08 (BS) で --More-- を消す制御文字も除去
                self._buf = self._buf.replace(b"\x08", b"")
                try:
                    self.sock.sendall(b" ")
                except Exception:
                    pass
                time.sleep(0.5)
                # タイムアウト延長（ページ送りのたびに猶予を追加）
                deadline = max(deadline, time.time() + 10)
                continue

            text = self._buf.decode("utf-8", errors="replace")
            for ending in (">", "#"):
                lines = text.split("\n")
                for line in lines:
                    s = line.rstrip()
                    if s.endswith(ending) and 0 < len(s) < 80:
                        time.sleep(0.3)
                        extra = self._recv(timeout=0.3)
                        data = self._buf + extra
                        self._buf = b""
                        return data
            remaining = max(0.1, deadline - time.time())
            chunk = self._recv(timeout=min(remaining, 1.0))
            if chunk:
                self._buf += chunk
            else:
                time.sleep(0.1)
        data = self._buf
        self._buf = b""
        return data

    def read_until_idle_or_prompt(self, max_timeout: float = 300,
                                    idle_timeout: float = 3.0) -> bytes:
        """大量出力を確実に受信するための読み取り。
        - プロンプトが検出されたら即座に返す（通常終了）
        - プロンプトが来なくても、idle_timeout 秒間データ着信がなければ終了
          (ログ取得等で出力が途切れたら完了とみなす)
        - max_timeout を超えたらその時点で返す（絶対上限）
        - --More-- 検出時はスペース送信でページ送り
        """
        deadline = time.time() + max_timeout
        last_recv_time = time.time()
        while time.time() < deadline:
            # --More-- ページ送り
            if b"--More--" in self._buf:
                self._buf = self._buf.replace(b"--More--", b"")
                self._buf = self._buf.replace(b"\x08", b"")
                try:
                    self.sock.sendall(b" ")
                except Exception:
                    pass
                time.sleep(0.5)
                last_recv_time = time.time()
                continue

            # プロンプト検出 → 通常終了
            text = self._buf.decode("utf-8", errors="replace")
            prompt_found = False
            for ending in (">", "#"):
                lines = text.split("\n")
                for line in lines:
                    s = line.rstrip()
                    if s.endswith(ending) and 0 < len(s) < 80:
                        prompt_found = True
                        break
                if prompt_found:
                    break
            if prompt_found:
                time.sleep(0.3)
                extra = self._recv(timeout=0.3)
                data = self._buf + extra
                self._buf = b""
                return data

            # 受信試行 (短めに)
            chunk = self._recv(timeout=0.5)
            if chunk:
                self._buf += chunk
                last_recv_time = time.time()
            else:
                # アイドル時間チェック (最低1件はデータ受信済みであることを確認)
                idle = time.time() - last_recv_time
                if idle >= idle_timeout and len(self._buf) > 0:
                    # データ着信が idle_timeout 秒以上停止 → 完了とみなす
                    data = self._buf
                    self._buf = b""
                    return data
                time.sleep(0.1)
        # max_timeout 到達
        data = self._buf
        self._buf = b""
        return data


# ============================================================
# SSH クライアント (paramiko ベース)
# ============================================================
# 古いネットワーク機器（ssh-rsa/ssh-dss しか出さない等）への接続互換用
_LEGACY_SSH_KEYS    = ("ssh-rsa", "ssh-dss")
_LEGACY_SSH_KEX     = ("diffie-hellman-group14-sha1",
                       "diffie-hellman-group1-sha1",
                       "diffie-hellman-group-exchange-sha1")
_LEGACY_SSH_CIPHERS = ("aes256-cbc", "aes128-cbc", "3des-cbc")
_LEGACY_SSH_MACS    = ("hmac-sha1", "hmac-sha1-96")


def _relax_ssh_algorithms(transport):
    """モダン優先のまま、対応している旧SSHアルゴリズムを末尾に追加する。

    旧機器（AlliedWare Plus x230, NEC IX 等で ssh-rsa/ssh-dss や旧kex/cipherしか
    出さないもの）への接続互換用。SecurityOptions のセッターは未対応名を弾くので、
    この版で有効な名前だけが安全に追加される。
    ※ paramiko 4.0+ では ssh-rsa/ssh-dss が _key_info から削除済みで追加できないため、
      根本対応は requirements の paramiko>=3.4,<4 ピン留めが必須（本処理は上乗せ）。
    """
    try:
        so = transport.get_security_options()
    except Exception:
        return
    for attr, extra in (("key_types", _LEGACY_SSH_KEYS),
                        ("kex", _LEGACY_SSH_KEX),
                        ("ciphers", _LEGACY_SSH_CIPHERS),
                        ("digests", _LEGACY_SSH_MACS)):
        try:
            cur = list(getattr(so, attr))
        except Exception:
            continue
        for a in extra:
            if a in cur:
                continue
            try:
                setattr(so, attr, tuple(cur + [a]))   # 無効名はここで例外→skip
                cur.append(a)
            except Exception:
                pass


def _enable_legacy_hostkeys():
    """paramiko 4.0+ で既定から削除された ssh-rsa(SHA-1) ホスト鍵を復活させる。

    RSAKey クラス自体は残っているため、RSAKey.HASHES に ssh-rsa→SHA-1 を足し、
    Transport._key_info / _preferred_keys に ssh-rsa を登録すると、ホスト鍵の
    提示・SHA-1署名検証まで通る（＝「no acceptable host key」が解消）。
    これにより paramiko 5.0 のまま ssh-rsa を出す旧機器（Allied x230 等）へ接続可。
    ※ ssh-dss は DSSKey ごと削除済みで復活不可（その機器のみ paramiko>=3.4,<4 が必要）。
    冪等・best-effort（paramiko 3.x では既に有効なので実質no-op、失敗しても従来通り）。
    """
    if not HAS_PARAMIKO:
        return
    try:
        from paramiko import RSAKey
        hashes_map = getattr(RSAKey, "HASHES", None)
        if hashes_map is not None and "ssh-rsa" not in hashes_map:
            from cryptography.hazmat.primitives import hashes as _ch
            hashes_map["ssh-rsa"] = _ch.SHA1
            hashes_map.setdefault("ssh-rsa-cert-v01@openssh.com", _ch.SHA1)
        ki = getattr(paramiko.Transport, "_key_info", None)
        if isinstance(ki, dict) and "ssh-rsa" not in ki:
            ki["ssh-rsa"] = RSAKey
        pk = list(getattr(paramiko.Transport, "_preferred_keys", ()) or ())
        if "ssh-rsa" not in pk:
            paramiko.Transport._preferred_keys = tuple(pk + ["ssh-rsa"])
    except Exception:
        pass


# インポート時に一度適用（ssh-rsa 機器へ paramiko 5.0 のまま接続できるように）
_enable_legacy_hostkeys()


class SimpleSSH:
    """
    paramiko ベースの SSH クライアント。
    SimpleTelnet と同じインターフェースを提供する。
    """

    def __init__(self, host, port=22, timeout=10,
                 username="", password="", key_filename=None,
                 source_ip: Optional[str] = None):
        if not HAS_PARAMIKO:
            raise RuntimeError(
                "SSH接続には paramiko が必要です。\n"
                "pip install paramiko でインストールしてください。")

        # Transport を直接使用（SSHClient 経由ではレガシーアルゴリズムを追加できない）
        source_address = (source_ip, 0) if source_ip else None
        try:
            sock = socket.create_connection(
                (host, port), timeout=timeout,
                source_address=source_address)
        except OSError as e:
            if source_address is not None and (
                    "requested address" in str(e).lower()
                    or "10049" in str(e)
                    or "cannot assign" in str(e).lower()):
                raise OSError(
                    f"送信元IP {source_ip} をバインドできません。"
                    f"このPCに割り当てられていないIPの可能性があります。"
                    f"(元エラー: {e})") from e
            raise
        _enable_legacy_hostkeys()   # ssh-rsa 復活（paramiko 5.0 のまま旧機器対応）
        self.transport = paramiko.Transport(sock)

        # ネットワーク機器向け: モダン優先のまま、対応する旧アルゴリズム
        # （旧kex/cipher/mac）を末尾に追加して互換性を確保。ssh-rsa は上の
        # _enable_legacy_hostkeys() で復活済み（paramiko 5.0 でも接続可）。
        _relax_ssh_algorithms(self.transport)

        # 認証（ssh-dss のみの機器 × paramiko 4.0+ の場合だけ原因を明示）
        try:
            if key_filename:
                pkey = paramiko.RSAKey.from_private_key_file(
                    key_filename, password=password or None)
                self.transport.connect(username=username, pkey=pkey)
            else:
                self.transport.connect(username=username, password=password)
        except paramiko.SSHException as e:
            msg = str(e).lower()
            # ssh-rsa は復活パッチで対応済み。DSSKey が無い(=4.0+)のに host key 系で
            # 失敗した場合は「ssh-dss のみの機器」の可能性が高いので案内する。
            if (not hasattr(paramiko, "DSSKey")
                    and ("host key" in msg or "incompatible" in msg
                         or "no acceptable" in msg)):
                raise paramiko.SSHException(
                    f"この機器はホスト鍵が ssh-dss のみの可能性があります。"
                    f"paramiko {paramiko.__version__} は ssh-dss 非対応(DSSKey削除済)のため、"
                    f'その機器だけは pip install "paramiko>=3.4,<4" が必要です。'
                    f"（元エラー: {e}）") from e
            raise

        self.channel = self.transport.open_session()
        self.channel.get_pty(width=200, height=50)
        self.channel.invoke_shell()
        self.channel.settimeout(timeout)
        self._buf = b""

    def write(self, data: bytes):
        """データを送信"""
        self.channel.sendall(data)

    def read_until(self, patterns: list, timeout=15) -> tuple:
        """
        いずれかのパターンにマッチするまで読み取る。
        戻り値: (マッチしたインデックス, 読み取ったテキスト)
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            for i, pat in enumerate(patterns):
                if pat in self._buf:
                    idx = self._buf.index(pat) + len(pat)
                    result = self._buf[:idx]
                    self._buf = self._buf[idx:]
                    return (i, result.decode("utf-8", errors="replace"))
            remaining = max(0.1, deadline - time.time())
            self.channel.settimeout(min(remaining, 2.0))
            try:
                chunk = self.channel.recv(65536)
                if chunk:
                    self._buf += chunk
                else:
                    break
            except socket.timeout:
                continue
        result = self._buf
        self._buf = b""
        return (-1, result.decode("utf-8", errors="replace"))

    def read_until_prompt(self, timeout=30) -> bytes:
        """プロンプト（#, >, $）が来るまで読み取る"""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if b"--More--" in self._buf or b"--more--" in self._buf:
                self._buf = self._buf.replace(b"--More--", b"").replace(b"--more--", b"")
                self.channel.sendall(b" ")
                time.sleep(0.3)
                continue

            lines = self._buf.split(b"\n")
            if lines:
                last = lines[-1].strip()
                if last.endswith(b"#") or last.endswith(b">") or last.endswith(b"$"):
                    result = self._buf
                    self._buf = b""
                    return result

            remaining = max(0.1, deadline - time.time())
            self.channel.settimeout(min(remaining, 2.0))
            try:
                chunk = self.channel.recv(65536)
                if chunk:
                    self._buf += chunk
                else:
                    break
            except socket.timeout:
                continue
        result = self._buf
        self._buf = b""
        return result

    def read_until_idle_or_prompt(self, max_timeout: float = 300,
                                    idle_timeout: float = 3.0) -> bytes:
        """大量出力を確実に受信するための読み取り (SSH版)。
        - プロンプトが検出されたら即座に返す
        - idle_timeout 秒間データ着信がなければ終了
        - max_timeout を超えたらその時点で返す
        """
        deadline = time.time() + max_timeout
        last_recv_time = time.time()
        while time.time() < deadline:
            # --More-- ページ送り
            if b"--More--" in self._buf or b"--more--" in self._buf:
                self._buf = self._buf.replace(b"--More--", b"").replace(b"--more--", b"")
                try:
                    self.channel.sendall(b" ")
                except Exception:
                    pass
                time.sleep(0.3)
                last_recv_time = time.time()
                continue

            # プロンプト検出
            lines = self._buf.split(b"\n")
            if lines:
                last = lines[-1].strip()
                if last.endswith(b"#") or last.endswith(b">") or last.endswith(b"$"):
                    result = self._buf
                    self._buf = b""
                    return result

            # 受信試行 (短めに)
            self.channel.settimeout(0.5)
            try:
                chunk = self.channel.recv(65536)
                if chunk:
                    self._buf += chunk
                    last_recv_time = time.time()
                else:
                    # 空バイトが返ったケース:
                    # Paramikoではソケットtimeoutの代わりに空バイトを返すことがあり、
                    # 即break してしまうと大量出力の途中で早期終了してしまう。
                    # 正式なチャネル終了 (closed or EOF フラグ) の時だけ break し、
                    # それ以外は idle_timeout の判定に委ねる。
                    is_really_closed = False
                    try:
                        if getattr(self.channel, "closed", False):
                            is_really_closed = True
                        elif self.channel.eof_received:
                            is_really_closed = True
                    except Exception:
                        pass
                    if is_really_closed:
                        break
                    # 本当には閉じていない → idle 判定へ
                    idle = time.time() - last_recv_time
                    if idle >= idle_timeout and len(self._buf) > 0:
                        result = self._buf
                        self._buf = b""
                        return result
                    time.sleep(0.1)
            except socket.timeout:
                # アイドル時間チェック
                idle = time.time() - last_recv_time
                if idle >= idle_timeout and len(self._buf) > 0:
                    result = self._buf
                    self._buf = b""
                    return result
        result = self._buf
        self._buf = b""
        return result

    def read_all_available(self, wait=1.0) -> bytes:
        """現在バッファにあるデータ＋少し待って受信"""
        time.sleep(wait)
        self.channel.settimeout(0.5)
        try:
            while True:
                chunk = self.channel.recv(65536)
                if not chunk:
                    break
                self._buf += chunk
        except (socket.timeout, OSError):
            pass
        result = self._buf
        self._buf = b""
        return result

    def close(self):
        """接続を閉じる"""
        try:
            self.channel.close()
        except Exception:
            pass
        try:
            self.transport.close()
        except Exception:
            pass


# ============================================================
# Telnet / SSH ワーカー
# ============================================================
class TelnetWorker:
    """ネットワーク機器にTelnet/SSH接続してコマンドを実行（マルチベンダー対応）"""

    @staticmethod
    def execute(dev: DeviceConfig, callback=None, global_source_ip: str = "",
                 ping_check: bool = False, ping_timeout: int = 2,
                 backup_mode: str = "off",
                 log_mode: str = "off",
                 tech_mode: str = "off",
                 info_mode: str = "off",
                 route_mode: str = "off",
                 fdb_mode: str = "off",
                 source: str = "manual") -> dict:
        """
        機器に接続してコマンドを実行し結果を返す。
        global_source_ip は全般設定のデフォルト送信元IP（dev.source_ip が空のときに使用）。
        ping_check=True なら事前に ICMP ping で疎通確認し、応答なしなら即エラーを返す。
        backup_mode: "off"|"always"|"daily"|"weekly"|"monthly" - running-config バックアップ頻度
        log_mode:    同上 - システムログ (show log 等) の取得頻度
        tech_mode:   同上 - 詳細ログ (show tech-support 等) の取得頻度
        info_mode:   同上 - 診断情報 (show system, show int brief 等) の取得頻度
        route_mode:  同上 - ルートテーブル (show ip route 等) の取得頻度
        fdb_mode:    同上 - FDB/MACアドレステーブル (show mac-address-table 等) の取得頻度
        """
        proto = getattr(dev, "protocol", "telnet") or "telnet"
        # 送信元IP解決
        effective_src = _resolve_source_ip(getattr(dev, "source_ip", ""), global_source_ip)
        result = {
            "device": dev.name,
            "host": dev.host,
            "vendor": dev.vendor,
            "protocol": proto,
            "status": "error",
            "output": "",
            "error": "",
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "elapsed": 0.0,
            "backup": None,  # config バックアップ結果 (None = 実行しなかった)
            "syslog": None,  # システムログ取得結果 (None = 実行しなかった)
            "techlog": None, # tech-support 取得結果 (None = 実行しなかった)
            "infolog": None, # 診断情報取得結果 (None = 実行しなかった)
        }

        # --- Ping 先行チェック ---
        if ping_check:
            t_ping_start = time.time()
            if callback:
                callback(f"  [{dev.name}] Ping確認中 ({dev.host})...")
            alive = ping_host(dev.host, timeout_sec=ping_timeout)
            if not alive:
                result["error"] = f"Ping応答なし (host={dev.host}, timeout={ping_timeout}s)"
                result["elapsed"] = round(time.time() - t_ping_start, 2)
                if callback:
                    callback(f"  [{dev.name}] ⚠ Ping応答なし → スキップ")
                return result

        tn = None
        t_start = time.time()
        try:
            if callback:
                proto_label = "SSH" if proto == "ssh" else "Telnet"
                src_suffix = f" [src={effective_src}]" if effective_src else ""
                callback(f"  [{dev.name}] {dev.host}:{dev.port} に{proto_label}接続中...{src_suffix}")

            if proto == "ssh":
                # --- SSH 接続 (認証は paramiko が処理) ---
                tn = SimpleSSH(
                    dev.host, dev.port, timeout=TELNET_TIMEOUT,
                    username=dev.username, password=dev.password,
                    source_ip=effective_src,
                )
                # SSH は接続時に認証完了。初期プロンプト待ち
                time.sleep(1)
                tn.read_all_available(wait=1.0)
                # プロンプト種別を確認
                tn.write(b"\r\n")
                idx3, _ = tn.read_until([b">", b"#", b"$"], timeout=READ_TIMEOUT)

            else:
                # --- Telnet 接続 ---
                tn = SimpleTelnet(dev.host, dev.port, timeout=TELNET_TIMEOUT,
                                  source_ip=effective_src)

                # ログインシーケンス
                idx, text = tn.read_until(
                    [b"login:", b"Login:", b"Username:", b"username:", b">", b"#"],
                    timeout=READ_TIMEOUT
                )

                if idx in (0, 1, 2, 3):
                    tn.write(dev.username.encode("ascii") + b"\r\n")
                    time.sleep(0.5)
                    idx2, text2 = tn.read_until(
                        [b"Password:", b"password:"], timeout=READ_TIMEOUT
                    )
                    if idx2 >= 0:
                        tn.write(dev.password.encode("ascii") + b"\r\n")
                        time.sleep(1)

                # プロンプト待ち
                idx3, text3 = tn.read_until(
                    [b">", b"#"], timeout=READ_TIMEOUT
                )

            # --- 以降は共通処理 (Telnet / SSH) ---

            # enable モードに昇格（> プロンプトの場合のみ試行）
            vendor_def = VENDORS.get(dev.vendor, VENDORS["allied_telesis"])
            enable_cmd = vendor_def.get("enable_cmd", "")
            if idx3 == 0 and enable_cmd:
                tn.write(enable_cmd.encode("ascii") + b"\r\n")
                time.sleep(0.5)
                idx_en, _ = tn.read_until(
                    [b"Password:", b"password:", b"#", b">"], timeout=READ_TIMEOUT
                )
                if idx_en in (0, 1):
                    # パスワードを求められた
                    pw = dev.enable_password or ""
                    tn.write(pw.encode("ascii") + b"\r\n")
                    time.sleep(1)
                    tn.read_until([b"#", b">"], timeout=READ_TIMEOUT)

            if callback:
                callback(f"  [{dev.name}] ページング無効化...")

            # ベンダー別ページング無効化コマンド
            paging_cmd = vendor_def.get("paging_off", "terminal length 0")
            for pcmd in paging_cmd.split("\n"):
                pcmd = pcmd.strip()
                if pcmd:
                    tn.write(pcmd.encode("ascii") + b"\r\n")
                    time.sleep(0.5)
                    tn.read_until_prompt(timeout=READ_TIMEOUT)
            # バッファ完全クリア（残留データ排除）
            time.sleep(0.5)
            tn.read_all_available(wait=1.0)

            # コマンド実行（複数コマンド対応: 改行区切り）
            commands = [c.strip() for c in dev.command.split("\n") if c.strip()]
            if not commands:
                commands = [dev.command.strip()]

            # NEC IX 救済: 既存登録機器が古いコマンド("show interface"単体)を保存している場合でも
            # 内蔵スイッチHUBのポート個別カウンター(show device)を必ず取得する。
            # ユーザーが明示的に "show device" を含めている場合は尊重して追加しない。
            if dev.vendor == "nec_ix":
                if not any("show device" in c.lower() for c in commands):
                    commands.append("show device GigaEthernet2")

            # FortiGate 特殊処理: 引数なしの "diagnose hardware deviceinfo nic" または
            # "diagnose netlink interface list" を検出したら、NIC一覧を取得して各NIC個別に展開
            if dev.vendor == "fortigate":
                NIC_PROBE_CMDS = {
                    "diagnose hardware deviceinfo nic",
                    "diag hardware deviceinfo nic",
                }
                NETLINK_PROBE_CMDS = {
                    "diagnose netlink interface list",
                    "diag netlink interface list",
                }

                # ステップ1: NIC一覧をまず取得（hardware deviceinfo nic を優先）
                nic_names = []
                probe_cmd = None
                for cmd in commands:
                    if cmd.strip() in NIC_PROBE_CMDS:
                        probe_cmd = cmd.strip()
                        break
                if probe_cmd:
                    if callback:
                        callback(f"  [{dev.name}] FortiGate NIC一覧を取得中...")
                    tn.write(probe_cmd.encode("ascii") + b"\r\n")
                    time.sleep(COMMAND_WAIT)
                    nic_list_output = tn.read_until_prompt(timeout=30)
                    nic_list_decoded = nic_list_output.decode("utf-8", errors="replace")
                    in_nic_section = False
                    for line in nic_list_decoded.splitlines():
                        line_stripped = line.strip()
                        if "following NICs" in line or "available" in line_stripped.lower():
                            in_nic_section = True
                            continue
                        if in_nic_section:
                            if (line_stripped
                                    and not line_stripped.endswith("#")
                                    and not line_stripped.endswith("$")
                                    and not line_stripped.endswith(">")
                                    and " " not in line_stripped
                                    and not line_stripped.startswith("diag")
                                    and len(line_stripped) < 40):
                                nic_names.append(line_stripped)
                    if nic_names and callback:
                        callback(f"  [{dev.name}] NIC {len(nic_names)}個 を検出: {', '.join(nic_names[:5])}{'...' if len(nic_names) > 5 else ''}")

                # ステップ2: コマンドを展開
                expanded = []
                for cmd in commands:
                    cmd_normalized = cmd.strip()
                    if cmd_normalized in NIC_PROBE_CMDS:
                        # hardware deviceinfo nic → 各NICに展開
                        if nic_names:
                            for nic in nic_names:
                                expanded.append(f"{cmd_normalized} {nic}")
                        else:
                            expanded.append(cmd)  # フォールバック
                    elif cmd_normalized in NETLINK_PROBE_CMDS:
                        # netlink interface list → 各NICに展開
                        if nic_names:
                            for nic in nic_names:
                                expanded.append(f"{cmd_normalized} {nic}")
                        else:
                            expanded.append(cmd)  # フォールバック
                    else:
                        expanded.append(cmd)
                commands = expanded

            # Yamaha 特殊処理: "show status lan1" のみが設定されている場合、
            # LAN1〜LAN8 の総当たりに自動展開（複数行の場合はユーザー設定を尊重）
            if dev.vendor == "yamaha" and len(commands) == 1:
                single = commands[0].strip().lower()
                # "show status lan1" パターンのみ自動展開
                if re.match(r'^show\s+status\s+lan\d+$', single):
                    if callback:
                        callback(f"  [{dev.name}] Yamaha LAN1〜LAN8 を自動展開")
                    commands = [f"show status lan{i}" for i in range(1, 9)]

            # 富士通 Si-R 特殊処理: "show status ether 0" のみが設定されている場合、
            # ether 0〜7 の総当たりに自動展開
            if dev.vendor == "fujitsu_sir" and len(commands) == 1:
                single = commands[0].strip().lower()
                if re.match(r'^show\s+status\s+ether\s+\d+$', single):
                    if callback:
                        callback(f"  [{dev.name}] 富士通 Si-R ether 0〜7 を自動展開")
                    commands = [f"show status ether {i}" for i in range(0, 8)]

            cmd_set = set(commands)  # エコー除去用

            if callback:
                if len(commands) > 1:
                    callback(f"  [{dev.name}] コマンド実行: {len(commands)}個")
                else:
                    callback(f"  [{dev.name}] コマンド実行: {commands[0]}")

            all_cleaned = []
            # ページング無効化コマンドもエコー除去対象に追加
            paging_cmds = set()
            for pc in vendor_def.get("paging_off", "").split("\n"):
                pc = pc.strip()
                if pc:
                    paging_cmds.add(pc)

            for cmd in commands:
                tn.write(cmd.encode("ascii") + b"\r\n")
                time.sleep(COMMAND_WAIT)

                output = tn.read_until_prompt(timeout=60)
                decoded = output.decode("utf-8", errors="replace")

                # FortiGate: NIC個別コマンドの場合、マーカーを先頭に挿入して境界を明示
                if dev.vendor == "fortigate":
                    # hardware deviceinfo nic <port>
                    m = re.match(r'^diag(?:nose)?\s+hardware\s+deviceinfo\s+nic\s+(\S+)$', cmd.strip())
                    if m:
                        nic_name = m.group(1)
                        all_cleaned.append(f"### PORT: {nic_name} ###")
                    # netlink interface list <port>
                    m = re.match(r'^diag(?:nose)?\s+netlink\s+interface\s+list\s+(\S+)$', cmd.strip())
                    if m:
                        nic_name = m.group(1)
                        all_cleaned.append(f"### PORT: {nic_name} ###")

                for line in decoded.splitlines():
                    stripped = line.strip()
                    if stripped in cmd_set or stripped in paging_cmds:
                        continue
                    if stripped.endswith("#") and len(stripped) < 80:
                        continue
                    if stripped.endswith(">") and len(stripped) < 80:
                        continue
                    if stripped == "terminal length 0":
                        continue
                    clean_line = re.sub(r'[\x00\x08]', '', line)
                    all_cleaned.append(clean_line)

            result["output"] = "\n".join(all_cleaned).strip()
            result["status"] = "ok"
            result["elapsed"] = round(time.time() - t_start, 1)

            if callback:
                callback(f"  [{dev.name}] ✔ 取得完了 ({result['elapsed']}秒)")

            # --- running-config バックアップ (カウンター取得が成功した機器のみ) ---
            if backup_mode and backup_mode != "off":
                if ConfigBackupManager.should_backup_now(
                        dev.name, dev.host, backup_mode, source):
                    vendor_def = VENDORS.get(dev.vendor, {})
                    backup_cmd = vendor_def.get("backup_command", "")
                    if backup_cmd:
                        try:
                            if callback:
                                callback(f"  [{dev.name}] 💾 config バックアップ中...")
                            tn.write(backup_cmd.encode("ascii") + b"\r\n")
                            time.sleep(COMMAND_WAIT)
                            # FortiGate / Juniper 等は config が非常に大きいため
                            # ベンダーに応じてタイムアウトを調整する
                            _large_config_vendors = {
                                "fortigate", "fortiswitch", "juniper", "paloalto"}
                            if dev.vendor in _large_config_vendors:
                                _cfg_timeout = READ_TIMEOUT * 20  # 300秒
                            else:
                                _cfg_timeout = READ_TIMEOUT * 3   # 45秒
                            # config は大きいのでアイドル検知付き読み取りを使用
                            raw_cfg = tn.read_until_idle_or_prompt(
                                max_timeout=_cfg_timeout,
                                idle_timeout=8.0)
                            cfg_text = ConfigBackupManager._decode_robust(raw_cfg)
                            cfg_clean = ConfigBackupManager._clean_config_output(
                                cfg_text, backup_cmd)
                            # cfg_clean が空または極端に短い場合は
                            # クリーニングなしの decoded テキストで保存を試みる
                            if len(cfg_clean.strip()) < 10 and len(cfg_text.strip()) > 10:
                                cfg_clean = cfg_text.strip() + "\n"
                                if callback:
                                    callback(f"  [{dev.name}] ⚠ config クリーニングで本文が失われたため生テキストで保存")
                            binfo = ConfigBackupManager.save(
                                dev.name, dev.host, proto, cfg_clean,
                                group=getattr(dev, "group", ""),
                                source=source)
                            result["backup"] = binfo
                            if callback:
                                if binfo.get("saved"):
                                    if binfo.get("is_first"):
                                        callback(f"  [{dev.name}] ✔ config バックアップ (初回 {binfo['size']:,} bytes)")
                                    elif binfo.get("changed"):
                                        callback(
                                            f"  [{dev.name}] ⚠ config 変更検知 "
                                            f"(+{binfo['added']}行 -{binfo['removed']}行)")
                                    else:
                                        callback(f"  [{dev.name}] ✔ config バックアップ (変更なし)")
                                elif binfo.get("error"):
                                    callback(f"  [{dev.name}] ✘ config バックアップ失敗: {binfo['error']}")
                        except Exception as be:
                            result["backup"] = {"saved": False, "error": str(be),
                                                 "changed": False,
                                                 "added": 0, "removed": 0}
                            if callback:
                                callback(f"  [{dev.name}] ✘ config バックアップ失敗: {be}")

            # --- システムログ取得 (show log / show logging 等) ---
            if log_mode and log_mode != "off":
                _do_log, _why_log = DeviceLogManager.should_retrieve_now_reason(
                    "log", dev.name, dev.host, log_mode, source)
                if callback:
                    callback(f"  [{dev.name}] 📜 ログ取得判定: {_why_log}")
                if _do_log:
                    vendor_def = VENDORS.get(dev.vendor, {})
                    log_cmd = vendor_def.get("log_command", "")
                    if log_cmd:
                        try:
                            if callback:
                                callback(f"  [{dev.name}] 📜 システムログ取得中...")
                            # 複数行コマンド対応 (FortiGate の execute log filter など)
                            # \n または \\n のどちらでも分割可能
                            sub_cmds = [
                                c.strip() for c in
                                log_cmd.replace("\\n", "\n").split("\n")
                                if c.strip()]
                            raw_chunks = []
                            for i, sub in enumerate(sub_cmds):
                                tn.write(sub.encode("ascii") + b"\r\n")
                                time.sleep(COMMAND_WAIT)
                                # 最後のコマンドが実際のログ出力コマンドなので、
                                # アイドル検知付きの読み取りに切り替え。
                                # プロンプトが来たら即終了、来なければデータ着信が
                                # 3秒間停止した時点で完了扱い。max 120秒。
                                is_final = (i == len(sub_cmds) - 1)
                                if is_final:
                                    chunk = tn.read_until_idle_or_prompt(
                                        max_timeout=READ_TIMEOUT * 8,  # 120秒
                                        idle_timeout=10.0)
                                else:
                                    # 前半のfilter設定系は短いタイムアウト
                                    chunk = tn.read_until_prompt(timeout=READ_TIMEOUT)
                                raw_chunks.append(chunk if isinstance(chunk, bytes)
                                                  else str(chunk).encode("utf-8", errors="replace"))
                            raw_log = b"".join(raw_chunks)
                            log_text = ConfigBackupManager._decode_robust(raw_log)
                            # クリーンアップは最終コマンド(実ログ取得)を基準にする
                            final_cmd = sub_cmds[-1] if sub_cmds else log_cmd
                            log_clean = DeviceLogManager._clean_log_output(
                                log_text, final_cmd)
                            linfo = DeviceLogManager.save(
                                "log", dev.name, dev.host, proto, log_clean,
                                group=getattr(dev, "group", ""), source=source)
                            result["syslog"] = linfo
                            if callback:
                                if linfo.get("saved"):
                                    delta = linfo.get("line_delta", 0)
                                    if linfo.get("is_first"):
                                        callback(f"  [{dev.name}] ✔ システムログ取得 (初回 {linfo['lines']}行)")
                                    elif delta > 0:
                                        callback(f"  [{dev.name}] ✔ システムログ取得 ({linfo['lines']}行, 前回比 +{delta}行)")
                                    elif delta < 0:
                                        callback(f"  [{dev.name}] ✔ システムログ取得 ({linfo['lines']}行, 前回比 {delta}行)")
                                    else:
                                        callback(f"  [{dev.name}] ✔ システムログ取得 ({linfo['lines']}行, 変化なし)")
                                elif linfo.get("error"):
                                    callback(f"  [{dev.name}] ✘ システムログ取得失敗: {linfo['error']}")
                        except Exception as le:
                            result["syslog"] = {"saved": False,
                                                 "error": str(le), "lines": 0,
                                                 "line_delta": 0}
                            if callback:
                                callback(f"  [{dev.name}] ✘ システムログ取得失敗: {le}")

            # --- 診断情報取得 (show system / show int brief 等) ---
            if info_mode and info_mode != "off":
                if DeviceLogManager.should_retrieve_now(
                        "info", dev.name, dev.host, info_mode, source):
                    vendor_def = VENDORS.get(dev.vendor, {})
                    info_cmd = vendor_def.get("info_command", "")
                    if info_cmd:
                        try:
                            if callback:
                                callback(f"  [{dev.name}] 🔍 診断情報取得中...")
                            # 複数行コマンドを逐次実行して結果を結合
                            sub_cmds = [
                                c.strip() for c in
                                info_cmd.replace("\\n", "\n").split("\n")
                                if c.strip()]
                            # 各コマンドの結果をセパレータ付きで連結
                            info_parts = []
                            for sub in sub_cmds:
                                tn.write(sub.encode("ascii") + b"\r\n")
                                time.sleep(COMMAND_WAIT)
                                chunk = tn.read_until_idle_or_prompt(
                                    max_timeout=READ_TIMEOUT * 4,  # 60秒/コマンド
                                    idle_timeout=10.0)
                                chunk_b = chunk if isinstance(chunk, bytes) else \
                                    str(chunk).encode("utf-8", errors="replace")
                                chunk_text = ConfigBackupManager._decode_robust(chunk_b)
                                chunk_clean = ConfigBackupManager._clean_config_output(
                                    chunk_text, sub)
                                # コマンドごとのヘッダーを付けて記録
                                info_parts.append(
                                    f"\n{'='*60}\n"
                                    f"# {sub}\n"
                                    f"{'='*60}\n"
                                    f"{chunk_clean}")
                            info_all = "".join(info_parts).strip() + "\n"
                            # ファイル頭にメタ情報を追加
                            header = (
                                f"{'='*60}\n"
                                f"診断情報取得 — {dev.name} ({dev.host})\n"
                                f"日時: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                                f"ベンダー: {dev.vendor}\n"
                                f"プロトコル: {proto}\n"
                                f"コマンド数: {len(sub_cmds)}\n"
                                f"{'='*60}\n")
                            info_full = header + info_all
                            iinfo = DeviceLogManager.save(
                                "info", dev.name, dev.host, proto, info_full,
                                group=getattr(dev, "group", ""))
                            result["infolog"] = iinfo
                            if callback:
                                if iinfo.get("saved"):
                                    size_kb = iinfo.get("size", 0) / 1024
                                    callback(f"  [{dev.name}] ✔ 診断情報取得 "
                                             f"({len(sub_cmds)}件のコマンド, {size_kb:.1f} KB)")
                                elif iinfo.get("error"):
                                    callback(f"  [{dev.name}] ✘ 診断情報取得失敗: {iinfo['error']}")
                        except Exception as ie:
                            result["infolog"] = {"saved": False,
                                                  "error": str(ie), "lines": 0,
                                                  "line_delta": 0}
                            if callback:
                                callback(f"  [{dev.name}] ✘ 診断情報取得失敗: {ie}")

            # --- 詳細ログ取得 (show tech-support 等) ---
            if tech_mode and tech_mode != "off":
                if DeviceLogManager.should_retrieve_now(
                        "tech", dev.name, dev.host, tech_mode, source):
                    vendor_def = VENDORS.get(dev.vendor, {})
                    tech_cmd = vendor_def.get("tech_command", "")
                    if tech_cmd:
                        try:
                            if callback:
                                callback(f"  [{dev.name}] 📋 詳細ログ (tech-support) 取得中...")
                            # 複数行コマンド対応
                            sub_cmds = [
                                c.strip() for c in
                                tech_cmd.replace("\\n", "\n").split("\n")
                                if c.strip()]
                            raw_chunks = []
                            for i, sub in enumerate(sub_cmds):
                                tn.write(sub.encode("ascii") + b"\r\n")
                                time.sleep(COMMAND_WAIT)
                                is_final = (i == len(sub_cmds) - 1)
                                if is_final:
                                    # tech-support は膨大になり得るので max 300秒、
                                    # アイドル 5秒で完了判定 (出力の間に小休止がある機種対応)
                                    chunk = tn.read_until_idle_or_prompt(
                                        max_timeout=READ_TIMEOUT * 20,  # 300秒
                                        idle_timeout=5.0)
                                else:
                                    chunk = tn.read_until_prompt(timeout=READ_TIMEOUT)
                                raw_chunks.append(chunk if isinstance(chunk, bytes)
                                                  else str(chunk).encode("utf-8", errors="replace"))
                            raw_tech = b"".join(raw_chunks)
                            tech_text = ConfigBackupManager._decode_robust(raw_tech)
                            final_cmd = sub_cmds[-1] if sub_cmds else tech_cmd
                            tech_clean = DeviceLogManager._clean_log_output(
                                tech_text, final_cmd)
                            tinfo = DeviceLogManager.save(
                                "tech", dev.name, dev.host, proto, tech_clean,
                                group=getattr(dev, "group", ""), source=source)
                            result["techlog"] = tinfo
                            if callback:
                                if tinfo.get("saved"):
                                    size_kb = tinfo.get("size", 0) / 1024
                                    callback(f"  [{dev.name}] ✔ 詳細ログ取得 ({size_kb:.1f} KB, {tinfo['lines']}行)")
                                elif tinfo.get("error"):
                                    callback(f"  [{dev.name}] ✘ 詳細ログ取得失敗: {tinfo['error']}")
                        except Exception as te:
                            result["techlog"] = {"saved": False,
                                                  "error": str(te), "lines": 0,
                                                  "line_delta": 0}
                            if callback:
                                callback(f"  [{dev.name}] ✘ 詳細ログ取得失敗: {te}")

            # --- ルートテーブル取得 (show ip route 等) ---
            if route_mode and route_mode != "off":
                if DeviceLogManager.should_retrieve_now(
                        "route", dev.name, dev.host, route_mode, source):
                    vendor_def = VENDORS.get(dev.vendor, {})
                    route_cmd = vendor_def.get("route_command", "")
                    if route_cmd:
                        try:
                            if callback:
                                callback(f"  [{dev.name}] 🗺 ルートテーブル取得中...")
                            sub_cmds = [
                                c.strip() for c in
                                route_cmd.replace("\\n", "\n").split("\n")
                                if c.strip()]
                            route_parts = []
                            for sub in sub_cmds:
                                tn.write(sub.encode("ascii") + b"\r\n")
                                time.sleep(COMMAND_WAIT)
                                chunk = tn.read_until_idle_or_prompt(
                                    max_timeout=READ_TIMEOUT * 4,
                                    idle_timeout=5.0)
                                chunk_b = chunk if isinstance(chunk, bytes) else \
                                    str(chunk).encode("utf-8", errors="replace")
                                chunk_text = ConfigBackupManager._decode_robust(chunk_b)
                                chunk_clean = ConfigBackupManager._clean_config_output(
                                    chunk_text, sub)
                                route_parts.append(
                                    f"\n{'='*60}\n"
                                    f"# {sub}\n"
                                    f"{'='*60}\n"
                                    f"{chunk_clean}")
                            route_all = "".join(route_parts).strip() + "\n"
                            header = (
                                f"{'='*60}\n"
                                f"ルートテーブル取得 — {dev.name} ({dev.host})\n"
                                f"日時: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                                f"ベンダー: {dev.vendor}\n"
                                f"プロトコル: {proto}\n"
                                f"{'='*60}\n")
                            rinfo = DeviceLogManager.save(
                                "route", dev.name, dev.host, proto,
                                header + route_all,
                                group=getattr(dev, "group", ""))
                            result["routelog"] = rinfo
                            if callback:
                                if rinfo.get("saved"):
                                    size_kb = rinfo.get("size", 0) / 1024
                                    callback(f"  [{dev.name}] ✔ ルートテーブル取得 ({size_kb:.1f} KB)")
                                elif rinfo.get("error"):
                                    callback(f"  [{dev.name}] ✘ ルートテーブル取得失敗: {rinfo['error']}")
                        except Exception as re_:
                            result["routelog"] = {"saved": False,
                                                   "error": str(re_), "lines": 0,
                                                   "line_delta": 0}
                            if callback:
                                callback(f"  [{dev.name}] ✘ ルートテーブル取得失敗: {re_}")

            # --- FDB/MACアドレステーブル取得 (show mac-address-table 等) ---
            if fdb_mode and fdb_mode != "off":
                if DeviceLogManager.should_retrieve_now(
                        "fdb", dev.name, dev.host, fdb_mode, source):
                    vendor_def = VENDORS.get(dev.vendor, {})
                    fdb_cmd = vendor_def.get("fdb_command", "")
                    if fdb_cmd:
                        try:
                            if callback:
                                callback(f"  [{dev.name}] 📋 FDB/MACテーブル取得中...")
                            sub_cmds = [
                                c.strip() for c in
                                fdb_cmd.replace("\\n", "\n").split("\n")
                                if c.strip()]
                            fdb_parts = []
                            for sub in sub_cmds:
                                tn.write(sub.encode("ascii") + b"\r\n")
                                time.sleep(COMMAND_WAIT)
                                chunk = tn.read_until_idle_or_prompt(
                                    max_timeout=READ_TIMEOUT * 4,
                                    idle_timeout=5.0)
                                chunk_b = chunk if isinstance(chunk, bytes) else \
                                    str(chunk).encode("utf-8", errors="replace")
                                chunk_text = ConfigBackupManager._decode_robust(chunk_b)
                                chunk_clean = ConfigBackupManager._clean_config_output(
                                    chunk_text, sub)
                                fdb_parts.append(
                                    f"\n{'='*60}\n"
                                    f"# {sub}\n"
                                    f"{'='*60}\n"
                                    f"{chunk_clean}")
                            fdb_all = "".join(fdb_parts).strip() + "\n"
                            header = (
                                f"{'='*60}\n"
                                f"FDB/MACアドレステーブル取得 — {dev.name} ({dev.host})\n"
                                f"日時: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                                f"ベンダー: {dev.vendor}\n"
                                f"プロトコル: {proto}\n"
                                f"{'='*60}\n")
                            finfo = DeviceLogManager.save(
                                "fdb", dev.name, dev.host, proto,
                                header + fdb_all,
                                group=getattr(dev, "group", ""))
                            result["fdblog"] = finfo
                            if callback:
                                if finfo.get("saved"):
                                    size_kb = finfo.get("size", 0) / 1024
                                    callback(f"  [{dev.name}] ✔ FDB/MACテーブル取得 ({size_kb:.1f} KB)")
                                elif finfo.get("error"):
                                    callback(f"  [{dev.name}] ✘ FDB/MACテーブル取得失敗: {finfo['error']}")
                        except Exception as fe:
                            result["fdblog"] = {"saved": False,
                                                 "error": str(fe), "lines": 0,
                                                 "line_delta": 0}
                            if callback:
                                callback(f"  [{dev.name}] ✘ FDB/MACテーブル取得失敗: {fe}")

        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError) as e:
            result["elapsed"] = round(time.time() - t_start, 1)
            result["error"] = f"接続断: {e}"
            result["error_type"] = "disconnect"
            if callback:
                callback(f"  [{dev.name}] ⚠ 接続断: 通信が切断されました ({result['elapsed']}秒)")
                callback(f"  [{dev.name}]    詳細: {e}")
        except socket.timeout as e:
            result["elapsed"] = round(time.time() - t_start, 1)
            result["error"] = f"タイムアウト: {e}"
            result["error_type"] = "timeout"
            if callback:
                callback(f"  [{dev.name}] ⚠ タイムアウト: 応答がありません ({result['elapsed']}秒)")
        except EOFError as e:
            result["elapsed"] = round(time.time() - t_start, 1)
            result["error"] = f"接続終了(EOF): {e}"
            result["error_type"] = "eof"
            if callback:
                callback(f"  [{dev.name}] ⚠ 接続終了: 相手側からセッションが切断されました ({result['elapsed']}秒)")
        except OSError as e:
            # ConnectionRefusedError, NetworkUnreachable, HostUnreachable など
            result["elapsed"] = round(time.time() - t_start, 1)
            err_name = type(e).__name__
            result["error"] = f"{err_name}: {e}"
            result["error_type"] = "network"
            if callback:
                callback(f"  [{dev.name}] ✘ ネットワークエラー: {err_name} ({result['elapsed']}秒)")
                callback(f"  [{dev.name}]    詳細: {e}")
        except Exception as e:
            result["elapsed"] = round(time.time() - t_start, 1)
            err_name = type(e).__name__
            msg = str(e)
            result["error"] = msg
            # paramiko の SSHException, AuthenticationException 等を判別
            if "auth" in err_name.lower() or "auth" in msg.lower() or "password" in msg.lower():
                result["error_type"] = "auth"
                if callback:
                    callback(f"  [{dev.name}] ✘ 認証失敗: {msg} ({result['elapsed']}秒)")
            elif "SSHException" in err_name or "ssh" in err_name.lower():
                result["error_type"] = "ssh"
                if callback:
                    callback(f"  [{dev.name}] ✘ SSHエラー: {msg} ({result['elapsed']}秒)")
            else:
                result["error_type"] = "other"
                if callback:
                    callback(f"  [{dev.name}] ✘ エラー: {msg} ({result['elapsed']}秒)")
        finally:
            if tn:
                # 接続断の場合は exit 送信をスキップ（どうせ届かない）
                err_type = result.get("error_type", "")
                skip_exit = err_type in ("disconnect", "eof", "network")
                try:
                    if not skip_exit:
                        try:
                            tn.write(b"exit\r\n")
                            time.sleep(0.3)
                        except Exception:
                            pass
                    tn.close()
                except Exception:
                    pass

        return result

    @staticmethod
    def execute_with_retry(dev, callback, global_source_ip="",
                           ping_check=False, ping_timeout=2,
                           backup_mode="off", log_mode="off",
                           tech_mode="off", info_mode="off",
                           route_mode="off", fdb_mode="off",
                           retry_count=1, retry_interval=5,
                           source="manual") -> dict:
        """
        TelnetWorker.execute をリトライ付きで実行する。
        リトライ対象: timeout / disconnect / eof
        リトライしない: auth失敗 / ネットワーク到達不能
        """
        RETRIABLE = {"timeout", "disconnect", "eof"}
        last_result = None
        attempts = max(1, retry_count + 1)  # 初回 + リトライ回数

        for attempt in range(attempts):
            if attempt > 0:
                if callback:
                    callback(f"  [{dev.name}] 🔄 リトライ {attempt}/{retry_count} "
                             f"({retry_interval}秒後)...")
                time.sleep(retry_interval)

            result = TelnetWorker.execute(
                dev, callback=callback,
                global_source_ip=global_source_ip,
                ping_check=ping_check, ping_timeout=ping_timeout,
                backup_mode=backup_mode,
                log_mode=log_mode, tech_mode=tech_mode, info_mode=info_mode,
                route_mode=route_mode, fdb_mode=fdb_mode,
                source=source)

            last_result = result

            # 成功 or リトライ対象外エラーは即返す
            if result["status"] == "ok":
                return result
            err_type = result.get("error_type", "")
            if err_type not in RETRIABLE:
                return result
            # リトライ対象エラーで残試行あり → ループ継続
            if attempt < attempts - 1 and callback:
                callback(f"  [{dev.name}]    ↳ {err_type}エラー — リトライします")

        return last_result

# ============================================================
# カウンターパーサー (マルチベンダー対応)
# ============================================================

# 全ベンダー共通のエラーカウンター名 (正規化後の名前)
COMMON_ERROR_COUNTERS = {
    "FCSErrors", "CRCErrors", "CRC_Errors",
    "AlignmentErrors", "Alignment_Errors",
    "SymErDurCarrier", "Symbol_Errors",
    "CarrierSenseErr", "Carrier_Errors",
    "Fragments", "Jabbers", "Runts", "Giants",
    "OversizePkts", "Oversize", "UndersizePkts", "Undersize",
    "SingleCollisionFrames", "SingleCollsnFrm",
    "MultipleCollisionFrames", "MultCollsnFrm",
    "LateCollisions", "Late_Collisions",
    "ExcessiveCollisions", "ExcessivCollsns",
    "Collisions", "Total_Collisions",
    "DeferredTransmissions", "Deferred",
    "InternalMacTransmitErrors",
    "MAC_TxErr", "MAC_RxErr",
    "Input_Errors", "Output_Errors",
    "Frame_Errors", "Overruns", "Ignored",
    "Rx_FCSErrors", "Rx_CRCErrors",
    "Rx_AlignmentErrors", "Rx_Fragments",
    "Rx_Jabbers", "Rx_OversizePkts", "Rx_UndersizePkts",
    "Tx_Collisions", "Tx_LateCollisions", "Tx_ExcessivCollsns",
    "Tx_ExcessiveCollisions",
    "Rx_Err", "Tx_Err", "Rx_Drop", "Tx_Drop",
    # FortiGate netlink / hardware deviceinfo 由来
    "Rx_Errors", "Tx_Errors",
    "Rx_Dropped", "Tx_Dropped", "Host_Tx_dropped",
    "Rx_CRC_Err", "Rx_Frame_Err", "Rx_Length_Err",
    "Rx_Fifo_Err", "Rx_Overrun", "Rx_Missed",
    "Tx_Aborted", "Tx_Carrier_Err", "Tx_Fifo_Err",
    "Tx_Heartbeat", "Tx_Window_Err",
    "Rx_CRC_Error", "Rx_Error", "Rx_Oversize", "Rx_Undersize",
    "Tx_Collision", "FragTxDrop",
    # Juniper 由来
    "Rx_Policed", "Tx_Policed",
    "Rx_L3_incomplete", "Tx_L3_incomplete",
    "Rx_Resource", "Tx_Resource",
}


# エラーカウンター名を正規表現で判定するためのパターン
# (明示リスト COMMON_ERROR_COUNTERS に入っていなくても、名前に
#  これらのキーワードが含まれていればエラーとして扱う)
_ERROR_COUNTER_PATTERN = re.compile(
    r'(?i)'
    r'(?:err|drop|discard|fail|fault|collision|collsn|crc|fcs|align|'
    r'fragment|runt|giant|jabber|oversize|undersize|'
    r'overrun|underrun|overflow|missed|abort|parity|watchdog|babble|'
    r'heartbeat|exceed|invalid|corrupt|policed|l3_incomplete|'
    r'nobuffer|no_buffer|'
    r'timeout|throttle|lost_?carrier|no_?carrier|lost)'
)

# 非エラー扱い (名前にエラーキーワードが含まれてもトラフィック系として除外)
_NON_ERROR_NAMES = frozenset({
    "Broadcasts", "Multicasts", "Unicasts",
    "Broadcast", "Multicast", "Unicast",
    "Pkts", "Packets", "Bytes", "Octets",
})


def is_error_counter(name: str) -> bool:
    """カウンター名がエラー系かどうか判定。
    1. COMMON_ERROR_COUNTERS に含まれていれば True
    2. 除外リスト _NON_ERROR_NAMES に含まれていれば False
    3. _ERROR_COUNTER_PATTERN にマッチすれば True
    4. それ以外は False"""
    if not name:
        return False
    if name in COMMON_ERROR_COUNTERS:
        return True
    if name in _NON_ERROR_NAMES:
        return False
    return bool(_ERROR_COUNTER_PATTERN.search(name))


class CounterParser:
    """ベンダー別カウンターパーサーのディスパッチャー。

    parse(raw, vendor) でベンダーに応じたパーサーを呼び出す。
    戻り値は統一形式: { "port名": {"カウンター名": 値, ...}, ... }
    """

    # 後方互換: v1.1.0 から参照されていた属性を維持
    ERROR_COUNTERS = COMMON_ERROR_COUNTERS

    # ベンダーID → パーサー関数のレジストリ
    _parsers = {}

    @classmethod
    def register(cls, vendor_id):
        """デコレータ: ベンダーパーサーを登録"""
        def wrapper(func):
            cls._parsers[vendor_id] = func
            return func
        return wrapper

    @staticmethod
    def parse(raw_output: str, vendor: str = "allied_telesis") -> dict:
        """ベンダーに応じたパーサーで出力をパース"""
        if not raw_output:
            return {}
        parser_func = CounterParser._parsers.get(vendor)
        if parser_func:
            parsed = parser_func(raw_output)
            # ベンダー固有パーサーが実際にカウンターを取れていれば採用
            if any(c for c in parsed.values()):
                return parsed
            # 空 or ポートのみでカウンター無し → 汎用フォールバックを試す
            generic = CounterParser._parse_generic(raw_output)
            if any(c for c in generic.values()):
                return generic
            return parsed
        # 未知ベンダー: 汎用パーサーにフォールバック
        return CounterParser._parse_generic(raw_output)

    @staticmethod
    def extract_errors(parsed: dict) -> dict:
        """パース結果からエラーカウンターのみを抽出"""
        errors = {}
        for port, counters in parsed.items():
            port_errors = {}
            for name, val in counters.items():
                if is_error_counter(name):
                    if isinstance(val, int) and val > 0:
                        port_errors[name] = val
            if port_errors:
                errors[port] = port_errors
        return errors

    @staticmethod
    def _parse_generic(raw_output: str) -> dict:
        """汎用パーサー（フォールバック用）。
        ベンダー固有パーサーが空だった時に、代表的な複数形式から
        ポート単位でカウンターを推定抽出する。
        対応形式の例:
          - "Interface GigaEthernet0.0 is up" + "633599 packets input, ..."(NEC IX系)
          - "GigabitEthernet0/1 is up" + "0 input errors, 5 CRC, ..."(Cisco系)
          - "Physical interface: ge-0/0/0" + "Input bytes : ..."(Juniper系)
          - "Name ...... 123" / "Name: 123" / "Name = 123"(AlliedWare/表形式以外)
        """
        result = {}
        cur = None

        port_patterns = [
            re.compile(r'^Interface\s+(\S+)\s+is\b', re.I),
            re.compile(r'^Physical interface:\s+(\S+)', re.I),
            re.compile(r'^Interface:\s*(\S+)\s*$', re.I),
            re.compile(r'^(\S+)\s+is\s+(?:up|down|administratively|'
                       r'connected|notconnect|disabled)\b', re.I),
            re.compile(r'^(ether\s*\d+|lan\s*\d+)\s+information', re.I),
            re.compile(r'.*Port\s+(port\d+\.\d+\.\d+)\s+Ethernet', re.I),
        ]
        # 番号先頭の代表的カウンター句（誤検出を避けるため句を限定）
        numfirst = re.compile(
            r'(\d+)\s+('
            r'packets input|packets output|output requests|bytes|'
            r'input errors|output errors|errors|drops|overruns|underruns|'
            r'overflows|collisions|late collisions|CRC|giants|runts|'
            r'discards|no buffer|ignored|aborts|abort|frame errors|'
            r'deferred|unicasts|non-unicasts|multicasts|broadcasts'
            r')\b', re.I)
        namefirst_colon = re.compile(r'([A-Za-z][\w \-/]{1,40}?)\s*[:=]\s*(\d+)\b')
        namefirst_dots  = re.compile(r'([A-Za-z][\w \-/]{1,40}?)\s*\.{2,}\s*(\d+)\b')

        def setp(name, val):
            nonlocal cur
            if cur is None:
                cur = "interface"
                result.setdefault(cur, {})
            key = name.strip().replace(" ", "_").replace("-", "_")
            if key and not key[0].isdigit():
                try:
                    result[cur][key] = int(val)
                except (ValueError, KeyError):
                    pass

        for line in raw_output.splitlines():
            s = line.strip()
            if not s:
                continue
            hit = False
            for rx in port_patterns:
                m = rx.match(s)
                if m:
                    cur = m.group(1).rstrip(',;:').replace(" ", "")
                    result.setdefault(cur, {})
                    hit = True
                    break
            if hit:
                continue
            for val, name in numfirst.findall(s):
                setp(name, val)
            for name, val in namefirst_colon.findall(s):
                setp(name, val)
            for name, val in namefirst_dots.findall(s):
                setp(name, val)

        # カウンターの無いポートは除外
        result = {p: c for p, c in result.items() if c}
        return result


# ============================================================
# Allied Telesis パーサー (show platform port counters)
# ============================================================
@CounterParser.register("allied_telesis")
def _parse_allied_telesis(raw_output: str) -> dict:
    """AlliedWare Plus の show platform port counters をパース"""
    result = {}
    lines = raw_output.splitlines()

    # ポートセクションに分割
    sections = []
    current_port = None
    current_lines = []

    for line in lines:
        m = re.match(r'.*Port\s+(port\d+\.\d+\.\d+)\s+Ethernet', line)
        if m:
            if current_port:
                sections.append((current_port, current_lines))
            current_port = m.group(1)
            current_lines = []
        elif current_port is not None:
            current_lines.append(line)

    if current_port:
        sections.append((current_port, current_lines))

    for port_name, sec_lines in sections:
        counters = {}
        in_general = False
        in_misc = False
        in_rx_tx = False
        tx_col = 0

        for line in sec_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("-"):
                continue

            if "General Counters" in stripped:
                in_general = True
                in_misc = False
                in_rx_tx = False
                continue
            if "Miscellaneous Counters" in stripped:
                in_misc = True
                in_general = False
                in_rx_tx = False
                continue
            if "Combined" in stripped and "counters" in stripped:
                in_general = False
                in_misc = False
                in_rx_tx = False
                continue

            if stripped.startswith("Receive") and "Transmit" in stripped:
                in_rx_tx = True
                tx_col = line.find("Transmit")
                continue

            if in_misc:
                pairs = re.findall(r'([\w\s]+?)\s{2,}(\d+)', line)
                for name, val in pairs:
                    clean = name.strip().replace(" ", "_")
                    if clean:
                        counters[clean] = int(val)

            elif in_general and in_rx_tx:
                pairs = re.findall(r'([A-Za-z]\w*)\s+([\dN/A]+(?:/\w)?)', stripped)
                clean_pairs = []
                for name, val in pairs:
                    if "N" in val and "/" in val:
                        clean_pairs.append((name, "N/A"))
                    else:
                        try:
                            clean_pairs.append((name, int(val)))
                        except ValueError:
                            clean_pairs.append((name, val))

                if len(clean_pairs) >= 2:
                    counters[f"Rx_{clean_pairs[0][0]}"] = clean_pairs[0][1]
                    counters[f"Tx_{clean_pairs[1][0]}"] = clean_pairs[1][1]
                elif len(clean_pairs) == 1:
                    leading = len(line) - len(line.lstrip())
                    if leading > tx_col // 2 and tx_col > 0:
                        counters[f"Tx_{clean_pairs[0][0]}"] = clean_pairs[0][1]
                    else:
                        counters[f"Rx_{clean_pairs[0][0]}"] = clean_pairs[0][1]

            elif in_general:
                pairs = re.findall(r'(\w+)\s+(\d+)', stripped)
                for name, val in pairs:
                    counters[name] = int(val)
            else:
                pairs = re.findall(r'(\w[\w\s\-]*?)\s{2,}(\d+)', line)
                for name, val in pairs:
                    clean = name.strip().replace(" ", "_").replace("-", "_")
                    if clean and not clean.replace("_", "").isdigit():
                        counters[clean] = int(val)

        result[port_name] = counters

    return result


# ============================================================
# Cisco IOS パーサー (show interfaces counters errors)
# ============================================================
@CounterParser.register("cisco_ios")
def _parse_cisco_ios(raw_output: str) -> dict:
    """Cisco IOS の show interfaces counters errors をパース。

    出力例:
    Port        Align-Err    FCS-Err   Xmit-Err    Rcv-Err  UnderSize
    Gi1/0/1             0          0          0          0          0
    Gi1/0/2             0         12          0          3          0

    または show interfaces の場合:
    GigabitEthernet1/0/1 is up, line protocol is up
      ...
      5 minute input rate 1000 bits/sec, 2 packets/sec
      Input errors: 3, CRC: 2, frame: 0, overrun: 0, ignored: 0
      Output errors: 0, collisions: 0, interface resets: 0
    """
    result = {}
    lines = raw_output.splitlines()

    # パターン1: テーブル形式 (show interfaces counters errors)
    header_line = None
    header_cols = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        # ヘッダー行検出: "Port" で始まりエラー系カラムを含む
        if re.match(r'^Port\s+', stripped) and ('Err' in stripped or 'Size' in stripped):
            header_line = i
            # カラム位置を取得
            header_cols = re.findall(r'(\S+)', stripped)
            continue
        if header_line is not None and stripped and not stripped.startswith("-"):
            parts = stripped.split()
            if len(parts) >= 2 and re.match(r'^[A-Za-z]', parts[0]):
                port_name = parts[0]
                counters = {}
                for j, col_name in enumerate(header_cols[1:], 1):
                    if j < len(parts):
                        try:
                            clean = col_name.replace("-", "_")
                            counters[clean] = int(parts[j])
                        except ValueError:
                            pass
                # カラム名を共通エラー名にマッピング
                mapped = {}
                name_map = {
                    "Align_Err": "AlignmentErrors",
                    "FCS_Err": "FCSErrors",
                    "Xmit_Err": "Output_Errors",
                    "Rcv_Err": "Input_Errors",
                    "UnderSize": "UndersizePkts",
                    "OutDiscards": "Tx_Drop",
                    "Single_Col": "SingleCollisionFrames",
                    "Multi_Col": "MultipleCollisionFrames",
                    "Late_Col": "LateCollisions",
                    "Excess_Col": "ExcessiveCollisions",
                    "Carri_Sen": "CarrierSenseErr",
                    "Deferred": "Deferred",
                }
                for k, v in counters.items():
                    mapped[name_map.get(k, k)] = v
                result[port_name] = mapped

    if result:
        return result

    # パターン2: show interfaces 形式
    current_port = None
    for line in lines:
        stripped = line.strip()
        m = re.match(r'^(\S+)\s+is\s+(up|down|administratively)', stripped)
        if m:
            current_port = m.group(1)
            if current_port not in result:
                result[current_port] = {}
            continue
        if current_port:
            # "Input errors: 3, CRC: 2, frame: 0, overrun: 0"
            if "errors" in stripped.lower() or "collisions" in stripped.lower():
                pairs = re.findall(r'(\w[\w\s]*?)\s*[:=]\s*(\d+)', stripped)
                for name, val in pairs:
                    clean = name.strip().replace(" ", "_")
                    cmap = {
                        "CRC": "CRCErrors", "frame": "Frame_Errors",
                        "overrun": "Overruns", "ignored": "Ignored",
                        "collisions": "Collisions",
                        "Input_errors": "Input_Errors",
                        "Output_errors": "Output_Errors",
                    }
                    result[current_port][cmap.get(clean, clean)] = int(val)

    return result


# ============================================================
# Cisco NX-OS パーサー (show interface counters errors)
# ============================================================
@CounterParser.register("cisco_nxos")
def _parse_cisco_nxos(raw_output: str) -> dict:
    """Cisco NX-OS の show interface counters errors をパース。

    出力例（grounded: cisco.com Nexus 9000 troubleshooting-ports）:
    --------------------------------------------------------------------------------
    Port          Align-Err  FCS-Err   Xmit-Err  Rcv-Err  UnderSize  OutDiscards
    --------------------------------------------------------------------------------
    Eth1/1               0          6          0          4          0          2
    Eth1/2               0          0          0          0          0          0

    NX-OS の表は IOS と同一カラム＋末尾 OutDiscards。IOS 表パーサーの name_map が
    OutDiscards→Tx_Drop まで対応済みなので、そのロジックに委譲する（Xmit-Err→
    Output_Errors, Rcv-Err→Input_Errors, FCS-Err→FCSErrors, ...）。区切りの
    ダッシュ行は IOS パーサーが読み飛ばす。
    """
    return _parse_cisco_ios(raw_output)


# ============================================================
# Arista EOS パーサー (show interfaces counters errors)
# ============================================================
@CounterParser.register("arista")
def _parse_arista(raw_output: str) -> dict:
    """Arista EOS の show interfaces counters errors をパース。

    出力例（grounded: Arista EOS。列は Port FCS Align Symbol Rx Runts Giants Tx）:
    Port               FCS    Align   Symbol       Rx    Runts   Giants       Tx
    Et1                  6        0        0        4        0        3        0
    Et2                  0        0        0        0        0        0        0

    列の意味（Arista）: FCS=受信CRC, Align=サイズ不正, Symbol=シンボルエラー,
    Rx=受信エラー総数, Runts=送信アンダーフロー, Giants=受信オーバーフロー,
    Tx=送信エラー総数。共通エラー名へマップする。
    """
    result = {}
    name_map = {
        "FCS": "FCSErrors", "Align": "AlignmentErrors",
        "Symbol": "SymbolErrors", "Rx": "Input_Errors",
        "Runts": "Runts", "Giants": "Giants", "Tx": "Output_Errors",
    }
    header_cols = None
    for line in raw_output.splitlines():
        s = line.strip()
        if not s:
            continue
        # ヘッダー: "Port" で始まり "FCS" を含む
        if re.match(r'^Port\s+', s) and "FCS" in s:
            header_cols = re.findall(r'(\S+)', s)
            continue
        if header_cols and not s.startswith("-"):
            parts = s.split()
            if len(parts) >= len(header_cols) and re.match(r'^[A-Za-z]', parts[0]):
                counters = {}
                for j, col in enumerate(header_cols[1:], 1):
                    if j < len(parts):
                        try:
                            counters[name_map.get(col, col)] = int(parts[j])
                        except ValueError:
                            pass
                result[parts[0]] = counters
    return result


# ============================================================
# FortiGate パーサー (diagnose hardware deviceinfo nic / get system interface physical)
# ============================================================
@CounterParser.register("fortigate")
def _parse_fortigate(raw_output: str) -> dict:
    """FortiGate のカウンター出力をパース。

    NET::COUNTER COLLECTOR が挿入する "### PORT: <NIC名> ###" マーカーで
    ポート境界を認識する。netlink interface list の "if=port1" 行でも切り替え。

    記録対象: 数値カウンター全般（バイト数・設定値は除外）
    """
    result = {}
    lines = raw_output.splitlines()
    current_port = None

    EXCLUDE_EXACT = {
        "mtu", "Mtu", "MTU", "Speed", "Duplex", "index",
        "lif_id", "lif_oid", "netdev_oid", "oid", "pid", "vid",
        "macid", "eif_id", "promiscous", "local_port", "vlan_wa_done",
        "dev-flags", "dev-promis", "pm_mode_setting", "pm_mode",
        "pm_mode_dflt", "pm_port", "medium_mode", "family", "type",
        "link", "master", "FEC", "FEC_cap", "SerDes_if", "SerDes_if_cap",
        "SerDes_dflt", "autonego_setting", "link_setting", "speed_setting",
        "duplex_setting", "s_speed", "s_duplex", "rx_link_status",
        "int_phy_link", "local_fault", "local_warning", "remote_fault",
        "Board", "Driver", "irq", "bank_id", "phy_addr", "lane",
        "flags", "sw_port", "sw_np_port",
    }

    def should_exclude(name):
        low = name.lower()
        if low.endswith("_bytes") or low == "bytes" or "bytes" == low.split()[-1] if " " in low else False:
            return True
        if low.endswith("_bytes") or low == "bytes":
            return True
        if name in EXCLUDE_EXACT:
            return True
        return False

    for line in lines:
        stripped = line.strip()

        # ### PORT: port1 ### マーカー
        m = re.match(r'^###\s*PORT:\s*(\S+)\s*###$', stripped)
        if m:
            current_port = m.group(1)
            if current_port not in result:
                result[current_port] = {}
            continue

        # "diagnose hardware deviceinfo nic port1"
        m = re.match(r'^diag(?:nose)?\s+hardware\s+deviceinfo\s+nic\s+(\S+)$', stripped)
        if m:
            current_port = m.group(1)
            if current_port not in result:
                result[current_port] = {}
            continue

        # "== [port1]"
        m = re.match(r'^==\s*\[(\S+)\]', stripped)
        if m:
            current_port = m.group(1)
            if current_port not in result:
                result[current_port] = {}
            continue

        # "port1  Link encap:..."
        m = re.match(r'^(\S+)\s+Link encap', stripped)
        if m:
            current_port = m.group(1)
            if current_port not in result:
                result[current_port] = {}
            continue

        # "if=port1 family=..."
        m = re.match(r'^if=(\S+)\s+family=', stripped)
        if m:
            current_port = m.group(1)
            if current_port not in result:
                result[current_port] = {}
            continue

        if current_port is None:
            continue

        # netlink stat行
        if stripped.startswith("stat:") or stripped.startswith("stat :"):
            mapping = {
                "rxp": "Rx_Pkts_Count", "txp": "Tx_Pkts_Count",
                "rxe": "Rx_Errors", "txe": "Tx_Errors",
                "rxd": "Rx_Dropped", "txd": "Tx_Dropped",
                "mc": "Multicast", "collision": "Collisions",
            }
            pairs = re.findall(r'(\w+)=(\d+)', stripped)
            for name, val in pairs:
                nlow = name.lower()
                if nlow in mapping:
                    result[current_port][mapping[nlow]] = int(val)
            continue

        # netlink re行
        if stripped.startswith("re:") or stripped.startswith("re :"):
            name_map = {
                "rxl": "Rx_Length_Err", "rxo": "Rx_Overrun",
                "rxc": "Rx_CRC_Err", "rxf": "Rx_Frame_Err",
                "rxfi": "Rx_Fifo_Err", "rxm": "Rx_Missed",
            }
            pairs = re.findall(r'(\w+)=(\d+)', stripped)
            for name, val in pairs:
                if name.lower() in name_map:
                    result[current_port][name_map[name.lower()]] = int(val)
            continue

        # netlink te行
        if stripped.startswith("te:") or stripped.startswith("te :"):
            name_map = {
                "txa": "Tx_Aborted", "txc": "Tx_Carrier_Err",
                "txfi": "Tx_Fifo_Err", "txh": "Tx_Heartbeat",
                "txw": "Tx_Window_Err",
            }
            pairs = re.findall(r'(\w+)=(\d+)', stripped)
            for name, val in pairs:
                if name.lower() in name_map:
                    result[current_port][name_map[name.lower()]] = int(val)
            continue

        # "rx_xxx :N" / "tx_xxx :N" / "sw_rx_pkts :N" / "FragTxOk :N"
        m = re.match(r'^(\S+)\s*:\s*(\d+)\s*$', stripped)
        if m:
            name_raw = m.group(1)
            val_str = m.group(2)
            if should_exclude(name_raw):
                continue
            low = name_raw.lower()
            # バイト数除外
            if low.endswith("_bytes") or low == "bytes":
                continue
            try:
                val = int(val_str)
            except ValueError:
                continue
            if name_raw.startswith("rx_") or name_raw.startswith("tx_"):
                direction = "Rx" if name_raw.startswith("rx_") else "Tx"
                suffix = name_raw[3:]
                pretty = suffix.replace("_", " ").title().replace(" ", "_")
                pretty = pretty.replace("Crc", "CRC")
                key = f"{direction}_{pretty}"
            else:
                key = name_raw
            result[current_port][key] = val
            continue

        # "Rx Pkts :N", "Host Rx Pkts :N", "Host Tx dropped :N" 等
        m = re.match(r'^((?:Rx|Tx|Host|RX|TX)[A-Za-z _]+?)\s*:\s*(\d+)\s*$', stripped)
        if m:
            name_raw = m.group(1).strip()
            val_str = m.group(2)
            low = name_raw.lower()
            # バイト数は除外
            if low.endswith(" bytes") or low.endswith("_bytes"):
                continue
            try:
                val = int(val_str)
            except ValueError:
                continue
            key = name_raw.replace(" ", "_")
            result[current_port][key] = val
            continue

        # "rx_errors=0" 形式
        pairs = re.findall(r'(rx_\w+|tx_\w+)\s*=\s*(\d+)', stripped)
        for name, val in pairs:
            if should_exclude(name):
                continue
            nlow = name.lower()
            if nlow.endswith("_bytes") or nlow.endswith("_packets"):
                continue
            clean = name.replace("rx_", "Rx_").replace("tx_", "Tx_")
            clean = clean.replace("errors", "Errors").replace("dropped", "Dropped")
            result[current_port][clean] = int(val)

    result = {k: v for k, v in result.items() if v}
    return result


# ============================================================
# Yamaha パーサー (show status lanN)
# ============================================================
@CounterParser.register("yamaha")
def _parse_yamaha(raw_output: str) -> dict:
    """Yamaha ルーター/スイッチの show status lanN をパース。

    出力例 (show status lan1):
    LAN1
      Description:
      IP Address:                 192.168.1.1/24
      ...
      Received:    (white space) 123456 packets  987654 octets
        Unicast:                   100000 packets
      Error:
        Received:
          Total:                   5
          CRC:                     3
          Alignment:               2
          Too Short:               0
          Too Long:                0
    """
    result = {}
    lines = raw_output.splitlines()
    current_port = None
    in_error = False
    error_dir = ""  # "Rx" or "Tx"

    for line in lines:
        stripped = line.strip()

        # ポートヘッダー "LAN1", "LAN2", "PP 1" 等
        m = re.match(r'^(LAN\d+|PP\s*\d+|TUNNEL\s*\d+)', stripped, re.IGNORECASE)
        if m:
            current_port = m.group(1).replace(" ", "")
            result[current_port] = {}
            in_error = False
            continue

        if current_port is None:
            continue

        if stripped.lower().startswith("error"):
            in_error = True
            continue

        if in_error:
            if stripped.lower().startswith("received"):
                error_dir = "Rx"
                continue
            elif stripped.lower().startswith("transmitted"):
                error_dir = "Tx"
                continue

            # "CRC:   3" 形式
            m = re.match(r'^([\w\s]+?):\s+(\d+)', stripped)
            if m:
                name = m.group(1).strip().replace(" ", "_")
                val = int(m.group(2))
                prefix = f"{error_dir}_" if error_dir else ""
                # 名前マッピング
                ymap = {
                    "CRC": "CRCErrors", "Alignment": "AlignmentErrors",
                    "Too_Short": "UndersizePkts", "Too_Long": "OversizePkts",
                    "Total": "Input_Errors" if error_dir == "Rx" else "Output_Errors",
                }
                mapped = ymap.get(name, name)
                result[current_port][f"{prefix}{mapped}"] = val

        # 通常カウンター "Received:  123456 packets  987654 octets"
        m = re.match(r'^(Received|Transmitted):\s+(\d+)\s+packets\s+(\d+)\s+octets', stripped)
        if m:
            direction = "Rx" if "Received" in m.group(1) else "Tx"
            result[current_port][f"{direction}_Pkts"] = int(m.group(2))
            result[current_port][f"{direction}_Octets"] = int(m.group(3))

    return result


# ============================================================
# Juniper Junos パーサー (show interfaces extensive)
# ============================================================
@CounterParser.register("juniper")
def _parse_juniper(raw_output: str) -> dict:
    """Juniper Junos の show interfaces extensive をパース。

    出力例:
    Physical interface: ge-0/0/0, Enabled, Physical link is Up
      ...
      Input errors:
        Errors: 0, Drops: 0, Framing errors: 0, Runts: 0,
        Policed discards: 0, L3 incompletes: 0
      Output errors:
        Carrier transitions: 1, Errors: 0, Drops: 0,
        MTU errors: 0, Resource errors: 0
    """
    result = {}
    lines = raw_output.splitlines()
    current_port = None
    error_section = ""  # "Rx" or "Tx"

    for line in lines:
        stripped = line.strip()

        # "Physical interface: ge-0/0/0"
        m = re.match(r'^Physical interface:\s+(\S+)', stripped)
        if m:
            current_port = m.group(1).rstrip(",")
            result[current_port] = {}
            error_section = ""
            continue

        if current_port is None:
            continue

        if stripped.startswith("Input errors"):
            error_section = "Rx"
            continue
        elif stripped.startswith("Output errors"):
            error_section = "Tx"
            continue

        if error_section:
            # "Errors: 0, Drops: 0, Framing errors: 0, Runts: 0,"
            pairs = re.findall(r'([\w\s]+?):\s*(\d+)', stripped)
            for name, val in pairs:
                clean = name.strip().replace(" ", "_")
                jmap = {
                    "Errors": "Input_Errors" if error_section == "Rx" else "Output_Errors",
                    "Drops": f"{error_section}_Drop",
                    "Framing_errors": "Frame_Errors",
                    "Runts": "Runts",
                    "Policed_discards": f"{error_section}_Policed",
                    "L3_incompletes": f"{error_section}_L3_incomplete",
                    "Carrier_transitions": "Carrier_Errors",
                    "MTU_errors": "OversizePkts",
                    "Resource_errors": f"{error_section}_Resource",
                }
                mapped = jmap.get(clean, f"{error_section}_{clean}")
                result[current_port][mapped] = int(val)

        # 通常統計行 "Input bytes: 123456"
        m = re.match(r'^\s*(Input|Output)\s+(bytes|packets|errors)\s*:\s*(\d+)', stripped)
        if m:
            direction = "Rx" if m.group(1) == "Input" else "Tx"
            counter = m.group(2).capitalize()
            result[current_port][f"{direction}_{counter}"] = int(m.group(3))

    return result


# ============================================================
# Extreme EXOS パーサー (show ports statistics)
# ============================================================
@CounterParser.register("extreme")
def _parse_extreme(raw_output: str) -> dict:
    """Extreme EXOS の show ports statistics をパース。

    出力例 (テーブル形式):
    Port   Link   Tx Pkt    Rx Pkt   Tx Byte     Rx Byte    RxBcast  RxMcast  TxBcast  TxMcast
    1      A      12345     54321    1234567     7654321    100      200      50       75

    show ports statistics errors:
    Port  Rx CRC  Rx Over  Rx Under  Rx Frag  Rx Jabber  Tx Coll  Tx Late  Tx Excess
    1     0       0        0         0        0          0        0        0
    """
    result = {}
    lines = raw_output.splitlines()
    header_line = None
    header_cols = []

    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("="):
            continue

        # ヘッダー検出: "Port" で始まる行
        if re.match(r'^Port\s+', stripped) and header_line is None:
            header_line = i
            header_cols = re.split(r'\s{2,}', stripped)
            continue

        if header_line is not None and stripped and not stripped.startswith("-"):
            parts = re.split(r'\s+', stripped)
            if not parts or not re.match(r'^\d+$', parts[0]):
                # ヘッダーが変わった可能性
                if re.match(r'^Port\s+', stripped):
                    header_cols = re.split(r'\s{2,}', stripped)
                continue

            port_name = f"Port_{parts[0]}"
            counters = result.get(port_name, {})

            for j, col_name in enumerate(header_cols[1:], 1):
                if j < len(parts):
                    try:
                        clean = col_name.strip().replace(" ", "_")
                        # 名前マッピング
                        emap = {
                            "Rx_CRC": "CRCErrors", "Rx_Over": "OversizePkts",
                            "Rx_Under": "UndersizePkts", "Rx_Frag": "Fragments",
                            "Rx_Jabber": "Jabbers",
                            "Tx_Coll": "Collisions", "Tx_Late": "LateCollisions",
                            "Tx_Excess": "ExcessiveCollisions",
                        }
                        mapped = emap.get(clean, clean)
                        counters[mapped] = int(parts[j])
                    except ValueError:
                        pass

            result[port_name] = counters

    return result


# ============================================================
# HP / Aruba パーサー (show interfaces counters errors)
# ============================================================
@CounterParser.register("hp_aruba")
def _parse_hp_aruba(raw_output: str) -> dict:
    """HP/Aruba (ArubaOS-Switch) の show interfaces counters errors をパース。

    出力例:
    Port      Tx_Err  Rx_Err  Align  FCS  Tx_Late  Tx_Excess  Jabber  Runts  Giants  Drop
    1         0       0       0      0    0        0          0       0      0       0
    2         0       3       0      3    0        0          0       0      0       0

    または show interfaces <port> detail:
    Status and Counters - Port Counters for port 1
      ...
      FCS Rx Errors          : 0
      Alignment Errors       : 0
      Giant Rx Errors        : 0
      Runt Rx Errors         : 0
    """
    result = {}
    lines = raw_output.splitlines()
    header_cols = []
    in_table = False

    for line in lines:
        stripped = line.strip()

        # テーブルヘッダー検出
        if re.match(r'^Port\s+', stripped) and ('Err' in stripped or 'FCS' in stripped):
            header_cols = re.findall(r'(\S+)', stripped)
            in_table = True
            continue

        if in_table and stripped and not stripped.startswith("-"):
            parts = stripped.split()
            if parts and re.match(r'^\d+', parts[0]):
                port_name = parts[0]
                counters = {}
                for j, col_name in enumerate(header_cols[1:], 1):
                    if j < len(parts):
                        try:
                            hmap = {
                                "Tx_Err": "Output_Errors", "Rx_Err": "Input_Errors",
                                "Align": "AlignmentErrors", "FCS": "FCSErrors",
                                "Tx_Late": "LateCollisions",
                                "Tx_Excess": "ExcessiveCollisions",
                                "Jabber": "Jabbers", "Runts": "Runts",
                                "Giants": "Giants", "Drop": "Rx_Drop",
                            }
                            mapped = hmap.get(col_name, col_name)
                            counters[mapped] = int(parts[j])
                        except ValueError:
                            pass
                result[port_name] = counters
            elif not re.match(r'^\d', stripped):
                in_table = False
            continue

        # 詳細形式 "Status and Counters - Port Counters for port 1"
        m = re.match(r'.*Port Counters for port\s+(\S+)', stripped)
        if m:
            current_port = m.group(1)
            result[current_port] = {}
            continue

        # "FCS Rx Errors          : 0" 形式
        m = re.match(r'^([\w\s]+?)\s*:\s*(\d+)', stripped)
        if m and ('Error' in stripped or 'Drop' in stripped or 'Collision' in stripped):
            for port in list(result.keys())[-1:]:
                name = m.group(1).strip().replace(" ", "_")
                dmap = {
                    "FCS_Rx_Errors": "FCSErrors",
                    "Alignment_Errors": "AlignmentErrors",
                    "Giant_Rx_Errors": "Giants",
                    "Runt_Rx_Errors": "Runts",
                    "Late_Collisions": "LateCollisions",
                    "Excessive_Collisions": "ExcessiveCollisions",
                }
                mapped = dmap.get(name, name)
                result[port][mapped] = int(m.group(2))

    return result


# ============================================================
# NEC IX パーサー (show interface)
# ============================================================
@CounterParser.register("nec_ix")
def _parse_nec_ix(raw_output: str) -> dict:
    """NEC IX シリーズの show interface をパース。

    実機(IX2530等)の出力形式:
    Interface GigaEthernet0.0 is up
      ...
      Logical INTERFACE:
        Elapsed time after clear counters 19d3h59m54s
        633599 packets input, 107044856 bytes, 0 errors
          623922 unicasts, 9677 non-unicasts, 0 unknown protos
          0 drops, 0 misc errors
        684361 output requests, 87672379 bytes, 0 errors
          681299 unicasts, 3062 non-unicasts
          0 overflows, 0 neighbor unreachable, 0 misc errors
        1 link-up detected, 0 link-down detected
      Encapsulation ETHERNET:
    Interface GigaEthernet1.0 is administratively down
      ...
    """
    result = {}
    current_port = None
    direction = ""   # "Rx" (input) / "Tx" (output)

    for line in raw_output.splitlines():
        s = line.strip()
        if not s:
            continue

        # ポートヘッダー: "Interface GigaEthernet0.0 is up/administratively down"
        m = re.match(r'^Interface\s+(\S+)\s+is\s+', s)
        if m:
            current_port = m.group(1)
            result[current_port] = {}
            direction = ""
            continue

        # show device 出力に入ったら interface パースを停止（別関数で処理）
        if s.startswith("Device GigaEthernet"):
            current_port = None
            continue

        if current_port is None:
            continue

        # 入力: "633599 packets input, 107044856 bytes, 0 errors"
        m = re.match(r'^(\d+)\s+packets\s+input,\s+(\d+)\s+bytes(?:,\s+(\d+)\s+errors)?', s)
        if m:
            direction = "Rx"
            result[current_port]["Rx_Pkts"]   = int(m.group(1))
            result[current_port]["Rx_Octets"] = int(m.group(2))
            if m.group(3) is not None:
                result[current_port]["Rx_Err"] = int(m.group(3))
            continue

        # 出力: "684361 output requests, 87672379 bytes, 0 errors"
        m = re.match(r'^(\d+)\s+output\s+requests,\s+(\d+)\s+bytes(?:,\s+(\d+)\s+errors)?', s)
        if m:
            direction = "Tx"
            result[current_port]["Tx_Pkts"]   = int(m.group(1))
            result[current_port]["Tx_Octets"] = int(m.group(2))
            if m.group(3) is not None:
                result[current_port]["Tx_Err"] = int(m.group(3))
            continue

        # 入力サブ: "0 drops, 0 misc errors"
        m = re.match(r'^(\d+)\s+drops,\s+(\d+)\s+misc\s+errors', s)
        if m and direction == "Rx":
            result[current_port]["Rx_Drop"]    = int(m.group(1))
            result[current_port]["Rx_MiscErr"] = int(m.group(2))
            continue

        # 出力サブ: "0 overflows, 0 neighbor unreachable, 0 misc errors"
        m = re.match(r'^(\d+)\s+overflows,\s+(\d+)\s+neighbor\s+unreachable,\s+(\d+)\s+misc\s+errors', s)
        if m and direction == "Tx":
            result[current_port]["Tx_Overflow"]        = int(m.group(1))
            result[current_port]["Tx_NeighborUnreach"] = int(m.group(2))
            result[current_port]["Tx_MiscErr"]         = int(m.group(3))
            continue

        # 入出力サブ: "623922 unicasts, 9677 non-unicasts, 0 unknown protos"
        m = re.match(r'^(\d+)\s+unicasts,\s+(\d+)\s+non-unicasts(?:,\s+(\d+)\s+unknown\s+protos)?', s)
        if m and direction:
            result[current_port][f"{direction}_Unicast"]    = int(m.group(1))
            result[current_port][f"{direction}_NonUnicast"] = int(m.group(2))
            if m.group(3) is not None:
                result[current_port]["Rx_UnknownProto"] = int(m.group(3))
            continue

        # リンクイベント: "1 link-up detected, 0 link-down detected"
        m = re.match(r'^(\d+)\s+link-up\s+detected,\s+(\d+)\s+link-down\s+detected', s)
        if m:
            result[current_port]["LinkUp_Detected"]   = int(m.group(1))
            result[current_port]["LinkDown_Detected"] = int(m.group(2))
            continue

    # カウンターが1つも取れなかった論理IF(Loopback/Null等)は除外
    result = {p: c for p, c in result.items() if c}

    # show device GigaEthernet<N> の内蔵スイッチHUBポート個別カウンターを統合
    result.update(_parse_nec_ix_switchhub(raw_output))
    return result


def _parse_nec_ix_switchhub(raw_output: str) -> dict:
    """NEC IX の `show device GigaEthernet<N>` 出力から内蔵スイッチHUBの
    ポート個別カウンター(CRC errors/collisions)とスイッチ全体統計を抽出する。

    出力例:
      Device GigaEthernet2 is up
        GigaEthernet status:
          Extended card is switching hub
            Port 1 status is down
              Full-duplex, 1G b/s, 1000BaseT, MDI
              VLAN-ID 1, LAG-ID N/A
              0 CRC errors, 0 collisions
            ...
          Statistics:
            Rx statistics:
              29519 input frames
              Rx errors:
                0 frame errors, 4 internal errors
                0 no buffers
            Tx statistics:
              20171 output frames, 20171 output requests
              Tx errors:
                0 frame errors, 0 internal errors
    """
    result = {}
    device = None
    in_hub = False
    hub_port = None
    in_stats = False
    stats_dir = ""    # "Rx"/"Tx"
    agg = None        # スイッチ全体集計の擬似ポート名

    for line in raw_output.splitlines():
        s = line.strip()
        if not s:
            continue

        m = re.match(r'^Device\s+(GigaEthernet\S+)\s+is\b', s)
        if m:
            device = m.group(1)
            in_hub = False
            hub_port = None
            in_stats = False
            stats_dir = ""
            agg = None
            continue
        if device is None:
            continue

        if s.startswith("Extended card is switching hub"):
            in_hub = True
            in_stats = False
            continue

        # ハブポート: "Port 1 status is down"
        m = re.match(r'^Port\s+(\d+)\s+status\s+is\s+(\S+)', s)
        if m and in_hub:
            hub_port = m.group(1)
            result.setdefault(f"{device}-Port{hub_port}", {})
            continue

        # "0 CRC errors, 0 collisions"
        m = re.match(r'^(\d+)\s+CRC errors,\s+(\d+)\s+collisions', s)
        if m and in_hub and hub_port is not None:
            pname = f"{device}-Port{hub_port}"
            result.setdefault(pname, {})
            result[pname]["CRC_Errors"] = int(m.group(1))
            result[pname]["Collisions"] = int(m.group(2))
            continue

        # スイッチ全体統計
        if s.startswith("Statistics:"):
            in_stats = True
            in_hub = False
            hub_port = None
            agg = f"{device}-Switch全体"
            result.setdefault(agg, {})
            continue
        if in_stats and agg:
            if s.startswith("Rx statistics"):
                stats_dir = "Rx"
                continue
            if s.startswith("Tx statistics"):
                stats_dir = "Tx"
                continue
            m = re.match(r'^(\d+)\s+input frames', s)
            if m:
                result[agg]["Rx_Frames"] = int(m.group(1))
                continue
            m = re.match(r'^(\d+)\s+output frames(?:,\s+(\d+)\s+output requests)?', s)
            if m:
                result[agg]["Tx_Frames"] = int(m.group(1))
                if m.group(2) is not None:
                    result[agg]["Tx_Requests"] = int(m.group(2))
                continue
            m = re.match(r'^(\d+)\s+frame errors,\s+(\d+)\s+internal errors', s)
            if m and stats_dir:
                result[agg][f"{stats_dir}_FrameErr"]    = int(m.group(1))
                result[agg][f"{stats_dir}_InternalErr"] = int(m.group(2))
                continue
            m = re.match(r'^(\d+)\s+no buffers', s)
            if m and stats_dir:
                result[agg][f"{stats_dir}_NoBuffer"] = int(m.group(1))
                continue

    # 空ポートは除外
    return {p: c for p, c in result.items() if c}


# ============================================================
# 富士通 Si-R パーサー (show status ether N)
# ============================================================
@CounterParser.register("fujitsu_sir")
def _parse_fujitsu_sir(raw_output: str) -> dict:
    """富士通 Si-R シリーズの show status ether N をパース。

    出力例:
    ether 0 information:
      Link status       : up (100BASE-TX Full-Duplex)
      Receive
        Packets         : 12345678
        Octets          : 9876543210
        Errors          : 0
        CRC errors      : 0
        Alignment errors: 0
        Oversize        : 0
        Undersize       : 0
      Transmit
        Packets         : 87654321
        Octets          : 1234567890
        Errors          : 0
        Collisions      : 0
        Late collisions : 0
    """
    result = {}
    lines = raw_output.splitlines()
    current_port = None
    direction = ""

    for line in lines:
        stripped = line.strip()

        # "ether 0 information:" / "ether 1 information:"
        m = re.match(r'^(ether\s*\d+)\s+information', stripped, re.IGNORECASE)
        if m:
            current_port = m.group(1).replace(" ", "")
            result[current_port] = {}
            direction = ""
            continue

        # "lan 0 information:" 形式も対応
        m = re.match(r'^(lan\s*\d+)\s+information', stripped, re.IGNORECASE)
        if m:
            current_port = m.group(1).replace(" ", "")
            result[current_port] = {}
            direction = ""
            continue

        if current_port is None:
            continue

        # "Receive" / "Transmit" セクション
        if stripped.lower() in ("receive", "receive:"):
            direction = "Rx"
            continue
        elif stripped.lower() in ("transmit", "transmit:"):
            direction = "Tx"
            continue

        # "Packets   : 12345678"
        m = re.match(r'^([\w\s]+?)\s*:\s*(\d+)', stripped)
        if m and direction:
            name = m.group(1).strip().replace(" ", "_")
            val = int(m.group(2))
            fmap = {
                "Packets": f"{direction}_Pkts",
                "Octets": f"{direction}_Octets",
                "Errors": f"{direction}_Err",
                "CRC_errors": "CRCErrors",
                "Alignment_errors": "AlignmentErrors",
                "Oversize": "OversizePkts",
                "Undersize": "UndersizePkts",
                "Collisions": "Collisions",
                "Late_collisions": "LateCollisions",
                "Fragments": "Fragments",
                "Jabbers": "Jabbers",
            }
            mapped = fmap.get(name, f"{direction}_{name}")
            result[current_port][mapped] = val

    return result


@CounterParser.register("paloalto")
def _parse_paloalto(raw_output: str) -> dict:
    """Palo Alto PAN-OS の show counter interface all をパース。

    出力例:
    Interface: ethernet1/1
    ...
      receive errors    :         0
      transmit errors   :         0
      receive packets dropped:    5276
    ...
    または show counter interface all の形式:
    ethernet1/1:
        ifnet.ifinoctets            : 1234567
        ifnet.ifinerrors            : 0
    """
    result = {}
    lines = raw_output.splitlines()
    current_port = None

    for line in lines:
        stripped = line.strip()

        # "Interface: ethernet1/1" 形式
        m = re.match(r'^Interface\s*:\s*(\S+)', stripped, re.IGNORECASE)
        if m:
            current_port = m.group(1)
            result.setdefault(current_port, {})
            continue

        # "ethernet1/1:" 形式（show counter interface all）
        m = re.match(r'^(ethernet\d+/\d+|ae\d+|vlan\.\d+|loopback\.\d+)\s*:', stripped, re.IGNORECASE)
        if m and ':' == stripped[-1]:
            current_port = m.group(1)
            result.setdefault(current_port, {})
            continue

        if current_port is None:
            continue

        # "  receive errors   :  0" / "  ifnet.ifinerrors : 0"
        m = re.match(r'^([\w.]+[\w\s]*?)\s*:\s*(\d+)', stripped)
        if not m:
            continue

        raw_name = m.group(1).strip()
        val = int(m.group(2))

        name_map = {
            "receive errors":           "Rx_Errors",
            "transmit errors":          "Tx_Errors",
            "receive packets dropped":  "Rx_Drops",
            "transmit packets dropped": "Tx_Drops",
            "receive bytes":            "Rx_Bytes",
            "transmit bytes":           "Tx_Bytes",
            "receive packets":          "Rx_Pkts",
            "transmit packets":         "Tx_Pkts",
            "ifnet.ifinerrors":         "Rx_Errors",
            "ifnet.ifinoctets":         "Rx_Bytes",
            "ifnet.ifinucastpkts":      "Rx_Pkts",
            "ifnet.ifouterrors":        "Tx_Errors",
            "ifnet.ifoutoctets":        "Tx_Bytes",
            "ifnet.ifoutucastpkts":     "Tx_Pkts",
            "snmpdot3statsfcserrors":   "FCSErrors",
            "bad_crc":                  "CRCErrors",
            "collisions":               "Collisions",
            "late_collisions":          "LateCollisions",
        }
        key = raw_name.lower().replace(" ", "_")
        mapped = name_map.get(raw_name.lower()) or name_map.get(key) or raw_name
        result[current_port][mapped] = val

    return result


@CounterParser.register("fortiswitch")
def _parse_fortiswitch(raw_output: str) -> dict:
    """Fortinet FortiSwitch の diagnose switch physical-ports summary をパース。

    出力例（テーブル形式）:
    Port    Speed   Duplex  Link  Tx-Pkts     Rx-Pkts     Tx-Bytes    Rx-Bytes    Tx-Drops  Rx-Drops  Tx-Errors Rx-Errors
    port1   1000    Full    Up    123456      654321      ...
    """
    result = {}
    lines = raw_output.splitlines()
    headers = []

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        # ヘッダー行を検出
        if re.match(r'^Port\s+Speed', stripped, re.IGNORECASE):
            headers = re.split(r'\s{2,}', stripped)
            continue

        if not headers:
            continue

        # データ行: port1 で始まる行
        if not re.match(r'^port\d+', stripped, re.IGNORECASE):
            continue

        cols = re.split(r'\s+', stripped)
        if len(cols) < 2:
            continue

        port_name = cols[0]
        result[port_name] = {}

        col_map = {
            "Tx-Pkts":    "Tx_Pkts",
            "Rx-Pkts":    "Rx_Pkts",
            "Tx-Bytes":   "Tx_Bytes",
            "Rx-Bytes":   "Rx_Bytes",
            "Tx-Drops":   "Tx_Drops",
            "Rx-Drops":   "Rx_Drops",
            "Tx-Errors":  "Tx_Errors",
            "Rx-Errors":  "Rx_Errors",
        }
        for i, hdr in enumerate(headers):
            if i < len(cols) and hdr in col_map:
                try:
                    result[port_name][col_map[hdr]] = int(cols[i])
                except ValueError:
                    pass

    return result


@CounterParser.register("alaxala")
def _parse_alaxala(raw_output: str) -> dict:
    """アラクサラ AX シリーズの show interfaces をパース。

    出力例:
    > show interfaces gigabitethernet 0/5
    ...
    <Out line error counter>
      Late collision   : 0   Defer indication : 0
      Single collision : 0   Excessive deferral: 0
      Error frames     : 0
    <In line error counter>
      CRC errors       : 0
      Fragments        : 0
      Jabber           : 0
      Symbol errors    : 0
      Short frames     : 0
      Long frames      : 0
      Error frames     : 0
    """
    result = {}
    lines = raw_output.splitlines()
    current_port = None
    section = ""

    PORT_RE = re.compile(
        r'^(?:Port\d+|NIF\d+.*?Port\d+|'
        r'GigabitEthernet\s*\d+/\d+|TenGigabitEthernet\s*\d+/\d+|'
        r'FastEthernet\s*\d+/\d+|geth\d+/\d+|tengeth\d+/\d+)',
        re.IGNORECASE)

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        # ポート名検出: "NIF0:" の行や "Port5: active up" 行
        m = re.match(r'^NIF(\d+):\s*$', stripped)
        if m:
            continue  # NIF行はスキップ（次のPort行でポート確定）

        m = re.match(r'^Port(\d+):\s+(?:active|inactive)', stripped, re.IGNORECASE)
        if m:
            port_num = m.group(1)
            current_port = f"port{port_num}"
            result.setdefault(current_port, {})
            section = ""
            continue

        # GigabitEthernet 0/5 形式
        m = re.match(r'^((?:GigabitEthernet|TenGigabitEthernet|FastEthernet)\s*\d+/\d+)',
                     stripped, re.IGNORECASE)
        if m:
            current_port = re.sub(r'\s+', '', m.group(1)).lower()
            result.setdefault(current_port, {})
            section = ""
            continue

        if current_port is None:
            continue

        # セクション検出
        if "<Out line error counter>" in stripped or "<Out octets/packets counter>" in stripped:
            section = "out"
            continue
        elif "<In line error counter>" in stripped or "<In octets/packets counter>" in stripped:
            section = "in"
            continue
        elif "<Line fault counter>" in stripped:
            section = "fault"
            continue
        elif stripped.startswith("<") and stripped.endswith(">"):
            section = ""
            continue

        # "カウンター名 : 値" のパターン（同一行に複数ある場合も対応）
        pairs = re.findall(r'([\w\s]+?)\s*:\s*(\d+)', stripped)
        for raw_name, raw_val in pairs:
            name = raw_name.strip()
            val = int(raw_val)
            prefix = "Tx" if section == "out" else "Rx" if section == "in" else ""
            name_map = {
                "CRC errors":           "CRCErrors",
                "Fragments":            "Fragments",
                "Jabber":               "Jabbers",
                "Symbol errors":        "SymbolErrors",
                "Short frames":         "UndersizePkts",
                "Long frames":          "OversizePkts",
                "Error frames":         f"{prefix}_ErrFrames" if prefix else "ErrFrames",
                "Late collision":       "LateCollisions",
                "Single collision":     "SingleCollisions",
                "Multiple collisions":  "MultipleCollisions",
                "Excessive collisions": "ExcessiveCollisions",
                "All packets":          f"{prefix}_Pkts" if prefix else "Pkts",
                "Octets":               f"{prefix}_Bytes" if prefix else "Bytes",
                "Unicast packets":      f"{prefix}_UnicastPkts" if prefix else "UnicastPkts",
                "Multicast packets":    f"{prefix}_MulticastPkts" if prefix else "MulticastPkts",
                "Broadcast packets":    f"{prefix}_BroadcastPkts" if prefix else "BroadcastPkts",
            }
            mapped = name_map.get(name) or (f"{prefix}_{name.replace(' ','_')}" if prefix else name.replace(' ', '_'))
            result[current_port][mapped] = val

    return result


@CounterParser.register("panasonic")
def _parse_panasonic(raw_output: str) -> dict:
    """パナソニック PN シリーズ (Cisco IOS互換CLI) の
    show interfaces counters errors をパース。

    出力例（Cisco IOS準拠）:
    Port         Align-Err  FCS-Err  Xmit-Err  Rcv-Err  UnderSize  OutDiscards
    Gi1/0/1            0        0        0        0        0        0
    Gi1/0/2            0        0        0        0        0        0

    または show interfaces 形式:
    GigabitEthernet1/0/1 is up
      ...
      0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored
      0 output errors, 0 collisions, 0 interface resets
    """
    result = {}
    lines = raw_output.splitlines()
    headers = []
    current_port = None

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        # テーブル形式のヘッダー行
        if re.match(r'^Port\s+Align', stripped, re.IGNORECASE):
            headers = re.split(r'\s{2,}', stripped)
            current_port = None
            continue

        # テーブル形式のデータ行
        if headers and re.match(r'^[A-Za-z]{1,4}\d+/\d+(?:/\d+)?', stripped):
            cols = re.split(r'\s+', stripped)
            if len(cols) >= 2:
                port = cols[0]
                result[port] = {}
                col_map = {
                    "Align-Err":   "AlignmentErrors",
                    "FCS-Err":     "FCSErrors",
                    "Xmit-Err":    "Tx_Errors",
                    "Rcv-Err":     "Rx_Errors",
                    "UnderSize":   "UndersizePkts",
                    "OutDiscards": "Tx_Discards",
                    "InDiscards":  "Rx_Discards",
                }
                for i, hdr in enumerate(headers[1:], 1):
                    if i < len(cols) and hdr in col_map:
                        try:
                            result[port][col_map[hdr]] = int(cols[i])
                        except ValueError:
                            pass
            continue

        # show interfaces 形式: "GigabitEthernet1/0/1 is up"
        m = re.match(r'^(GigabitEthernet|FastEthernet|TenGigabitEthernet|'
                     r'Ethernet|Gi|Fa|Te|Et)\s*(\d+(?:/\d+)+)\s+is\s+',
                     stripped, re.IGNORECASE)
        if m:
            current_port = m.group(1) + m.group(2)
            result.setdefault(current_port, {})
            headers = []
            continue

        if current_port is None:
            continue

        # "0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored"
        m = re.search(r'(\d+)\s+input errors.*?(\d+)\s+CRC.*?(\d+)\s+frame.*?(\d+)\s+overrun', stripped)
        if m:
            result[current_port].update({
                "Rx_InputErrors": int(m.group(1)),
                "CRCErrors":      int(m.group(2)),
                "FrameErrors":    int(m.group(3)),
                "Overrun":        int(m.group(4)),
            })
            continue

        # "0 output errors, 0 collisions, 0 interface resets"
        m = re.search(r'(\d+)\s+output errors.*?(\d+)\s+collisions', stripped)
        if m:
            result[current_port].update({
                "Tx_OutputErrors": int(m.group(1)),
                "Collisions":      int(m.group(2)),
            })
            continue

    return result
class MailSender:
    """結果をメールで送信する"""

    @staticmethod
    def send(smtp_cfg: SmtpConfig, subject: str, body_text: str,
             attachment_paths: list = None) -> str:
        """
        メール送信。成功時は空文字、失敗時はエラーメッセージを返す。
        attachment_paths: 添付ファイルパスのリスト
        """
        try:
            to_list = [a.strip() for a in smtp_cfg.to_addrs.split(",") if a.strip()]
            if not to_list:
                return "送信先アドレスが設定されていません"

            files = [p for p in (attachment_paths or []) if os.path.isfile(p)]

            if files:
                msg = MIMEMultipart("mixed")
                msg.attach(MIMEText(body_text, "plain", "utf-8"))
                for fpath in files:
                    with open(fpath, "rb") as f:
                        part = MIMEBase("application", "octet-stream")
                        part.set_payload(f.read())
                    encoders.encode_base64(part)
                    fname = os.path.basename(fpath)
                    # filename をキーワード引数で渡すとRFC2231エンコーディングが自動適用
                    part.add_header("Content-Disposition", "attachment",
                                    filename=("utf-8", "", fname))
                    part.add_header("Content-Type", "application/octet-stream",
                                    name=("utf-8", "", fname))
                    msg.attach(part)
            else:
                msg = MIMEMultipart()
                msg.attach(MIMEText(body_text, "plain", "utf-8"))

            msg["From"]    = smtp_cfg.from_addr
            msg["To"]      = ", ".join(to_list)
            msg["Subject"] = f"{smtp_cfg.subject_prefix} {subject}"
            msg["Date"]    = datetime.now().strftime("%a, %d %b %Y %H:%M:%S +0900")

            # SMTP接続
            if smtp_cfg.use_tls:
                server = smtplib.SMTP(smtp_cfg.server, smtp_cfg.port, timeout=30)
                server.ehlo()
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
            else:
                server = smtplib.SMTP(smtp_cfg.server, smtp_cfg.port, timeout=30)
                server.ehlo()

            if smtp_cfg.username and smtp_cfg.password:
                server.login(smtp_cfg.username, smtp_cfg.password)

            server.sendmail(smtp_cfg.from_addr, to_list, msg.as_string())
            server.quit()
            return ""

        except Exception as e:
            return str(e)

# ============================================================
# 履歴管理・差分分析
# ============================================================
def _counter_delta(val: int, prev_val: int) -> int:
    """カウンター増分を巻き戻り(ラップ/機器再起動)補正して非負で返す（v2.3.34）。

    機器の CRC/エラーカウンター等が上限で 32/64bit ラップする、または機器再起動で
    リセットされると `val - prev_val` が負になり、extract_error_deltas が d<=0 を無言
    除外して**巻き戻り後に発生した新規エラーを見逃す**（境界値試験で発見）。
    - 通常(val>=prev): そのまま val-prev。
    - 巻き戻り(val<prev): 32/64bit ラップとして +width を試み、補正増分が元カウンタ幅内
      (< prev)なら妥当なラップとして採用。説明できない後退は機器再起動(リセット)とみなし、
      再起動後の現在値 val を増分として報告（＝エラーを隠さない）。"""
    d = val - prev_val
    if d >= 0:
        return d
    width = 2**32 if prev_val < 2**32 else 2**64
    wrapped = val + width - prev_val
    if 0 <= wrapped < prev_val:      # 妥当なラップ増分
        return wrapped
    return val                        # 再起動(カウンタリセット) → 現在値を増分とみなす


class HistoryManager:
    """取得結果の履歴保存と前回比較を担当"""

    @staticmethod
    def _safe_filename(name: str) -> str:
        """ファイル名として安全な文字列に変換"""
        return re.sub(r'[^\w\-.]', '_', name)[:100]

    @staticmethod
    def _history_file(device_name: str, host: str, protocol: str) -> Path:
        """機器別の履歴ファイルパス"""
        key = HistoryManager._safe_filename(f"{device_name}_{host}_{protocol}")
        return HISTORY_DIR / f"{key}.json"

    @staticmethod
    def load(device_name: str, host: str, protocol: str) -> list:
        """機器の全履歴を読み込む（新しい順）"""
        path = HistoryManager._history_file(device_name, host, protocol)
        if not path.exists():
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    @staticmethod
    def get_previous(device_name: str, host: str, protocol: str) -> dict:
        """最新の1件（前回値）を取得。無ければ None"""
        history = HistoryManager.load(device_name, host, protocol)
        return history[0] if history else None

    @staticmethod
    def save(result: dict, parsed: dict, source: str = "manual"):
        """取得結果をパース済みカウンターと共に保存。
        source: "manual"（手動取得）または "auto"（スケジュール自動取得）
        """
        if result.get("status") != "ok":
            return
        try:
            HISTORY_DIR.mkdir(parents=True, exist_ok=True)
            path = HistoryManager._history_file(
                result["device"], result["host"],
                result.get("protocol", "telnet"))

            entry = {
                "timestamp": result.get("timestamp", ""),
                "vendor": result.get("vendor", ""),
                "protocol": result.get("protocol", "telnet"),
                "elapsed": result.get("elapsed", 0),
                "source": source,   # "manual" | "auto"
                "counters": parsed,
            }

            history = HistoryManager.load(
                result["device"], result["host"],
                result.get("protocol", "telnet"))
            history.insert(0, entry)  # 先頭に追加（新しい順）
            if len(history) > HISTORY_MAX:
                history = history[:HISTORY_MAX]

            with open(path, "w", encoding="utf-8") as f:
                json.dump(history, f, ensure_ascii=False, indent=1)
        except Exception:
            pass

    @staticmethod
    def get_previous_auto(device_name: str, host: str, protocol: str) -> dict:
        """直近の自動取得（source="auto"）エントリを返す。
        なければ通常の get_previous と同じく最新を返す（旧履歴との後方互換）。
        """
        history = HistoryManager.load(device_name, host, protocol)
        for entry in history:
            src = entry.get("source", "manual")
            if src == "auto":
                return entry
        # 旧履歴（source フィールドなし）: 最新エントリを返す（後方互換）
        return history[0] if history else None

    @staticmethod
    def compute_delta(current: dict, previous: dict) -> dict:
        """
        前回値との差分を算出。
        戻り値: { port: { name: {"current": 値, "previous": 値, "delta": 増分} } }
        """
        delta_result = {}
        if not previous or "counters" not in previous:
            return delta_result
        prev_counters = previous.get("counters", {})
        for port, counters in current.items():
            port_delta = {}
            prev_port = prev_counters.get(port, {})
            for name, val in counters.items():
                if not isinstance(val, int):
                    continue
                prev_val = prev_port.get(name)
                if isinstance(prev_val, int):
                    port_delta[name] = {
                        "current": val,
                        "previous": prev_val,
                        "delta": _counter_delta(val, prev_val),  # 巻き戻り補正で負→非負
                    }
                else:
                    port_delta[name] = {
                        "current": val,
                        "previous": None,
                        "delta": None,  # 初回取得
                    }
            if port_delta:
                delta_result[port] = port_delta
        return delta_result

    @staticmethod
    def extract_error_deltas(delta: dict) -> dict:
        """差分からエラーカウンターの増分のみ抽出（増分>0のみ）"""
        result = {}
        for port, counters in delta.items():
            port_errs = {}
            for name, info in counters.items():
                if not is_error_counter(name):
                    continue
                d = info.get("delta")
                if d is None or d <= 0:
                    continue
                port_errs[name] = info
            if port_errs:
                result[port] = port_errs
        return result


def _format_elapsed_since(prev_ts_str: str, now: datetime = None) -> tuple:
    """
    前回タイムスタンプ文字列から (経過表示文字列, 経過日数, パース成否) を返す

    例: "2026-03-20 09:00:00" → ("31日前", 31, True)
    """
    if not prev_ts_str:
        return ("", 0, False)
    try:
        prev_dt = datetime.strptime(prev_ts_str, "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return ("", 0, False)
    now = now or datetime.now()
    diff = now - prev_dt
    days = diff.days
    secs = diff.seconds
    if days >= 1:
        if days >= 7:
            weeks = days // 7
            rem_days = days - weeks * 7
            if rem_days == 0:
                label = f"{weeks}週間前"
            else:
                label = f"{weeks}週間{rem_days}日前"
        else:
            label = f"{days}日前"
    elif secs >= 3600:
        label = f"{secs // 3600}時間前"
    elif secs >= 60:
        label = f"{secs // 60}分前"
    else:
        label = f"{secs}秒前"
    return (label, days, True)


def _expected_interval_days(sched_cfg) -> float:
    """
    スケジュール設定から想定される取得間隔（日数）を返す。
    0 以下は「想定不明」扱いで、呼び出し側で警告判定を無効化すべき。
    """
    if sched_cfg is None or not getattr(sched_cfg, "enabled", False):
        return 0.0
    mode = getattr(sched_cfg, "mode", "fixed")
    try:
        if mode == "periodic":
            unit = getattr(sched_cfg, "period_unit", "days")
            value = max(int(getattr(sched_cfg, "period_value", 1)), 1)
            if unit == "days":
                return float(value)
            if unit == "weeks":
                return float(value * 7)
            if unit == "months":
                return float(value * 30)  # 概算
            return 0.0
        if mode == "fixed":
            # 曜日選択から最も間隔が大きいケースを計算
            days = getattr(sched_cfg, "days", []) or []
            return 7.0 / max(len(days), 1) if days else 1.0
        if mode == "interval":
            intv = max(int(getattr(sched_cfg, "interval_minutes", 60)), 1)
            return intv / (60.0 * 24.0)  # 分→日
    except Exception:
        return 0.0
    return 0.0


def _detect_counter_resets(delta_all: dict) -> dict:
    """
    delta<0 のポート×カウンターを抽出（カウンターラップ or 機器再起動の検知）。
    戻り値: { port: { counter_name: {"current":X, "previous":Y, "delta":Z(負)} } }
    """
    resets = {}
    for port, counters in delta_all.items():
        port_resets = {}
        for name, info in counters.items():
            d = info.get("delta")
            if d is not None and d < 0:
                port_resets[name] = info
        if port_resets:
            resets[port] = port_resets
    return resets


# ============================================================
# 設定ファイル (running-config) バックアップ
# ============================================================
class ConfigBackupManager:
    """
    機器の running-config を定期取得して <BASE_DIR>/configs/<機器>/<日時>.txt に保存。
    前回ファイルと diff を取って設定変更を検知する。
    """

    MAX_VERSIONS = 30
    STATE_FILE = CONFIG_DIR / "backup_state.json"
    # 各機器の最終バックアップ時刻を記録 (頻度判定用)

    MODES = ["off", "always", "daily", "weekly", "monthly"]
    MODE_LABELS = {
        "off":    "無効",
        "always": "毎回",
        "daily":  "1日1回",
        "weekly": "週1回",
        "monthly": "月1回",
    }

    @staticmethod
    def _safe_folder_name(device_name: str, host: str, protocol: str) -> str:
        raw = f"{device_name}_{host}_{protocol}"
        return re.sub(r'[^\w\-.]', '_', raw)[:120]

    @staticmethod
    def _safe_group_name(group: str) -> str:
        """グループ名をパスに安全な形式に変換。空なら '(未分類)'"""
        g = (group or "").strip()
        if not g:
            g = "(未分類)"
        return re.sub(r'[^\w\-.]', '_', g)[:80]

    @staticmethod
    def device_folder(device_name: str, host: str,
                       protocol: str = "telnet",
                       group: str = "") -> Path:
        """<CONFIGS_DIR>/<グループ>/<機器> を返す"""
        return (CONFIGS_DIR
                / ConfigBackupManager._safe_group_name(group)
                / ConfigBackupManager._safe_folder_name(
                    device_name, host, protocol))

    @staticmethod
    def _load_state() -> dict:
        try:
            if ConfigBackupManager.STATE_FILE.exists():
                return json.loads(
                    ConfigBackupManager.STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
        return {}

    @staticmethod
    def _save_state(state: dict):
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            ConfigBackupManager.STATE_FILE.write_text(
                json.dumps(state, ensure_ascii=False, indent=1),
                encoding="utf-8")
        except Exception:
            pass

    @staticmethod
    def should_backup_now(device_name: str, host: str, mode: str,
                          source: str = "manual") -> bool:
        """指定機器をこのタイミングでバックアップすべきか。
        source="auto" の場合は前回の自動取得からの経過で判定（手動取得を無視）。
        """
        if mode not in ("always", "daily", "weekly", "monthly"):
            return False
        if mode == "always":
            return True
        state = ConfigBackupManager._load_state()
        key = f"{device_name}|{host}"
        entry = state.get(key)
        if not entry:
            return True

        # 旧フォーマット（文字列）との後方互換
        if isinstance(entry, str):
            last_str = entry
        else:
            if source == "auto":
                last_str = entry.get("auto")
            else:
                t_manual = entry.get("manual")
                t_auto   = entry.get("auto")
                if t_manual and t_auto:
                    last_str = max(t_manual, t_auto)
                else:
                    last_str = t_manual or t_auto

        if not last_str:
            return True
        try:
            last_dt = datetime.fromisoformat(last_str)
        except (ValueError, TypeError):
            return True
        elapsed = datetime.now() - last_dt
        if mode == "daily":
            return elapsed >= timedelta(hours=24)
        if mode == "weekly":
            return elapsed >= timedelta(days=7)
        if mode == "monthly":
            return elapsed >= timedelta(days=30)
        return True

    @staticmethod
    def _normalize_for_diff(text: str) -> str:
        """設定変更検知のための正規化。タイムスタンプ・カウンター等の動的行を除去し、
        FortiGate等が表示のたびに別ソルトで再暗号化する値
        (ENC暗号値・複数行の秘密鍵/証明書ブロック)をマスクして、
        『設定変更なしなのに差分が出る』誤検知を防ぐ。"""
        import re
        skip_patterns = (
            # FortiGate: 統計・タイムスタンプ系
            r'^\s*set\s+(bytes|packets|pkts|stats|last-)',
            r'^\s*#\s*(config-version|buildno|global_vdom)',
            r'^\s*set\s+uuid\s+',
            # 一般: コメント行のタイムスタンプ
            r'^!\s*Last\s+configuration',
            r'^!\s*\d{4}-\d{2}-\d{2}',
        )
        # 表示のたびに再暗号化され得る複数行の機微フィールド
        multiline_fields = (
            "private-key", "certificate", "ca", "csr",
            "public-key", "ssl-certificate",
        )
        out = []
        in_block = False
        for line in text.splitlines():
            if in_block:
                # 閉じ引用符が来るまでブロック内は無視
                if line.rstrip().endswith('"'):
                    in_block = False
                continue
            if any(re.search(p, line, re.I) for p in skip_patterns):
                continue
            indent = line[:len(line) - len(line.lstrip())]
            stripped = line.strip()
            m = re.match(r'set\s+(\S+)\s+"(.*)$', stripped)
            if m and m.group(1) in multiline_fields:
                out.append(f'{indent}set {m.group(1)} "<MASKED>"')
                # 同一行で閉じていなければ複数行ブロック開始
                if not m.group(2).rstrip().endswith('"'):
                    in_block = True
                continue
            # 単一行のENC暗号値をマスク（毎回ソルトが変わるため）
            line = re.sub(r'(\bENC\s+)\S+', r'\1<MASKED>', line)
            out.append(line)
        return "\n".join(out)

    @staticmethod
    def _mark_backed_up(device_name: str, host: str, source: str = "manual"):
        """バックアップ完了を記録。source="auto"/"manual" で別々に管理。"""
        state = ConfigBackupManager._load_state()
        key = f"{device_name}|{host}"
        entry = state.get(key, {})
        # 旧フォーマット（文字列）との後方互換
        if isinstance(entry, str):
            entry = {"manual": entry, "auto": None}
        entry[source] = datetime.now().isoformat()
        state[key] = entry
        ConfigBackupManager._save_state(state)

    @staticmethod
    def save(device_name: str, host: str, protocol: str,
              config_text: str, group: str = "", source: str = "manual") -> dict:
        """
        config_text を保存。前回との diff 情報付き結果を返す。
        保存先: <CONFIGS_DIR>/<グループ>/<機器>/<日時>.txt
        戻り値:
        {
          "saved": True/False,
          "file": Path (保存先), "size": int,
          "changed": True/False, "added": int, "removed": int,
          "prev_file": str (前回ファイル名, なければ None),
          "is_first": 初回バックアップか
        }
        """
        info = {"saved": False, "changed": False,
                "added": 0, "removed": 0, "prev_file": None,
                "is_first": False, "file": None, "size": 0,
                "error": ""}
        if not config_text or not config_text.strip():
            info["error"] = "config内容が空のため保存スキップ"
            return info

        try:
            folder = ConfigBackupManager.device_folder(
                device_name, host, protocol, group)
            folder.mkdir(parents=True, exist_ok=True)

            # 前回ファイル (ローテーション前)
            prev_files = sorted(folder.glob("*.txt"), reverse=True)
            prev_text = None
            if prev_files:
                try:
                    prev_text = prev_files[0].read_text(
                        encoding="utf-8", errors="replace")
                    info["prev_file"] = prev_files[0].name
                except Exception:
                    pass
            else:
                info["is_first"] = True

            # 保存ファイル名 (タイムスタンプ)
            ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
            new_file = folder / f"{ts}.txt"
            # 同秒名の衝突を避ける
            seq = 0
            while new_file.exists():
                seq += 1
                new_file = folder / f"{ts}_{seq}.txt"
            new_file.write_text(config_text, encoding="utf-8")
            info["saved"] = True
            info["file"] = new_file
            info["size"] = len(config_text)

            # 最終バックアップ時刻を記録
            ConfigBackupManager._mark_backed_up(device_name, host, source)

            # ローテーション (最新 MAX_VERSIONS 件だけ残す)
            all_files = sorted(folder.glob("*.txt"), reverse=True)
            if len(all_files) > ConfigBackupManager.MAX_VERSIONS:
                for f in all_files[ConfigBackupManager.MAX_VERSIONS:]:
                    try:
                        f.unlink()
                    except Exception:
                        pass

            # Diff
            if prev_text is not None and prev_text != config_text:
                import difflib

                prev_cmp = ConfigBackupManager._normalize_for_diff(prev_text)
                new_cmp  = ConfigBackupManager._normalize_for_diff(config_text)

                if prev_cmp != new_cmp:
                    prev_lines = prev_cmp.splitlines()
                    new_lines  = new_cmp.splitlines()
                    diff_lines = list(difflib.unified_diff(
                        prev_lines, new_lines, lineterm="", n=0))
                    added = sum(1 for l in diff_lines
                                if l.startswith("+") and not l.startswith("+++"))
                    removed = sum(1 for l in diff_lines
                                  if l.startswith("-") and not l.startswith("---"))
                    info["changed"] = True
                    info["added"]   = added
                    info["removed"] = removed

        except Exception as e:
            info["error"] = str(e)
        return info

    @staticmethod
    def _decode_robust(raw_bytes) -> str:
        """
        複数のエンコーディングを試してベストエフォートでデコード。
        試行順: UTF-8 → Shift_JIS/CP932 → Latin-1
        最後の Latin-1 はどんなバイト列でも必ず成功する
        (配列長=バイト数なので情報は欠落しない)。
        """
        if raw_bytes is None:
            return ""
        if isinstance(raw_bytes, str):
            return raw_bytes
        # 1) UTF-8 (厳格)
        try:
            return raw_bytes.decode("utf-8")
        except (UnicodeDecodeError, AttributeError):
            pass
        # 2) CP932 (Windows 日本語機器の多く)
        try:
            return raw_bytes.decode("cp932")
        except (UnicodeDecodeError, AttributeError):
            pass
        # 3) EUC-JP (古いUNIX機器)
        try:
            return raw_bytes.decode("euc-jp")
        except (UnicodeDecodeError, AttributeError):
            pass
        # 4) Latin-1 (最後の砦、必ず成功)
        try:
            return raw_bytes.decode("latin-1")
        except (UnicodeDecodeError, AttributeError):
            pass
        # それでも失敗なら UTF-8 + replace
        try:
            return raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            return str(raw_bytes)

    @staticmethod
    def _clean_config_output(raw: str, command: str) -> str:
        """
        機器出力から config 本体を抽出・クリーンアップ。
        以下を除去/修正する:
        - ANSIエスケープシーケンス (色・カーソル制御)
        - 端末制御文字 (xterm bracketed-paste、DECSET等)
        - バックスペース制御 (ssh/telnetプロンプトのカーソル操作)
        - ページング表示文字列 (" --More-- ")
        - ベル文字/BEL/NUL
        - コマンドエコー行
        - 末尾のプロンプト行
        """
        if not raw:
            return ""

        text = raw

        # 1. \r\n / \r を \n に統一
        text = text.replace("\r\n", "\n").replace("\r", "\n")

        # 2. ANSIエスケープシーケンスを除去 (ESC[ ... 制御文字)
        #    例: "\x1b[?2004h", "\x1b[0m", "\x1b[1;37m", "\x1b[K"
        text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
        # 3. ESC の他の続き (ESC + 1文字、OSC等)
        text = re.sub(r'\x1b[\]P].*?\x07', '', text)  # OSC
        text = re.sub(r'\x1b[=>()]\w?', '', text)  # 各種モード
        text = re.sub(r'\x1b.', '', text)  # 残りの ESC + 1文字

        # 4. バックスペース処理 (BS削除: 前の1文字を消す、連続BSも対応)
        #    例: "swXXXX\x08\x08\x08\x0803" → "sw03"
        result_chars = []
        for ch in text:
            if ch == '\x08':
                if result_chars:
                    result_chars.pop()
            else:
                result_chars.append(ch)
        text = ''.join(result_chars)

        # 5. ページング文字列の除去
        text = re.sub(r'--More--\s*\x1b?\[?[KJ]?', '', text, flags=re.IGNORECASE)
        text = re.sub(r'--More--[^\n]*', '', text, flags=re.IGNORECASE)
        text = re.sub(r'<--- More --->[^\n]*', '', text)
        # Juniper の ---(more)--- や ---(more 12%)---
        text = re.sub(r'---\(more[^)]*\)---[^\n]*', '', text, flags=re.IGNORECASE)

        # 6. NUL / BEL 等の削除
        text = text.replace('\x00', '').replace('\x07', '')

        # 7. その他の制御文字削除 (タブ・改行は保持)
        text = re.sub(r'[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]', '', text)

        lines = text.split("\n")

        # 8. 先頭からコマンドエコー行を探して次行から採用
        start = 0
        cmd_short = (command or "").strip().split("\n")[0].strip()
        if cmd_short:
            for i, line in enumerate(lines[:10]):  # 先頭10行以内
                if cmd_short in line:
                    start = i + 1
                    break
        # さらに先頭の空行をスキップ
        while start < len(lines) and not lines[start].strip():
            start += 1
        body = lines[start:]

        # 9. 末尾のプロンプト行を除去 (複数回試行)
        for _ in range(3):
            while body and body[-1].strip():
                last = body[-1].strip()
                # プロンプト判定: "hostname#" "hostname>" "[user@host]$" "name(config)#" 等
                if re.match(
                        r'^[\w\-.\[\]\(\)@/:~]+[#>$%]\s*$', last) and len(last) < 80:
                    body.pop()
                else:
                    break
            # 末尾の空行除去
            while body and not body[-1].strip():
                body.pop()

        # 10. 各行の末尾スペース削除
        body = [line.rstrip() for line in body]

        return "\n".join(body).strip() + "\n"


# ============================================================
# システムログ・詳細ログ (show log / show tech-support) 取得管理
# ============================================================
class DeviceLogManager:
    """
    機器の show log / show tech-support の出力を定期取得して
    <BASE_DIR>/device_logs/<kind>/<機器>/<日時>.txt に保存。
    - 機器ごとサブフォルダ、世代ローテーション (MAX_VERSIONS)
    - 前回との差分行数を記録 (参考情報)
    - daily/weekly の場合は STATE_FILE に最終取得時刻を保存
    kind = "log"  : システムログ  (show log / show logging 等)
    kind = "tech" : 詳細診断ログ (show tech-support 等)
    """
    MAX_VERSIONS = 30
    STATE_FILE = CONFIG_DIR / "devlog_state.json"

    MODES = ["off", "always", "daily", "weekly", "monthly"]
    MODE_LABELS = {
        "off":    "無効",
        "always": "毎回",
        "daily":  "1日1回",
        "weekly": "週1回",
        "monthly": "月1回",
    }

    KIND_LABELS = {
        "log":  "システムログ",
        "tech": "詳細ログ (tech-support)",
        "info": "診断情報",
    }

    @staticmethod
    def _safe_name(name: str) -> str:
        """パスとして安全な名前に変換 (使えない文字は _ に)"""
        if not name:
            name = "_"
        return re.sub(r'[^\w\-.]', '_', name)[:80]

    @staticmethod
    def _safe_folder_name(device_name: str, host: str, protocol: str) -> str:
        """(レガシー互換用) 機器単位フォルダ名。現在は使われていない"""
        raw = f"{device_name}_{host}_{protocol}"
        return re.sub(r'[^\w\-.]', '_', raw)[:120]

    @staticmethod
    def group_folder(kind: str, group: str) -> Path:
        """
        kind = 'log' or 'tech' or 'info' → <LOGS_DIR>/<kind>/<グループ名>
        グループ名が空の場合は '(未分類)' を使う。
        """
        g = (group or "").strip()
        if not g:
            g = "(未分類)"
        safe_g = DeviceLogManager._safe_name(g)
        return LOGS_DIR / kind / safe_g

    @staticmethod
    def device_folder(kind: str, device_name: str, host: str,
                       protocol: str = "telnet",
                       group: str = "") -> Path:
        """kind = 'log'/'tech'/'info' → <LOGS_DIR>/<kind>/<グループ>/<機器>"""
        group_dir = DeviceLogManager.group_folder(kind, group)
        safe_dev = DeviceLogManager._safe_name(
            f"{device_name}_{host}_{protocol}")
        return group_dir / safe_dev

    @staticmethod
    def _device_file_prefix(device_name: str, host: str, protocol: str) -> str:
        """機器を一意に識別するファイル名プレフィックス"""
        # 機器名だけだと重複しうるので host と protocol で補強
        raw = f"{device_name}_{host}_{protocol}"
        return DeviceLogManager._safe_name(raw)

    @staticmethod
    def _load_state() -> dict:
        try:
            if DeviceLogManager.STATE_FILE.exists():
                return json.loads(
                    DeviceLogManager.STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
        return {}

    @staticmethod
    def _save_state(state: dict):
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            DeviceLogManager.STATE_FILE.write_text(
                json.dumps(state, ensure_ascii=False, indent=1),
                encoding="utf-8")
        except Exception:
            pass

    @staticmethod
    def _state_key(kind: str, device_name: str, host: str) -> str:
        return f"{kind}|{device_name}|{host}"

    @staticmethod
    @staticmethod
    def should_retrieve_now_reason(kind: str, device_name: str, host: str,
                                   mode: str, source: str = "manual"):
        """(取得すべきか: bool, 理由: str) を返す。理由はログ可視化用。
        判定基準は should_retrieve_now と同一。"""
        label = DeviceLogManager.MODE_LABELS.get(mode, mode)
        if mode not in ("always", "daily", "weekly", "monthly"):
            return False, f"mode={label}(対象外)→スキップ"
        if mode == "always":
            return True, f"mode={label}→取得"
        state = DeviceLogManager._load_state()
        key = DeviceLogManager._state_key(kind, device_name, host)
        entry = state.get(key)
        if not entry:
            return True, f"mode={label}/前回記録なし→取得"
        if isinstance(entry, str):
            last_str = entry
        elif source == "auto":
            last_str = entry.get("auto")
        else:
            t_m, t_a = entry.get("manual"), entry.get("auto")
            last_str = max(t_m, t_a) if (t_m and t_a) else (t_m or t_a)
        if not last_str:
            return True, f"mode={label}/前回({source})記録なし→取得"
        try:
            last_dt = datetime.fromisoformat(last_str)
        except (ValueError, TypeError):
            return True, f"mode={label}/前回時刻が不正→取得"
        now = datetime.now()
        # 暦の区切りで判定する（ローリング経過時間だと機器ごとに取得日がバラけ、
        # 毎日どれかが期限を迎えて結局毎日届くため）。
        #   daily   : 暦日が変わったら取得（1日1回）
        #   weekly  : ISO週(月曜起点)が変わったら取得 → 週の最初の収集で全機器一斉
        #   monthly : 暦月が変わったら取得
        if mode == "daily":
            do = (last_dt.date() != now.date())
            unit = "日"
        elif mode == "weekly":
            do = (last_dt.isocalendar()[:2] != now.isocalendar()[:2])  # (ISO年, ISO週)
            unit = "週"
        else:  # monthly
            do = ((last_dt.year, last_dt.month) != (now.year, now.month))
            unit = "月"
        days = (now - last_dt).total_seconds() / 86400.0
        when = last_dt.strftime("%m-%d %H:%M")
        return do, (f"mode={label}/前回{when}({source})/経過{days:.1f}日"
                    f"/同一{unit}内={'No' if do else 'Yes'}→{'取得' if do else 'スキップ'}")

    @staticmethod
    def should_retrieve_now(kind: str, device_name: str, host: str,
                             mode: str, source: str = "manual") -> bool:
        """指定機器のこの種別をこのタイミングで取得すべきか。
        source="auto" の場合は前回の自動取得からの経過で判定（手動取得を無視）。
        source="manual" の場合は前回の取得（手動・自動問わず）からの経過で判定。
        """
        do, _ = DeviceLogManager.should_retrieve_now_reason(
            kind, device_name, host, mode, source)
        return do

    @staticmethod
    def _mark_retrieved(kind: str, device_name: str, host: str,
                        source: str = "manual"):
        """取得完了を記録。source="auto"/"manual" で別々に管理。"""
        state = DeviceLogManager._load_state()
        key = DeviceLogManager._state_key(kind, device_name, host)
        entry = state.get(key, {})
        # 旧フォーマット（文字列）との後方互換
        if isinstance(entry, str):
            entry = {"manual": entry, "auto": None}
        entry[source] = datetime.now().isoformat()
        state[key] = entry
        DeviceLogManager._save_state(state)

    # ログ行の先頭タイムスタンプを判定する正規表現
    # 例: "2026 Apr 18 15:13:36 ..."  (Allied/Cisco/HP/Extreme 系 syslog風)
    #     "Apr 18 15:13:36 ..."        (Linux syslog風)
    #     "2026-04-18 15:13:36 ..."    (ISO 8601風)
    #     "*Apr 18 15:13:36.123 ..."   (Cisco IOS ms付き。* は先頭同期済みマーク)
    #     "Apr 18 2026 15:13:36..."    (米国機器の年末尾)
    _LOG_TIMESTAMP_RE = re.compile(
        r'^\s*[\*.]?\s*(?:'
        r'\d{4}[-/]\d{1,2}[-/]\d{1,2}[ T]\d{1,2}:\d{2}'  # 2026-04-18 15:13 / 2026/04/18 15:13 / ISO8601
        r'|\d{4}\s+\w{3}\s+\d{1,2}\s+\d{1,2}:\d{2}'       # 2026 Apr 18 15:13  (Allied Telesis)
        r'|\w{3}\s+\d{1,2}\s+\d{4}\s+\d{1,2}:\d{2}'       # Apr 18 2026 15:13
        r'|\w{3}\s+\d{1,2}\s+\d{1,2}:\d{2}'               # Apr 18 15:13 (Cisco/Juniper/NEC/Aruba)
        r'|\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}'         # 04/24/2026 14:12  (Extreme EXOS)
        r'|date=\d{4}-\d{2}-\d{2}\s+time=\d{2}:\d{2}'     # date=2026-04-24 time=14:12  (FortiGate)
        r'|\d{6}:\s+'                                       # 000123:  (Junos ログ番号)
        r'|\w\s+\w{3}\s+\d{1,2}\s+\d{1,2}:\d{2}'          # W Apr 24 14:12  (HP/Aruba 曜日付き)
        r')'
    )

    # 緩和版: 先頭の年が欠けた "26 Apr 18 15:13:36" "6 Apr 18..." も救済する
    # 条件: 数字1-4桁 + スペース + 月名3文字 + 日 + HH:MM
    _LOG_TIMESTAMP_LOOSE_RE = re.compile(
        r'^\s*\d{1,4}\s+\w{3}\s+\d{1,2}\s+\d{1,2}:\d{2}'
    )

    # プロンプト or コマンドエコーらしい行を識別 (誤採用防止)
    _LOG_PROMPT_RE = re.compile(
        r'^\s*[\w\-.\[\]\(\)@/:~]+[#>$%]\s*(?:show|execute|diagnose|get|display)\s+'
    )

    @staticmethod
    def _clean_log_output(raw: str, command: str) -> str:
        """
        機器の show log / show logging / show tech-support 出力から
        ログ本体を抽出。

        コマンドエコー行（awplus#show log など）の次行から末尾まで保存する。
        ヘッダー行（<date> <time>... や ---区切り線）も含めて保持する。
        """
        if not raw:
            return ""

        # 制御文字除去
        text = raw
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
        text = re.sub(r'\x1b[\]P].*?\x07', '', text)
        text = re.sub(r'\x1b[=>()]\w?', '', text)
        text = re.sub(r'\x1b.', '', text)

        # バックスペース処理
        result_chars = []
        for ch in text:
            if ch == '\x08':
                if result_chars:
                    result_chars.pop()
            else:
                result_chars.append(ch)
        text = ''.join(result_chars)

        # ページング除去
        text = re.sub(r'--More--\s*\x1b?\[?[KJ]?', '', text, flags=re.IGNORECASE)
        text = re.sub(r'--More--[^\n]*', '', text, flags=re.IGNORECASE)
        text = re.sub(r'<--- More --->[^\n]*', '', text)
        text = re.sub(r'---\(more[^)]*\)---[^\n]*', '', text, flags=re.IGNORECASE)

        # NUL/BEL等除去
        text = text.replace('\x00', '').replace('\x07', '')
        text = re.sub(r'[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]', '', text)

        lines = text.split("\n")

        # コマンドエコー行（"awplus#show log" など）の次行から採用
        # プロンプト+コマンド行を探して、その次行以降を本体とする
        cmd_short = (command or "").strip().split("\n")[-1].strip()
        start = 0
        if cmd_short:
            for i, line in enumerate(lines[:15]):
                stripped = line.strip()
                # "hostname#show log" / "hostname>show log" のような行
                if cmd_short in stripped and re.search(r'[#>$%]\s*' + re.escape(cmd_short[:10]), stripped):
                    start = i + 1
                    break
                # シンプルにコマンド文字列が含まれる行（先頭15行以内）
                if cmd_short in stripped:
                    start = i + 1
                    break

        # 先頭の空行をスキップ
        while start < len(lines) and not lines[start].strip():
            start += 1

        body = lines[start:]

        # 末尾プロンプト除去
        for _ in range(3):
            while body and body[-1].strip():
                last = body[-1].strip()
                if re.match(r'^[\w\-.\[\]\(\)@/:~]+[#>$%]\s*$', last) and len(last) < 80:
                    body.pop()
                else:
                    break
            while body and not body[-1].strip():
                body.pop()

        body = [line.rstrip() for line in body]

        while body and not body[-1].strip():
            body.pop()

        return "\n".join(body).strip() + "\n"

    @staticmethod
    def save(kind: str, device_name: str, host: str, protocol: str,
              log_text: str, group: str = "", source: str = "manual") -> dict:
        """
        log_text を保存。前回からの行数差分情報を付与して返す。
        保存先: <LOGS_DIR>/<kind>/<グループ名>/<機器フォルダ>/<日時>.txt
        戻り値:
          {
            "saved": bool, "file": Path, "size": int,
            "lines": int, "line_delta": int,  # 前回比 (+N / -N)
            "is_first": bool, "prev_file": str, "error": str
          }
        """
        info = {"saved": False, "file": None, "size": 0,
                "lines": 0, "line_delta": 0, "is_first": False,
                "prev_file": None, "error": "", "kind": kind}
        if not log_text or not log_text.strip():
            info["error"] = "ログ内容が空のため保存スキップ"
            return info
        try:
            # 機器サブフォルダ (<LOGS_DIR>/<kind>/<グループ>/<機器>)
            folder = DeviceLogManager.device_folder(
                kind, device_name, host, protocol, group)
            folder.mkdir(parents=True, exist_ok=True)

            # 前回ファイル (この機器フォルダ内の全*.txt)
            prev_files = sorted(folder.glob("*.txt"), reverse=True)
            prev_line_count = None
            if prev_files:
                try:
                    prev_text = prev_files[0].read_text(
                        encoding="utf-8", errors="replace")
                    prev_line_count = len(prev_text.splitlines())
                    info["prev_file"] = prev_files[0].name
                except Exception:
                    pass
            else:
                info["is_first"] = True

            # 保存ファイル: <日時>.txt
            ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
            new_file = folder / f"{ts}.txt"
            seq = 0
            while new_file.exists():
                seq += 1
                new_file = folder / f"{ts}_{seq}.txt"
            new_file.write_text(log_text, encoding="utf-8")
            info["saved"] = True
            info["file"] = new_file
            info["size"] = len(log_text)
            info["lines"] = len(log_text.splitlines())
            if prev_line_count is not None:
                info["line_delta"] = info["lines"] - prev_line_count

            # 最終取得時刻を記録
            DeviceLogManager._mark_retrieved(kind, device_name, host, source=source)

            # ローテーション (機器フォルダ単位で最大 MAX_VERSIONS 世代)
            dev_files = sorted(folder.glob("*.txt"), reverse=True)
            if len(dev_files) > DeviceLogManager.MAX_VERSIONS:
                for f in dev_files[DeviceLogManager.MAX_VERSIONS:]:
                    try:
                        f.unlink()
                    except Exception:
                        pass
        except Exception as e:
            info["error"] = str(e)
        return info


class LogAnalyzer:
    """
    show log / show logging テキストを解析してイベントを抽出する。
    対象:
      - CRITICAL / EMERG / ALERT レベル
      - ERROR / ERR レベル
      - WARNING / WARN レベル
      - リンクダウン / リンクアップイベント
      - 認証失敗 / 不正アクセス
    """

    # ログレベル判定
    _CRITICAL_RE = re.compile(
        r'\b(CRIT(?:ICAL)?|EMERG(?:ENCY)?|ALERT)\b', re.IGNORECASE)
    _ERROR_RE = re.compile(
        r'\b(ERR(?:OR)?)\b', re.IGNORECASE)
    _WARN_RE = re.compile(
        r'\b(WARN(?:ING)?)\b', re.IGNORECASE)

    # リンクイベント
    _LINK_DOWN_RE = re.compile(
        r'(?:link(?:\s+|-)?(?:down|fail|lost|change.*?down)|'
        r'(?:port|interface|if)\s+\S+\s+(?:went\s+)?(?:down|disconnected)|'
        r'Line\s+protocol\s+on\s+\S+.*?down|'
        r'%LINEPROTO.*?down|'
        r'%LINK-\d+-UPDOWN.*?down|'             # Cisco: %LINK-3-UPDOWN changed state to down
        r'is\s+now\s+down|'                      # HP/Aruba: port X is now down
        r'went\s+down|'
        r'Port\s+down\s+notification|'           # Allied Telesis
        r'link\s+status\s+(?:down|remote\s+fault))',  # Allied Telesis remote fault
        re.IGNORECASE)
    _LINK_UP_RE = re.compile(
        r'(?:link(?:\s+|-)?(?:up|restored|connected|change.*?up)|'
        r'(?:port|interface|if)\s+\S+\s+(?:went\s+)?(?:up|connected)|'
        r'Line\s+protocol\s+on\s+\S+.*?up|'
        r'%LINEPROTO.*?up|'
        r'%LINK-\d+-UPDOWN.*?up|'               # Cisco: %LINK-3-UPDOWN changed state to up
        r'is\s+now\s+up|'                        # HP/Aruba: port X is now up
        r'went\s+up|'
        r'Port\s+up\s+notification)',            # Allied Telesis
        re.IGNORECASE)

    # 認証失敗 / 不正アクセス
    _AUTH_FAIL_RE = re.compile(
        r'(?:auth(?:entication)?\s+(?:fail(?:ed|ure)?|error)|'
        r'login\s+(?:fail(?:ed)?|denied)|'
        r'invalid\s+(?:user|password|login)|'
        r'access\s+denied|'
        r'bad\s+password|'
        r'ssh.*?(?:fail|denied|invalid)|'
        r'telnet.*?(?:fail|denied)|'
        r'TACACS.*?(?:fail|reject)|'
        r'RADIUS.*?(?:fail|reject)|'
        r'unauthorized)',
        re.IGNORECASE)

    CATEGORIES = [
        ("critical", "🔴 CRITICAL/EMERG/ALERT"),
        ("error",    "🟠 ERROR"),
        ("warning",  "🟡 WARNING"),
        ("linkdown", "⬇ リンクダウン"),
        ("linkup",   "⬆ リンクアップ"),
        ("authfail", "🔒 認証失敗/不正アクセス"),
    ]

    @staticmethod
    def pair_link_events(analysis: dict) -> list:
        """
        linkdown / linkup 行をペアリングしてポートイベントリストを返す。
        戻り値: [
          {"port": str, "down_time": str, "up_time": str|None,
           "duration": str, "status": "recovered"|"down"},
          ...
        ]
        """
        import re
        from datetime import datetime

        # タイムスタンプ抽出パターン（Allied Telesis / Cisco / 一般的な形式）
        _TS_PATTERNS = [
            r'(\d{4}[-/]\d{1,2}[-/]\d{1,2}\s+\d{1,2}:\d{2}:\d{2})',  # 2026-05-22 13:24:51
            r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})',                  # May 22 13:24:51
            r'(\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2})',         # 5/22/2026 13:24:51
        ]
        _TS_FMTS = [
            ('%Y-%m-%d %H:%M:%S', '%Y/%m/%d %H:%M:%S'),
            ('%b %d %H:%M:%S',),
            ('%m/%d/%Y %H:%M:%S',),
        ]
        # ポート名抽出
        _PORT_RE = re.compile(
            r'(?:port|interface|if|Port|eth|gi|fa|te)\s*'
            r'([\d./]+(?:\.\d+)*)',
            re.IGNORECASE)

        def _extract_ts(line):
            for pat, fmts in zip(_TS_PATTERNS, _TS_FMTS):
                m = re.search(pat, line, re.I)
                if m:
                    ts_str = m.group(1)
                    for fmt in fmts:
                        try:
                            return datetime.strptime(ts_str, fmt), ts_str
                        except Exception:
                            pass
            return None, ""

        def _extract_port(line):
            m = _PORT_RE.search(line)
            return m.group(0).strip() if m else "不明"

        def _fmt_duration(secs):
            if secs < 60:
                return f"{int(secs)}秒"
            elif secs < 3600:
                return f"{int(secs//60)}分{int(secs%60)}秒"
            else:
                h = int(secs // 3600)
                m = int((secs % 3600) // 60)
                return f"{h}時間{m}分"

        # down イベントをポートごとに収集
        down_events: dict[str, list] = {}
        for line in analysis.get("linkdown", []):
            ts, ts_str = _extract_ts(line)
            port = _extract_port(line)
            down_events.setdefault(port, []).append((ts, ts_str, line))

        # up イベントをポートごとに収集
        up_events: dict[str, list] = {}
        for line in analysis.get("linkup", []):
            ts, ts_str = _extract_ts(line)
            port = _extract_port(line)
            up_events.setdefault(port, []).append((ts, ts_str, line))

        events = []
        # ポートごとにダウン→アップをペアリング
        all_ports = set(down_events) | set(up_events)
        for port in sorted(all_ports):
            downs = sorted(down_events.get(port, []), key=lambda x: x[0] or __import__('datetime').datetime.min)
            ups   = sorted(up_events.get(port,   []), key=lambda x: x[0] or __import__('datetime').datetime.min)

            used_ups = set()
            for d_ts, d_str, d_line in downs:
                # このダウンより後の最初のアップを探す
                matched_up = None
                for i, (u_ts, u_str, u_line) in enumerate(ups):
                    if i in used_ups:
                        continue
                    if d_ts is None or u_ts is None or u_ts >= d_ts:
                        matched_up = (i, u_ts, u_str)
                        break

                if matched_up:
                    ui, u_ts, u_str = matched_up
                    used_ups.add(ui)
                    if d_ts and u_ts:
                        secs = (u_ts - d_ts).total_seconds()
                        dur = _fmt_duration(secs)
                    else:
                        dur = "不明"
                    events.append({
                        "port": port, "down_time": d_str, "up_time": u_str,
                        "duration": dur, "status": "recovered",
                    })
                else:
                    events.append({
                        "port": port, "down_time": d_str, "up_time": None,
                        "duration": "—", "status": "down",
                    })

        return events

    @staticmethod
    def analyze(log_text: str) -> dict:
        """
        ログテキストを解析してカテゴリ別の行リストを返す。
        戻り値: {
          "critical": [...行...],
          "error":    [...行...],
          "warning":  [...行...],
          "linkdown": [...行...],
          "linkup":   [...行...],
          "authfail": [...行...],
          "total_lines": int,
        }
        """
        result = {k: [] for k, _ in LogAnalyzer.CATEGORIES}
        result["total_lines"] = 0

        if not log_text:
            return result

        for line in log_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            result["total_lines"] += 1

            if LogAnalyzer._CRITICAL_RE.search(stripped):
                result["critical"].append(stripped)
            elif LogAnalyzer._ERROR_RE.search(stripped):
                result["error"].append(stripped)
            elif LogAnalyzer._WARN_RE.search(stripped):
                result["warning"].append(stripped)

            if LogAnalyzer._LINK_DOWN_RE.search(stripped):
                result["linkdown"].append(stripped)
            elif LogAnalyzer._LINK_UP_RE.search(stripped):
                result["linkup"].append(stripped)

            if LogAnalyzer._AUTH_FAIL_RE.search(stripped):
                result["authfail"].append(stripped)

        return result

    @staticmethod
    def has_events(analysis: dict) -> bool:
        """いずれかのカテゴリにイベントがあるか"""
        return any(analysis.get(k) for k, _ in LogAnalyzer.CATEGORIES)

    # 「重大」とみなすカテゴリ（全体ログからも拾う対象）
    SEVERE_KEYS = ("critical", "error", "linkdown", "authfail")

    @staticmethod
    def severe_from_full(full_text: str, exclude_stripped: set) -> dict:
        """全体ログから重大カテゴリ(critical/error/linkdown/authfail)を抽出し、
        exclude_stripped(=新規行のstrip済み集合)に含まれない行＝既存分だけ返す。
        戻り値: {cat: [行...]} （該当が無いカテゴリは含めない）"""
        full = LogAnalyzer.analyze(full_text)  # 行はstrip済みで返る
        out = {}
        for k in LogAnalyzer.SEVERE_KEYS:
            existing = [l for l in full.get(k, []) if l not in exclude_stripped]
            if existing:
                out[k] = existing
        return out

    @staticmethod
    def summary_text(device: str, analysis: dict) -> str:
        """1行サマリーテキスト"""
        parts = []
        for key, label in LogAnalyzer.CATEGORIES:
            n = len(analysis.get(key, []))
            if n:
                parts.append(f"{label}: {n}件")
        if parts:
            return f"{device}: " + " / ".join(parts)
        return f"{device}: イベントなし"


class ReportGenerator:
    """収集結果からテキスト/HTMLレポートを生成"""

    @staticmethod
    def generate_text(results: list) -> str:
        """プレーンテキストレポート"""
        lines = []
        lines.append("=" * 70)
        lines.append(f"  {APP_TITLE} — ポートカウンターレポート")
        lines.append(f"  取得日時: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("=" * 70)
        lines.append("")

        for r in results:
            vendor_name = VENDORS.get(r.get("vendor", ""), {}).get("name", r.get("vendor", ""))
            lines.append(f"■ {r['device']} ({r['host']})  [{vendor_name}]")
            lines.append(f"  取得時刻: {r['timestamp']}")
            lines.append(f"  ステータス: {r['status']}")

            if r["status"] == "error":
                lines.append(f"  エラー: {r['error']}")
                lines.append("")
                continue

            # カウンターをパース
            parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
            errors = CounterParser.extract_errors(parsed)

            if errors:
                lines.append("  ⚠ エラーカウンター検出:")
                for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                    for cname, cval in sorted(counters.items()):
                        lines.append(f"    {port}: {cname} = {cval}")
            else:
                lines.append("  ✔ エラーカウンターなし")

            # 全カウンター概要
            if parsed:
                lines.append(f"  ポート数: {len(parsed)}")
                total_counters = sum(len(v) for v in parsed.values())
                lines.append(f"  カウンター総数: {total_counters}")

            lines.append("-" * 50)
            lines.append("")

        # 生カウンター出力
        lines.append("")
        lines.append("=" * 70)
        lines.append("  詳細カウンター出力（生データ）")
        lines.append("=" * 70)
        for r in results:
            if r["status"] == "ok" and r["output"]:
                lines.append(f"\n--- {r['device']} ({r['host']}) ---")
                lines.append(r["output"])
                lines.append("")

        return "\n".join(lines)

    @staticmethod
    def generate_html(results: list) -> str:
        """HTMLレポート"""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        html_parts = []
        html_parts.append(f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
body {{ font-family: 'Courier New', monospace; background: #0a0a0a; color: #c8d8e8; padding: 20px; }}
h1 {{ color: #00d4ff; border-bottom: 2px solid #00d4ff; padding-bottom: 8px; }}
h2 {{ color: #00ff88; margin-top: 24px; }}
h3 {{ color: #ffcc00; }}
table {{ border-collapse: collapse; margin: 10px 0; width: auto; }}
th {{ background: #1a2a3a; color: #00d4ff; padding: 6px 12px; text-align: left; border: 1px solid #2a3a4a; }}
td {{ padding: 6px 12px; border: 1px solid #2a3a4a; }}
.ok {{ color: #00ff88; }}
.err {{ color: #ff4444; font-weight: bold; }}
.warn {{ color: #ffcc00; }}
.dim {{ color: #607080; }}
pre {{ background: #141414; padding: 12px; border-radius: 4px; overflow-x: auto; font-size: 11px; }}
.summary-box {{ background: #141414; border: 1px solid #2a3a4a; border-radius: 8px; padding: 16px; margin: 12px 0; }}
</style></head><body>
<h1>🔍 {APP_TITLE}</h1>
<p>取得日時: {now}</p>
<p>対象機器数: {len(results)}</p>
""")

        # サマリー
        ok_count = sum(1 for r in results if r["status"] == "ok")
        err_count = len(results) - ok_count
        total_errors_found = 0

        html_parts.append(f"""
<div class="summary-box">
<h3>📊 サマリー</h3>
<p>成功: <span class="ok">{ok_count}</span> / 失敗: <span class="err">{err_count}</span></p>
""")

        for r in results:
            icon = "✔" if r["status"] == "ok" else "✘"
            css  = "ok" if r["status"] == "ok" else "err"
            html_parts.append(f'<p><span class="{css}">{icon}</span> {r["device"]} ({r["host"]}) <span class="dim">[{VENDORS.get(r.get("vendor",""), {}).get("name", "")}]</span>')

            if r["status"] == "ok":
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                errors = CounterParser.extract_errors(parsed)
                if errors:
                    n = sum(len(v) for v in errors.values())
                    total_errors_found += n
                    html_parts.append(f' — <span class="warn">⚠ エラーカウンター {n}件</span>')
                else:
                    html_parts.append(f' — <span class="ok">正常</span>')
            else:
                html_parts.append(f' — <span class="err">{r["error"]}</span>')
            html_parts.append("</p>")

        html_parts.append("</div>")

        # 各機器の詳細
        for r in results:
            html_parts.append(f'<h2>■ {r["device"]} ({r["host"]}) [{VENDORS.get(r.get("vendor",""), {}).get("name", "")}]</h2>')
            html_parts.append(f'<p class="dim">取得: {r["timestamp"]}</p>')

            if r["status"] == "error":
                html_parts.append(f'<p class="err">エラー: {r["error"]}</p>')
                continue

            parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
            errors = CounterParser.extract_errors(parsed)

            if errors:
                html_parts.append("<h3>⚠ エラーカウンター</h3>")
                html_parts.append("<table><tr><th>ポート</th><th>カウンター</th><th>値</th></tr>")
                for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                    for cname, cval in sorted(counters.items()):
                        html_parts.append(
                            f'<tr><td>{port}</td><td>{cname}</td>'
                            f'<td class="err">{cval}</td></tr>'
                        )
                html_parts.append("</table>")
            else:
                html_parts.append('<p class="ok">✔ エラーカウンターなし</p>')

            # 全カウンターテーブル
            if parsed:
                html_parts.append("<h3>全カウンター</h3>")
                ports = sorted(parsed.keys(), key=_port_sort_key)
                # ポートが多い場合は折りたたみ
                html_parts.append(f"<details><summary>ポート数: {len(ports)} — クリックで展開</summary>")
                html_parts.append("<table><tr><th>カウンター</th>")
                for p in ports:
                    html_parts.append(f"<th>{p}</th>")
                html_parts.append("</tr>")

                # 全カウンター名を収集
                all_names = set()
                for p in ports:
                    all_names.update(parsed[p].keys())

                for name in sorted(all_names):
                    html_parts.append(f"<tr><td>{name}</td>")
                    for p in ports:
                        val = parsed[p].get(name, "")
                        css = ""
                        if is_error_counter(name) and isinstance(val, int) and val > 0:
                            css = ' class="err"'
                        html_parts.append(f"<td{css}>{val}</td>")
                    html_parts.append("</tr>")
                html_parts.append("</table></details>")

            # 生データ
            if r["output"]:
                html_parts.append("<details><summary>生データ出力</summary>")
                html_parts.append(f"<pre>{r['output']}</pre>")
                html_parts.append("</details>")

        html_parts.append("</body></html>")
        return "".join(html_parts)

    # PDF用キャッシュ
    _pdf_jp_font = None

    @staticmethod
    def generate_pdf(result: dict, output_path: str) -> str:
        """1台分のPDFレポートを生成。成功時は空文字、失敗時はエラーメッセージ。"""
        try:
            from reportlab.lib.pagesizes import A4, landscape
            from reportlab.lib.units import mm
            from reportlab.lib import colors
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                Preformatted
            )
            from reportlab.lib.styles import ParagraphStyle
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont

            # 日本語フォント登録（初回のみ）
            if ReportGenerator._pdf_jp_font is None:
                ReportGenerator._pdf_jp_font = "Courier"
                for fp in [
                    "C:/Windows/Fonts/msgothic.ttc",
                    "C:/Windows/Fonts/meiryo.ttc",
                    "C:/Windows/Fonts/YuGothR.ttc",
                ]:
                    if os.path.isfile(fp):
                        try:
                            if "JPFont" not in pdfmetrics.getRegisteredFontNames():
                                pdfmetrics.registerFont(
                                    TTFont("JPFont", fp, subfontIndex=0))
                            ReportGenerator._pdf_jp_font = "JPFont"
                            break
                        except Exception:
                            continue
            jp = ReportGenerator._pdf_jp_font

            # スタイルを毎回直接生成（getSampleStyleSheet 不使用で衝突回避）
            st_title = ParagraphStyle("_t", fontName=jp, fontSize=14, leading=18,
                                       textColor=colors.HexColor("#00809f"),
                                       alignment=1, spaceAfter=6)
            st_body = ParagraphStyle("_b", fontName=jp, fontSize=9, leading=13)
            st_pre  = ParagraphStyle("_p", fontName="Courier", fontSize=6.5,
                                      leading=8, textColor=colors.HexColor("#333333"))
            st_err  = ParagraphStyle("_e", fontName=jp, fontSize=9, leading=13,
                                      textColor=colors.HexColor("#cc0000"))

            doc = SimpleDocTemplate(
                output_path, pagesize=landscape(A4),
                leftMargin=10*mm, rightMargin=10*mm,
                topMargin=10*mm, bottomMargin=10*mm
            )
            story = []

            r = result
            vn = VENDORS.get(r.get("vendor", ""), {}).get("name", "")
            proto_label = "SSH" if r.get("protocol") == "ssh" else "Telnet"
            story.append(Paragraph(
                f"{APP_TITLE} — {r['device']} ({r['host']}) [{vn}]", st_title))
            elapsed = r.get("elapsed", 0)
            story.append(Paragraph(
                f"取得日時: {r['timestamp']}  |  接続方式: {proto_label}  |  所要時間: {elapsed:.1f}秒", st_body))
            story.append(Spacer(1, 4*mm))

            if r["status"] == "error":
                story.append(Paragraph(f"エラー: {r['error']}", st_err))
            else:
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                errors = CounterParser.extract_errors(parsed)

                if errors:
                    n_err = sum(len(v) for v in errors.values())
                    # 前回値取得と差分計算
                    prev = HistoryManager.get_previous(
                        r["device"], r["host"], r.get("protocol", "telnet"))
                    delta_all = HistoryManager.compute_delta(parsed, prev) if prev else {}

                    header_note = ""
                    if prev:
                        header_note = f"（前回: {prev['timestamp']}）"
                    else:
                        header_note = "（履歴なし — 初回取得）"
                    story.append(Paragraph(
                        f"⚠ エラーカウンター検出 ({n_err}件) {header_note}:", st_err))
                    story.append(Spacer(1, 2*mm))
                    err_data = [["ポート", "カウンター", "値", "前回値", "増分", "説明"]]
                    # カウンター名→説明のマッピング
                    desc_map = {
                        "Rx_FCSErrors": "CRCエラー（ケーブル劣化/ポート故障）",
                        "Rx_CRCErrors": "CRCエラー（ケーブル劣化/ポート故障）",
                        "FCSErrors": "CRCエラー", "CRCErrors": "CRCエラー",
                        "Rx_AlignmentErrors": "アライメントエラー",
                        "AlignmentErrors": "アライメントエラー",
                        "Rx_SymErDurCarrier": "不正シンボル（光劣化）",
                        "SymErDurCarrier": "不正シンボル（光劣化）",
                        "Rx_Fragments": "フラグメント（64B未満+CRC不正）",
                        "Fragments": "フラグメント",
                        "Rx_Jabbers": "ジャバー（1518B超+CRC不正）",
                        "Jabbers": "ジャバー",
                        "Rx_OversizePkts": "オーバーサイズ",
                        "OversizePkts": "オーバーサイズ",
                        "Rx_UndersizePkts": "アンダーサイズ",
                        "UndersizePkts": "アンダーサイズ",
                        "Tx_Collisions": "コリジョン", "Collisions": "コリジョン",
                        "Tx_LateCollisions": "レイトコリジョン",
                        "LateCollisions": "レイトコリジョン",
                        "Tx_ExcessivCollsns": "過剰コリジョン",
                        "Tx_ExcessiveCollisions": "過剰コリジョン",
                        "ExcessivCollsns": "過剰コリジョン",
                        "ExcessiveCollisions": "過剰コリジョン",
                        "MAC_TxErr": "MAC送信エラー", "MAC_RxErr": "MAC受信エラー",
                    }
                    for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                        for cname, cval in sorted(counters.items()):
                            desc = desc_map.get(cname, "")
                            d_info = delta_all.get(port, {}).get(cname)
                            if d_info and d_info.get("previous") is not None:
                                prev_s = f"{d_info['previous']:,}"
                                d = d_info['delta']
                                if d > 0:
                                    delta_s = f"+{d:,}"
                                elif d < 0:
                                    delta_s = f"{d:,}"
                                else:
                                    delta_s = "0"
                            else:
                                prev_s = "—"
                                delta_s = "—"
                            err_data.append([port, cname, f"{cval:,}", prev_s, delta_s, desc])
                    t = Table(err_data, colWidths=[90, 120, 60, 60, 50, 180], hAlign="LEFT")
                    t.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#cc0000")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, -1), jp),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                        ("BACKGROUND", (2, 1), (2, -1), colors.HexColor("#ffcccc")),
                        ("TEXTCOLOR", (2, 1), (2, -1), colors.HexColor("#cc0000")),
                        # 増分列: 強調色
                        ("TEXTCOLOR", (4, 1), (4, -1), colors.HexColor("#cc0000")),
                        ("FONTNAME", (4, 1), (4, -1), jp),
                        ("ROWBACKGROUNDS", (0, 1), (1, -1),
                         [colors.white, colors.HexColor("#fff0f0")]),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]))
                    story.append(t)
                    story.append(Spacer(1, 6*mm))
                else:
                    story.append(Paragraph("✔ エラーカウンターなし", st_body))
                    story.append(Spacer(1, 4*mm))

                # 全カウンターをテーブル形式で出力（エラーセルをハイライト）
                if parsed:
                    story.append(Paragraph("— 全ポートカウンター —", st_body))
                    story.append(Spacer(1, 2*mm))

                    ports_sorted = sorted(parsed.keys(), key=_port_sort_key)
                    all_counter_names = sorted({n for p in ports_sorted for n in parsed[p]})

                    # ヘッダー行
                    tbl_data = [["カウンター"] + [p.replace("port", "p") for p in ports_sorted]]

                    # データ行
                    err_rows = []    # エラーカウンター行（薄黄背景）
                    red_cells = []   # 値>0のセル（赤背景）
                    for name in all_counter_names:
                        row = [name]
                        for p in ports_sorted:
                            val = parsed[p].get(name, "")
                            if isinstance(val, int):
                                row.append(f"{val:,}")
                            else:
                                row.append(str(val))
                        tbl_data.append(row)
                        data_row_idx = len(tbl_data) - 1

                        if is_error_counter(name):
                            # エラーカウンター行は常にマーク
                            err_rows.append(data_row_idx)
                            for ci, p in enumerate(ports_sorted):
                                val = parsed[p].get(name, 0)
                                if isinstance(val, int) and val > 0:
                                    red_cells.append((data_row_idx, ci + 1))

                    # テーブル作成
                    col_count = len(ports_sorted) + 1
                    col_w = max(40, int(750 / max(col_count, 1)))
                    tbl_widths = [120] + [col_w] * len(ports_sorted)

                    t = Table(tbl_data, colWidths=tbl_widths, hAlign="LEFT",
                              repeatRows=1)
                    style_cmds = [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#00809f")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTNAME", (0, 0), (-1, -1), "Courier"),
                        ("FONTSIZE", (0, 0), (-1, -1), 5.5),
                        ("FONTSIZE", (0, 0), (0, 0), 6),
                        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cccccc")),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                         [colors.white, colors.HexColor("#f5f8fa")]),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                        ("TOPPADDING", (0, 0), (-1, -1), 2),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                    ]
                    # エラーカウンター行は常に薄黄背景
                    for ri in err_rows:
                        style_cmds.append(("BACKGROUND", (0, ri), (-1, ri),
                                           colors.HexColor("#fff8e1")))
                        # カウンター名セルは濃い黄
                        style_cmds.append(("BACKGROUND", (0, ri), (0, ri),
                                           colors.HexColor("#ffecb3")))
                    # 値>0のセルは赤背景
                    for ri, ci in red_cells:
                        style_cmds.append(("BACKGROUND", (ci, ri), (ci, ri),
                                           colors.HexColor("#ffcccc")))
                        style_cmds.append(("TEXTCOLOR", (ci, ri), (ci, ri),
                                           colors.HexColor("#cc0000")))

                    t.setStyle(TableStyle(style_cmds))
                    story.append(t)

            doc.build(story)
            return ""
        except ImportError:
            return ("reportlab がインストールされていません。\n"
                    "pip install reportlab")
        except Exception as e:
            return str(e)

    @staticmethod
    def generate_error_summary_pdf(results: list, output_path: str) -> str:
        """全機器のエラーカウンターをまとめたサマリーPDFを生成。"""
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.units import mm
            from reportlab.lib import colors
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            )
            from reportlab.lib.styles import ParagraphStyle
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont

            # 日本語フォント登録（初回のみ）
            if ReportGenerator._pdf_jp_font is None:
                ReportGenerator._pdf_jp_font = "Courier"
                for fp in [
                    "C:/Windows/Fonts/msgothic.ttc",
                    "C:/Windows/Fonts/meiryo.ttc",
                    "C:/Windows/Fonts/YuGothR.ttc",
                ]:
                    if os.path.isfile(fp):
                        try:
                            if "JPFont" not in pdfmetrics.getRegisteredFontNames():
                                pdfmetrics.registerFont(
                                    TTFont("JPFont", fp, subfontIndex=0))
                            ReportGenerator._pdf_jp_font = "JPFont"
                            break
                        except Exception:
                            continue
            jp = ReportGenerator._pdf_jp_font

            st_title = ParagraphStyle("_st", fontName=jp, fontSize=16, leading=20,
                                       textColor=colors.HexColor("#cc0000"),
                                       alignment=1, spaceAfter=8)
            st_body = ParagraphStyle("_sb", fontName=jp, fontSize=10, leading=14)
            st_ok   = ParagraphStyle("_so", fontName=jp, fontSize=10, leading=14,
                                      textColor=colors.HexColor("#006600"))

            doc = SimpleDocTemplate(
                output_path, pagesize=A4,
                leftMargin=15*mm, rightMargin=15*mm,
                topMargin=15*mm, bottomMargin=15*mm
            )
            story = []
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            story.append(Paragraph("⚠ エラーカウンターサマリー", st_title))
            story.append(Paragraph(f"取得日時: {now}", st_body))

            ok = sum(1 for r in results if r["status"] == "ok")
            ng = len(results) - ok
            story.append(Paragraph(
                f"対象機器: {len(results)}台 / 成功: {ok} / 失敗: {ng}", st_body))
            story.append(Spacer(1, 6*mm))

            # エラー説明マッピング
            desc_map = {
                "Rx_FCSErrors": "CRCエラー（ケーブル劣化/ポート故障）",
                "Rx_CRCErrors": "CRCエラー（ケーブル劣化/ポート故障）",
                "FCSErrors": "CRCエラー", "CRCErrors": "CRCエラー",
                "Rx_AlignmentErrors": "アライメントエラー",
                "Rx_SymErDurCarrier": "不正シンボル（光劣化）",
                "Rx_Fragments": "フラグメント", "Fragments": "フラグメント",
                "Rx_Jabbers": "ジャバー", "Jabbers": "ジャバー",
                "Rx_OversizePkts": "オーバーサイズ", "OversizePkts": "オーバーサイズ",
                "Rx_UndersizePkts": "アンダーサイズ", "UndersizePkts": "アンダーサイズ",
                "Tx_Collisions": "コリジョン", "Tx_LateCollisions": "レイトコリジョン",
                "Tx_ExcessivCollsns": "過剰コリジョン",
                "Tx_ExcessiveCollisions": "過剰コリジョン",
                "MAC_TxErr": "MAC送信エラー", "MAC_RxErr": "MAC受信エラー",
            }

            has_any = False
            for r in results:
                _vn = VENDORS.get(r.get("vendor", ""), {}).get("name", "")
                _proto = "SSH" if r.get("protocol") == "ssh" else "Telnet"
                _elapsed = r.get("elapsed", 0)
                _suffix = f" ({_proto} {_elapsed:.1f}秒)"
                if r["status"] != "ok":
                    story.append(Paragraph(
                        f"✘ {r['device']} ({r['host']}) [{_vn}]{_suffix} — 接続エラー", st_body))
                    story.append(Spacer(1, 3*mm))
                    continue
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                errors = CounterParser.extract_errors(parsed)
                if not errors:
                    story.append(Paragraph(
                        f"✔ {r['device']} ({r['host']}) [{_vn}]{_suffix} — エラーカウンターなし", st_ok))
                    story.append(Spacer(1, 3*mm))
                    continue

                has_any = True
                n = sum(len(v) for v in errors.values())
                prev = HistoryManager.get_previous(
                    r["device"], r["host"], r.get("protocol", "telnet"))
                delta_all = HistoryManager.compute_delta(parsed, prev) if prev else {}
                prev_note = f" (前回: {prev['timestamp']})" if prev else " (初回取得)"
                story.append(Paragraph(
                    f"⚠ {r['device']} ({r['host']}) [{_vn}]{_suffix} — {n}件{prev_note}", st_body))
                story.append(Spacer(1, 2*mm))

                tbl = [["ポート", "カウンター", "値", "前回値", "増分", "説明"]]
                for port, counters in sorted(errors.items(),
                                              key=lambda x: _port_sort_key(x[0])):
                    for cn, cv in sorted(counters.items()):
                        d_info = delta_all.get(port, {}).get(cn)
                        if d_info and d_info.get("previous") is not None:
                            prev_s = f"{d_info['previous']:,}"
                            d = d_info['delta']
                            if d > 0:
                                delta_s = f"+{d:,}"
                            elif d < 0:
                                delta_s = f"{d:,}"
                            else:
                                delta_s = "0"
                        else:
                            prev_s = "—"
                            delta_s = "—"
                        tbl.append([port, cn, f"{cv:,}", prev_s, delta_s,
                                    desc_map.get(cn, "")])

                t = Table(tbl, colWidths=[90, 120, 60, 60, 50, 180], hAlign="LEFT")
                t.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#cc0000")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, -1), jp),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("BACKGROUND", (2, 1), (2, -1), colors.HexColor("#ffcccc")),
                    ("TEXTCOLOR", (2, 1), (2, -1), colors.HexColor("#cc0000")),
                    ("TEXTCOLOR", (4, 1), (4, -1), colors.HexColor("#cc0000")),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]))
                story.append(t)
                story.append(Spacer(1, 6*mm))

            if not has_any:
                story.append(Spacer(1, 6*mm))
                story.append(Paragraph(
                    "✔ 全機器でエラーカウンターは検出されませんでした。", st_ok))

            # --- ログ解析セクション ---
            log_analyses = []
            for r in results:
                log_text = ""
                prev_text = ""
                syslog_info = None
                for key in ("syslog", "techlog", "infolog"):
                    info = r.get(key)
                    if info and info.get("saved") and info.get("file"):
                        try:
                            log_text = Path(info["file"]).read_text(
                                encoding="utf-8", errors="replace")
                            syslog_info = info
                            break
                        except Exception:
                            pass
                if not log_text:
                    continue
                if syslog_info and syslog_info.get("prev_file"):
                    prev_path = Path(syslog_info["file"]).parent / syslog_info["prev_file"]
                    try:
                        prev_text = prev_path.read_text(
                            encoding="utf-8", errors="replace")
                    except Exception:
                        pass
                if prev_text:
                    prev_lines_set = set(prev_text.splitlines())
                    diff_lines = [l for l in log_text.splitlines()
                                  if l.strip() and l not in prev_lines_set]
                    diff_text = chr(10).join(diff_lines)
                    is_diff = True
                else:
                    diff_lines = []
                    diff_text = log_text
                    is_diff = False
                analysis = LogAnalyzer.analyze(diff_text)
                analysis["_is_diff"]   = is_diff
                analysis["_all_lines"] = len(log_text.splitlines())
                analysis["_new_lines"] = len(diff_text.splitlines()) if is_diff else None
                analysis["_new_line_list"] = [l.strip() for l in diff_lines] if is_diff else []
                if is_diff:
                    _new_set = set(l.strip() for l in diff_lines)
                    analysis["_severe_existing"] = LogAnalyzer.severe_from_full(log_text, _new_set)
                else:
                    analysis["_severe_existing"] = {}
                if LogAnalyzer.has_events(analysis) or is_diff:
                    log_analyses.append((r, analysis))

            if log_analyses:
                story.append(Spacer(1, 8*mm))
                story.append(Paragraph("━" * 60, st_body))
                story.append(Paragraph("📋 ログ解析レポート", st_title))
                story.append(Spacer(1, 3*mm))

                cat_colors_pdf = {
                    "critical": "#FF0000",
                    "error":    "#FF6600",
                    "warning":  "#FFD700",
                    "linkdown": "#CC0066",
                    "linkup":   "#006600",
                    "authfail": "#6600CC",
                }
                st_cat_base = ParagraphStyle(
                    "_scat", fontName=jp, fontSize=9, leading=12,
                    textColor=colors.white, leftIndent=4, spaceBefore=4)
                st_log_line = ParagraphStyle(
                    "_sll", fontName=jp, fontSize=7.5, leading=10,
                    leftIndent=12, textColor=colors.HexColor("#222222"))

                for r, analysis in log_analyses:
                    vn = VENDORS.get(r.get("vendor", ""), {}).get("name", "")
                    is_diff   = analysis.get("_is_diff", False)
                    all_lines = analysis.get("_all_lines", analysis.get("total_lines", 0))
                    new_lines = analysis.get("_new_lines")
                    if is_diff and new_lines is not None:
                        diff_label = f"新規: {new_lines}行 / 全体: {all_lines}行（前回比差分）"
                    else:
                        diff_label = f"総行数: {all_lines}行（初回/前回ファイルなし）"
                    story.append(Paragraph(
                        f"■ {r['device']} ({r['host']})  [{vn}]  {diff_label}", st_body))

                    # ── ポートリンクイベント ──────────────────
                    link_events = LogAnalyzer.pair_link_events(analysis)
                    if link_events:
                        st_ev_hdr = ParagraphStyle(
                            "_evhdr", fontName=jp, fontSize=9, leading=12,
                            textColor=colors.white, leftIndent=4, spaceBefore=4,
                            backColor=colors.HexColor("#1a365d"))
                        story.append(Paragraph(
                            f"  🔌 ポートリンクイベント  ({len(link_events)}件)",
                            st_ev_hdr))

                        from reportlab.platypus import Table, TableStyle
                        from reportlab.lib import colors as rl_colors

                        tbl_data = [["ポート", "ダウン時刻", "復旧時刻", "ダウン時間", "状態"]]
                        for ev in link_events:
                            status_str = "✅ 復旧済み" if ev["status"] == "recovered" else "⚠ 未復旧"
                            tbl_data.append([
                                ev["port"],
                                ev["down_time"] or "—",
                                ev["up_time"]   or "—",
                                ev["duration"],
                                status_str,
                            ])

                        ev_tbl = Table(tbl_data,
                                       colWidths=[35*mm, 45*mm, 45*mm, 28*mm, 25*mm])
                        ts_cmds = [
                            ("FONTNAME",     (0,0), (-1,-1), jp),
                            ("FONTSIZE",     (0,0), (-1,-1), 8),
                            ("GRID",         (0,0), (-1,-1), 0.5,
                             rl_colors.HexColor("#a0aec0")),
                            ("BACKGROUND",   (0,0), (-1,0),
                             rl_colors.HexColor("#2b6cb0")),
                            ("TEXTCOLOR",    (0,0), (-1,0), rl_colors.white),
                            ("ROWBACKGROUNDS",(0,1),(-1,-1),
                             [rl_colors.white, rl_colors.HexColor("#fafbfc")]),
                            ("VALIGN",       (0,0), (-1,-1), "MIDDLE"),
                            ("TOPPADDING",   (0,0), (-1,-1), 3),
                            ("BOTTOMPADDING",(0,0), (-1,-1), 3),
                            ("LEFTPADDING",  (0,0), (-1,-1), 4),
                        ]
                        # 未復旧行を赤背景に
                        for i, ev in enumerate(link_events, 1):
                            if ev["status"] == "down":
                                ts_cmds.append(("BACKGROUND", (0,i), (-1,i),
                                                rl_colors.HexColor("#fff5f5")))
                                ts_cmds.append(("TEXTCOLOR", (4,i), (4,i),
                                                rl_colors.HexColor("#cc0000")))
                        ev_tbl.setStyle(TableStyle(ts_cmds))
                        story.append(ev_tbl)
                        story.append(Spacer(1, 2*mm))

                    # ── 通常カテゴリ ──────────────────────────
                    for key, label in LogAnalyzer.CATEGORIES:
                        lines = analysis.get(key, [])
                        if not lines:
                            continue
                        col_hex = cat_colors_pdf.get(key, "#888888")
                        st_cat = ParagraphStyle(
                            f"_sc_{key}", fontName=jp, fontSize=9, leading=12,
                            textColor=colors.white, leftIndent=4, spaceBefore=4,
                            backColor=colors.HexColor(col_hex))
                        story.append(Paragraph(
                            f"  {label}  ({len(lines)}件)", st_cat))
                        for log_line in lines[:50]:  # PDF上限50行/カテゴリ
                            safe = log_line.replace("&", "&amp;").replace("<", "&lt;")
                            story.append(Paragraph(safe, st_log_line))
                        if len(lines) > 50:
                            story.append(Paragraph(
                                f"  …他 {len(lines)-50} 件（省略）", st_log_line))

                    # ── ⚠ 全体からの重大イベント（差分外・既存ログ含む）──
                    severe_existing = analysis.get("_severe_existing", {})
                    if severe_existing:
                        total_sev = sum(len(v) for v in severe_existing.values())
                        st_sev_hdr = ParagraphStyle(
                            "_sevhdr", fontName=jp, fontSize=9, leading=12,
                            textColor=colors.white, leftIndent=4, spaceBefore=4,
                            backColor=colors.HexColor("#8b0000"))
                        story.append(Paragraph(
                            f"  ⚠ 全体からの重大イベント（差分外・既存ログ含む / {total_sev}件）",
                            st_sev_hdr))
                        sev_labels = dict(LogAnalyzer.CATEGORIES)
                        for k in LogAnalyzer.SEVERE_KEYS:
                            lns = severe_existing.get(k, [])
                            if not lns:
                                continue
                            story.append(Paragraph(
                                f"  {sev_labels.get(k, k)}（{len(lns)}件）", st_log_line))
                            for log_line in lns[:30]:
                                safe = log_line.replace("&", "&amp;").replace("<", "&lt;")
                                story.append(Paragraph(safe, st_log_line))
                            if len(lns) > 30:
                                story.append(Paragraph(
                                    f"  …他 {len(lns)-30} 件（省略）", st_log_line))

                    # ── 🆕 新規ログ全文（分類対象外も含め内容を確認）──
                    new_list = analysis.get("_new_line_list", [])
                    if new_list:
                        st_new_hdr = ParagraphStyle(
                            "_newhdr", fontName=jp, fontSize=9, leading=12,
                            textColor=colors.white, leftIndent=4, spaceBefore=4,
                            backColor=colors.HexColor("#2f5233"))
                        story.append(Paragraph(
                            f"  🆕 新規ログ全文 ({len(new_list)}行)", st_new_hdr))
                        for log_line in new_list[:120]:
                            safe = log_line.replace("&", "&amp;").replace("<", "&lt;")
                            story.append(Paragraph(safe, st_log_line))
                        if len(new_list) > 120:
                            story.append(Paragraph(
                                f"  …他 {len(new_list)-120} 行（省略）", st_log_line))

                    story.append(Spacer(1, 4*mm))

            doc.build(story)
            return ""
        except ImportError:
            return "reportlab がインストールされていません"
        except Exception as e:
            return str(e)

    @staticmethod
    def generate_xlsx(results: list, output_path: str, sched_cfg=None) -> str:
        """Excelレポートを生成。成功時は空文字、失敗時はエラーメッセージ。"""
        try:
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill, Alignment, Border, Side

            wb = Workbook()

            # --- サマリーシート ---
            ws = wb.active
            ws.title = "サマリー"

            hdr_font = Font(name="Arial", bold=True, size=11, color="FFFFFF")
            hdr_fill = PatternFill(start_color="00809F", fill_type="solid")
            err_fill = PatternFill(start_color="FFCCCC", fill_type="solid")
            err_font = Font(name="Arial", color="CC0000", bold=True)
            thin = Side(style="thin", color="AAAAAA")
            border = Border(top=thin, left=thin, right=thin, bottom=thin)

            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ws.append([f"{APP_TITLE} — ポートカウンターレポート"])
            ws.append([f"取得日時: {now}"])
            ws.append([])

            # サマリー表
            headers = ["機器名", "ホスト", "ベンダー", "接続方式", "所要時間(秒)", "ステータス", "エラーカウンター"]
            ws.append(headers)
            for col in range(1, len(headers) + 1):
                c = ws.cell(row=4, column=col)
                c.font = hdr_font
                c.fill = hdr_fill
                c.alignment = Alignment(horizontal="center")
                c.border = border

            for r in results:
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis")) if r["status"] == "ok" else {}
                errors = CounterParser.extract_errors(parsed)
                err_str = "なし"
                if r["status"] != "ok":
                    err_str = f"接続エラー: {r['error']}"
                elif errors:
                    parts = []
                    for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                        for cn, cv in sorted(counters.items()):
                            parts.append(f"{port}:{cn}={cv}")
                    err_str = ", ".join(parts)

                row_num = ws.max_row + 1
                proto_label = "SSH" if r.get("protocol") == "ssh" else "Telnet"
                elapsed = r.get("elapsed", 0)
                ws.append([r["device"], r["host"],
                           VENDORS.get(r.get("vendor", ""), {}).get("name", ""),
                           proto_label, round(elapsed, 1),
                           r["status"].upper(), err_str])
                for col in range(1, len(headers) + 1):
                    ws.cell(row=row_num, column=col).border = border
                if errors or r["status"] != "ok":
                    for col in range(1, len(headers) + 1):
                        c = ws.cell(row=row_num, column=col)
                        c.fill = err_fill
                        if col == 6:
                            c.font = err_font

            # 列幅調整
            ws.column_dimensions["A"].width = 20
            ws.column_dimensions["B"].width = 18
            ws.column_dimensions["C"].width = 22
            ws.column_dimensions["D"].width = 10
            ws.column_dimensions["E"].width = 14
            ws.column_dimensions["F"].width = 10
            ws.column_dimensions["G"].width = 60

            # ヘッダー行（4行目まで）を固定
            ws.freeze_panes = "A5"

            # --- エラーサマリーシート ---
            ws_err = wb.create_sheet(title="エラーサマリー")
            ws_err.append([f"{APP_TITLE} — エラーカウンターサマリー"])
            ws_err.append([f"取得日時: {now}"])
            ws_err.append([])
            err_headers = ["機器名", "ホスト", "ベンダー", "ポート", "カウンター", "値"]
            ws_err.append(err_headers)
            for col in range(1, len(err_headers) + 1):
                c = ws_err.cell(row=4, column=col)
                c.font = hdr_font
                c.fill = PatternFill(start_color="CC0000", fill_type="solid")
                c.alignment = Alignment(horizontal="center")
                c.border = border

            has_any_error = False
            for r in results:
                if r["status"] != "ok":
                    continue
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                errors = CounterParser.extract_errors(parsed)
                for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                    for cname, cval in sorted(counters.items()):
                        has_any_error = True
                        row_num = ws_err.max_row + 1
                        ws_err.append([r["device"], r["host"],
                                        VENDORS.get(r.get("vendor", ""), {}).get("name", ""),
                                        port, cname, cval])
                        for col in range(1, len(err_headers) + 1):
                            c = ws_err.cell(row=row_num, column=col)
                            c.border = border
                        # 値セルを赤
                        vc = ws_err.cell(row=row_num, column=5)
                        vc.fill = err_fill
                        vc.font = err_font
                        vc.number_format = '#,##0'

            if not has_any_error:
                ws_err.append(["エラーカウンターは検出されませんでした"])

            # --- カウンターリセット検知セクション (delta<0) ---
            ws_err.append([])  # 空行
            ws_err.append([])  # 空行
            reset_title_row = ws_err.max_row + 1
            ws_err.append(["♻ カウンターリセット検知 (機器再起動またはカウンターラップの可能性)"])
            title_cell = ws_err.cell(row=reset_title_row, column=1)
            title_cell.font = Font(name="Arial", size=11, bold=True, color="FFFFFF")
            title_cell.fill = PatternFill(start_color="7E22CE", fill_type="solid")
            try:
                ws_err.merge_cells(start_row=reset_title_row, start_column=1,
                                   end_row=reset_title_row, end_column=7)
            except Exception:
                pass

            reset_headers = ["機器名", "ホスト", "ベンダー", "ポート", "カウンター",
                             "前回値", "今回値(減少)"]
            ws_err.append(reset_headers)
            reset_hdr_row = ws_err.max_row
            for col in range(1, len(reset_headers) + 1):
                c = ws_err.cell(row=reset_hdr_row, column=col)
                c.font = hdr_font
                c.fill = PatternFill(start_color="7E22CE", fill_type="solid")
                c.alignment = Alignment(horizontal="center")
                c.border = border

            has_any_reset = False
            for r in results:
                if r["status"] != "ok":
                    continue
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                prev = HistoryManager.get_previous(
                    r["device"], r["host"], r.get("protocol", "telnet"))
                if not prev:
                    continue
                dlt = HistoryManager.compute_delta(parsed, prev)
                resets = _detect_counter_resets(dlt)
                for port, counters in sorted(resets.items(),
                                             key=lambda x: _port_sort_key(x[0])):
                    for cname, info in sorted(counters.items()):
                        has_any_reset = True
                        row_num = ws_err.max_row + 1
                        ws_err.append([
                            r["device"], r["host"],
                            VENDORS.get(r.get("vendor", ""), {}).get("name", ""),
                            port, cname,
                            info.get("previous", ""),
                            info.get("current", ""),
                        ])
                        for col in range(1, len(reset_headers) + 1):
                            c = ws_err.cell(row=row_num, column=col)
                            c.border = border
                            if col in (6, 7) and isinstance(c.value, (int, float)):
                                c.number_format = '#,##0'
                        # 今回値セルを紫で強調
                        reset_vc = ws_err.cell(row=row_num, column=7)
                        reset_vc.fill = PatternFill(start_color="7E22CE", fill_type="solid")
                        reset_vc.font = Font(name="Arial", color="FFFFFF", bold=True)

            if not has_any_reset:
                ws_err.append(["カウンターリセットは検出されませんでした"])

            ws_err.column_dimensions["A"].width = 20
            ws_err.column_dimensions["B"].width = 18
            ws_err.column_dimensions["C"].width = 18
            ws_err.column_dimensions["D"].width = 25
            ws_err.column_dimensions["E"].width = 18
            ws_err.column_dimensions["F"].width = 18
            ws_err.column_dimensions["G"].width = 18

            # ヘッダー行（4行目まで）を固定
            ws_err.freeze_panes = "A5"

            # シート順序: サマリー → エラーサマリー → 各機器
            wb.move_sheet(ws_err, offset=-len(wb.sheetnames) + 2)

            # 各機器の詳細シート
            for r in results:
                if r["status"] != "ok":
                    continue
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                if not parsed:
                    # パース結果が空の場合、デバッグ用にシートを作成
                    safe_name = r["device"][:28].replace("/", "_")
                    ws_dbg = wb.create_sheet(title=safe_name)
                    ws_dbg.append(["⚠ パース結果が空でした（デバッグ用）"])
                    ws_dbg.append([f"ベンダー: {r.get('vendor', '')}"])
                    ws_dbg.append([f"出力文字数: {len(r['output'])}"])
                    ws_dbg.append([])
                    ws_dbg.append(["--- 生出力（抜粋: 先頭2000行） ---"])
                    for line in r["output"].splitlines()[:2000]:
                        ws_dbg.append([line])
                    continue

                safe_name = r["device"][:28].replace("/", "_")
                ws2 = wb.create_sheet(title=safe_name)

                ports = sorted(parsed.keys(), key=_port_sort_key)
                all_names = sorted({n for p in ports for n in parsed[p]}, key=_counter_sort_key)

                # 前回値取得と差分計算（ヘッダー構築前に実行）
                prev_hist = HistoryManager.get_previous(
                    r["device"], r["host"], r.get("protocol", "telnet"))
                delta_all = HistoryManager.compute_delta(parsed, prev_hist) if prev_hist else {}

                # カウンターリセット検知（delta<0 なポート×カウンター）
                resets = _detect_counter_resets(delta_all)

                # 前回取得日時＆経過日数
                prev_ts = prev_hist.get("timestamp", "") if prev_hist else ""
                elapsed_label, elapsed_days, elapsed_ok = _format_elapsed_since(prev_ts)

                # 想定間隔と比較して「長期経過」警告
                expected_days = _expected_interval_days(sched_cfg)
                long_gap_warn = ""
                if elapsed_ok and expected_days > 0 and elapsed_days > expected_days * 1.5 and elapsed_days >= 1:
                    long_gap_warn = f" ⚠ 想定({expected_days:.0f}日)超過"

                # --- Row 1: メタ情報行 ---
                if prev_hist and elapsed_ok:
                    info_text = (f"機器: {r['device']}  ／  "
                                 f"前回取得: {prev_ts}  ({elapsed_label}){long_gap_warn}  ／  "
                                 f"今回取得: {r.get('timestamp', '')}")
                elif prev_hist:
                    info_text = (f"機器: {r['device']}  ／  "
                                 f"前回取得: {prev_ts}  ／  "
                                 f"今回取得: {r.get('timestamp', '')}")
                else:
                    info_text = (f"機器: {r['device']}  ／  "
                                 f"前回取得: 初回（履歴なし）  ／  "
                                 f"今回取得: {r.get('timestamp', '')}")
                ws2.append([info_text])
                # マージして強調
                try:
                    ws2.merge_cells(start_row=1, start_column=1,
                                    end_row=1, end_column=max(len(ports) + 1, 2))
                except Exception:
                    pass
                meta_cell = ws2.cell(row=1, column=1)
                meta_cell.font = Font(name="Arial", size=10, bold=True, color="FFFFFF")
                if long_gap_warn:
                    meta_cell.fill = PatternFill(start_color="D97706", fill_type="solid")  # 警告オレンジ
                else:
                    meta_cell.fill = PatternFill(start_color="1E3A5F", fill_type="solid")  # 落ち着いた濃紺
                meta_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
                ws2.row_dimensions[1].height = 22

                # --- Row 2: カウンターヘッダー ---
                ws2.append(["カウンター"] + ports)
                for col in range(1, len(ports) + 2):
                    c = ws2.cell(row=2, column=col)
                    c.font = hdr_font
                    c.fill = hdr_fill
                    c.border = border

                # エラーカウンター行の背景色（値0でも薄く色付け）
                err_row_fill = PatternFill(start_color="FFF8E1", fill_type="solid")  # 薄黄
                err_name_fill = PatternFill(start_color="FFECB3", fill_type="solid") # 黄
                err_name_font = Font(name="Arial", color="996600", bold=True)
                # 前回比増加: 強調用オレンジ
                delta_plus_fill = PatternFill(start_color="FF6600", fill_type="solid")
                delta_plus_font = Font(name="Arial", color="FFFFFF", bold=True)
                # カウンターリセット (delta<0): 紫（再起動 or ラップ）
                reset_fill = PatternFill(start_color="7E22CE", fill_type="solid")
                reset_font = Font(name="Arial", color="FFFFFF", bold=True)
                try:
                    from openpyxl.comments import Comment
                except Exception:
                    Comment = None

                for name in all_names:
                    row_data = [name]
                    for p in ports:
                        row_data.append(parsed[p].get(name, ""))
                    ws2.append(row_data)
                    row_num = ws2.max_row
                    is_err = is_error_counter(name)
                    for col in range(1, len(ports) + 2):
                        c = ws2.cell(row=row_num, column=col)
                        c.border = border
                        # 数値セルは整数書式（E+xx 防止）
                        if col > 1 and isinstance(c.value, (int, float)):
                            c.number_format = '#,##0'
                        # 前回値と増分をコメントで付与（全カウンター対象）
                        if col > 1 and Comment is not None:
                            port = ports[col-2]
                            d_info = delta_all.get(port, {}).get(name)
                            if d_info and d_info.get("previous") is not None:
                                d = d_info["delta"]
                                sign = "+" if d > 0 else ""
                                is_reset = d < 0
                                cmt_lines = []
                                if prev_ts:
                                    cmt_lines.append(
                                        f"前回取得: {prev_ts}"
                                        + (f" ({elapsed_label})" if elapsed_ok else ""))
                                cmt_lines.append(f"前回値: {d_info['previous']:,}")
                                cmt_lines.append(f"増分: {sign}{d:,}")
                                if is_reset:
                                    cmt_lines.append("")
                                    cmt_lines.append("♻ 値が減少しています")
                                    cmt_lines.append(
                                        "機器再起動またはカウンターラップアラウンドの可能性")
                                try:
                                    c.comment = Comment("\n".join(cmt_lines), "NET::COUNTER")
                                except Exception:
                                    pass
                        # カウンターリセット (delta<0) は最優先で紫ハイライト
                        if col > 1:
                            port = ports[col-2]
                            d_info = delta_all.get(port, {}).get(name)
                            if d_info and d_info.get("delta") is not None and d_info["delta"] < 0:
                                c.fill = reset_fill
                                c.font = reset_font
                                continue  # エラー判定より優先
                        if is_err:
                            if col > 1:
                                port = ports[col-2]
                                val = parsed[port].get(name, 0)
                                d_info = delta_all.get(port, {}).get(name)
                                d_val = d_info["delta"] if d_info and d_info.get("previous") is not None else None
                                if d_val is not None and d_val > 0:
                                    # 前回比で増加: オレンジ背景（最優先）
                                    c.fill = delta_plus_fill
                                    c.font = delta_plus_font
                                elif isinstance(val, int) and val > 0:
                                    # 値 > 0 (変化なし or 初回): 赤背景＋赤太字
                                    c.fill = err_fill
                                    c.font = err_font
                                else:
                                    # 値 = 0: 薄黄背景（エラーカウンター行を識別）
                                    c.fill = err_row_fill
                            else:
                                # A列（カウンター名）: 黄背景
                                c.fill = err_name_fill
                                c.font = err_name_font

                ws2.column_dimensions["A"].width = 25
                # ポート列幅を自動調整
                for col_idx in range(2, len(ports) + 2):
                    ws2.column_dimensions[
                        ws2.cell(row=2, column=col_idx).column_letter
                    ].width = 18

                # A列とヘッダー行(Row2)を固定（Row1=メタ情報行の下）
                ws2.freeze_panes = "B3"

            # --- ログ解析シート ---
            # syslog/techlog/infolog を取得済みの機器について解析結果をまとめる
            log_analyses = []
            for r in results:
                log_text = ""
                prev_text = ""
                syslog_info = None
                for key in ("syslog", "techlog", "infolog"):
                    info = r.get(key)
                    if info and info.get("saved") and info.get("file"):
                        try:
                            log_text = Path(info["file"]).read_text(
                                encoding="utf-8", errors="replace")
                            syslog_info = info
                            break
                        except Exception:
                            pass
                if not log_text:
                    continue

                # 前回ログを読み込んで差分を取る
                is_diff = False
                if syslog_info and syslog_info.get("prev_file"):
                    prev_path = Path(syslog_info["file"]).parent / syslog_info["prev_file"]
                    try:
                        prev_text = prev_path.read_text(
                            encoding="utf-8", errors="replace")
                    except Exception:
                        pass

                if prev_text:
                    # 前回ログにない行だけ抽出（新規イベントのみ解析）
                    prev_lines = set(prev_text.splitlines())
                    new_lines  = [l for l in log_text.splitlines()
                                  if l.strip() and l not in prev_lines]
                    diff_text  = chr(10).join(new_lines)
                    is_diff    = True
                else:
                    new_lines  = []
                    diff_text  = log_text
                    is_diff    = False

                analysis = LogAnalyzer.analyze(diff_text)
                analysis["_is_diff"]   = is_diff
                analysis["_prev_file"] = syslog_info.get("prev_file", "") if syslog_info else ""
                analysis["_all_lines"] = len(log_text.splitlines())
                analysis["_new_lines"] = len(diff_text.splitlines()) if is_diff else None
                # 新規行の実テキスト（内容を確認できるように保持）
                analysis["_new_line_list"] = [l.strip() for l in new_lines] if is_diff else []
                # A+重大全体スキャン: 既存行に埋もれた重大イベントも拾う
                if is_diff:
                    new_set = set(l.strip() for l in new_lines)
                    analysis["_severe_existing"] = LogAnalyzer.severe_from_full(log_text, new_set)
                else:
                    analysis["_severe_existing"] = {}
                log_analyses.append((r, analysis))

            if log_analyses:
                ws_log = wb.create_sheet(title="ログ解析")
                ws_log.append([f"{APP_TITLE} — ログ解析レポート"])
                ws_log.append([f"取得日時: {now}"])
                ws_log.append([f"解析対象: {len(log_analyses)}台"])
                ws_log.append([])

                # カテゴリ色定義
                cat_colors = {
                    "critical": ("FF0000", "FFFFFF"),  # 赤背景・白文字
                    "error":    ("FF6600", "FFFFFF"),  # オレンジ
                    "warning":  ("FFD700", "000000"),  # 黄・黒文字
                    "linkdown": ("CC0066", "FFFFFF"),  # ピンク
                    "linkup":   ("006600", "FFFFFF"),  # 緑
                    "authfail": ("6600CC", "FFFFFF"),  # 紫
                }

                for r, analysis in log_analyses:
                    vn = VENDORS.get(r.get("vendor", ""), {}).get("name", "")
                    is_diff   = analysis.get("_is_diff", False)
                    all_lines = analysis.get("_all_lines", analysis.get("total_lines", 0))
                    new_lines = analysis.get("_new_lines")
                    prev_file = analysis.get("_prev_file", "")
                    if is_diff and new_lines is not None:
                        diff_label = f"新規: {new_lines}行 / 全体: {all_lines}行  (前回比差分)"
                    else:
                        diff_label = f"総行数: {all_lines}行  (初回取得または前回ファイルなし)"
                    dev_row = ws_log.max_row + 1
                    ws_log.append([f"■ {r['device']} ({r['host']})  [{vn}]  {diff_label}"])
                    dev_cell = ws_log.cell(row=dev_row, column=1)
                    dev_cell.font = Font(name="Arial", size=11, bold=True, color="FFFFFF")
                    dev_cell.fill = PatternFill(start_color="1E3A5F", fill_type="solid")
                    try:
                        ws_log.merge_cells(
                            start_row=dev_row, start_column=1,
                            end_row=dev_row, end_column=6)
                    except Exception:
                        pass

                    # ── ポートリンクイベント ──────────────────
                    link_events = LogAnalyzer.pair_link_events(analysis)
                    if link_events:
                        ev_hdr_row = ws_log.max_row + 1
                        ws_log.append(["  🔌 ポートリンクイベント",
                                       f"({len(link_events)}件)"])
                        ev_hdr_cell = ws_log.cell(row=ev_hdr_row, column=1)
                        ev_hdr_cell.font = Font(name="Arial", bold=True, color="FFFFFF")
                        ev_hdr_cell.fill = PatternFill(start_color="2B6CB0", fill_type="solid")
                        try:
                            ws_log.merge_cells(
                                start_row=ev_hdr_row, start_column=1,
                                end_row=ev_hdr_row, end_column=6)
                        except Exception:
                            pass

                        # 列ヘッダー
                        col_hdr_row = ws_log.max_row + 1
                        ws_log.append(["", "ポート", "ダウン時刻",
                                       "復旧時刻", "ダウン時間", "状態"])
                        for col in range(2, 7):
                            c = ws_log.cell(row=col_hdr_row, column=col)
                            c.font = Font(name="Arial", bold=True, color="FFFFFF", size=9)
                            c.fill = PatternFill(start_color="4A7FB5", fill_type="solid")
                            c.alignment = Alignment(horizontal="center")

                        # イベント行
                        for ev in link_events:
                            status_str = "✅ 復旧済み" if ev["status"] == "recovered" else "⚠ 未復旧"
                            ev_row = ws_log.max_row + 1
                            ws_log.append(["",
                                           ev["port"],
                                           ev["down_time"] or "—",
                                           ev["up_time"]   or "—",
                                           ev["duration"],
                                           status_str])
                            for col in range(2, 7):
                                c = ws_log.cell(row=ev_row, column=col)
                                c.font = Font(name="Meiryo", size=9)
                                c.alignment = Alignment(horizontal="center")
                            if ev["status"] == "down":
                                for col in range(2, 7):
                                    c = ws_log.cell(row=ev_row, column=col)
                                    c.fill = PatternFill(
                                        start_color="FFF5F5", fill_type="solid")
                                ws_log.cell(row=ev_row, column=6).font = Font(
                                    name="Meiryo", size=9,
                                    color="CC0000", bold=True)

                        ws_log.append([])

                    for key, label in LogAnalyzer.CATEGORIES:
                        lines = analysis.get(key, [])
                        if not lines:
                            continue
                        bg, fg = cat_colors.get(key, ("CCCCCC", "000000"))

                        # カテゴリタイトル行
                        cat_row = ws_log.max_row + 1
                        ws_log.append([f"  {label}  ({len(lines)}件)"])
                        cat_cell = ws_log.cell(row=cat_row, column=1)
                        cat_cell.font = Font(name="Arial", bold=True, color=fg)
                        cat_cell.fill = PatternFill(start_color=bg, fill_type="solid")
                        try:
                            ws_log.merge_cells(
                                start_row=cat_row, start_column=1,
                                end_row=cat_row, end_column=3)
                        except Exception:
                            pass

                        # ログ行（最大100件）
                        for log_line in lines[:100]:
                            ws_log.append(["", log_line])
                            lc = ws_log.cell(row=ws_log.max_row, column=2)
                            lc.font = Font(name="Courier New", size=9)
                            lc.alignment = Alignment(wrap_text=False)

                        if len(lines) > 100:
                            ws_log.append(["", f"  …他 {len(lines) - 100} 件（省略）"])

                    # ── ⚠ 全体からの重大イベント（差分外・既存ログ含む）──
                    severe_existing = analysis.get("_severe_existing", {})
                    if severe_existing:
                        total_sev = sum(len(v) for v in severe_existing.values())
                        sev_hdr_row = ws_log.max_row + 1
                        ws_log.append([f"  ⚠ 全体からの重大イベント（差分外・既存ログ含む / {total_sev}件）"])
                        shc = ws_log.cell(row=sev_hdr_row, column=1)
                        shc.font = Font(name="Arial", bold=True, color="FFFFFF")
                        shc.fill = PatternFill(start_color="8B0000", fill_type="solid")
                        try:
                            ws_log.merge_cells(start_row=sev_hdr_row, start_column=1,
                                               end_row=sev_hdr_row, end_column=6)
                        except Exception:
                            pass
                        sev_labels = dict(LogAnalyzer.CATEGORIES)
                        for k in LogAnalyzer.SEVERE_KEYS:
                            lns = severe_existing.get(k, [])
                            if not lns:
                                continue
                            ws_log.append(["", f"{sev_labels.get(k, k)} ({len(lns)}件)"])
                            lblc = ws_log.cell(row=ws_log.max_row, column=2)
                            lblc.font = Font(name="Arial", size=9, bold=True, color="8B0000")
                            for log_line in lns[:50]:
                                ws_log.append(["", log_line])
                                lc = ws_log.cell(row=ws_log.max_row, column=2)
                                lc.font = Font(name="Courier New", size=9)
                            if len(lns) > 50:
                                ws_log.append(["", f"  …他 {len(lns) - 50} 件（省略）"])

                    # ── 🆕 新規ログ全文（分類対象外も含め内容を確認できるように）──
                    new_list = analysis.get("_new_line_list", [])
                    if new_list:
                        nl_hdr_row = ws_log.max_row + 1
                        ws_log.append([f"  🆕 新規ログ全文 ({len(new_list)}行)"])
                        nhc = ws_log.cell(row=nl_hdr_row, column=1)
                        nhc.font = Font(name="Arial", bold=True, color="FFFFFF")
                        nhc.fill = PatternFill(start_color="2F5233", fill_type="solid")
                        try:
                            ws_log.merge_cells(start_row=nl_hdr_row, start_column=1,
                                               end_row=nl_hdr_row, end_column=6)
                        except Exception:
                            pass
                        for log_line in new_list[:200]:
                            ws_log.append(["", log_line])
                            lc = ws_log.cell(row=ws_log.max_row, column=2)
                            lc.font = Font(name="Courier New", size=9)
                        if len(new_list) > 200:
                            ws_log.append(["", f"  …他 {len(new_list) - 200} 行（省略）"])

                    ws_log.append([])  # 機器間空行

                ws_log.column_dimensions["A"].width = 5
                ws_log.column_dimensions["B"].width = 30
                ws_log.column_dimensions["C"].width = 22
                ws_log.column_dimensions["D"].width = 22
                ws_log.column_dimensions["E"].width = 14
                ws_log.column_dimensions["F"].width = 14
                ws_log.freeze_panes = "A5"
                wb.move_sheet(ws_log, offset=-len(wb.sheetnames) + 3)

            wb.save(output_path)
            return ""
        except ImportError:
            return ("openpyxl がインストールされていません。\n"
                    "pip install openpyxl")
        except Exception as e:
            return str(e)

    @staticmethod
    def generate_summary(results: list) -> str:
        """メール本文用の簡潔なサマリーテキスト"""
        lines = []
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ok = sum(1 for r in results if r["status"] == "ok")
        ng = len(results) - ok

        lines.append(f"{APP_TITLE}")
        lines.append(f"取得日時: {now}")
        total_elapsed = sum(r.get("elapsed", 0) for r in results)
        lines.append(f"対象機器: {len(results)}台  成功: {ok}  失敗: {ng}  合計所要時間: {total_elapsed:.1f}秒")
        lines.append("")

        for r in results:
            vname = VENDORS.get(r.get("vendor", ""), {}).get("name", "")
            vtag = f" [{vname}]" if vname else ""
            proto_label = "SSH" if r.get("protocol") == "ssh" else "Telnet"
            elapsed = r.get("elapsed", 0)
            time_tag = f" ({proto_label} {elapsed:.1f}秒)"
            if r["status"] != "ok":
                lines.append(f"  ✘ {r['device']} ({r['host']}){vtag}{time_tag} — 接続エラー")
                continue
            parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
            errors = CounterParser.extract_errors(parsed)
            # 前回値と差分: _collect_done で save前に計算済みのものを使う
            delta_all = r.get("_delta_all") or {}
            prev_ts   = r.get("_prev_timestamp")
            prev_src  = r.get("_prev_source", "")
            # フォールバック: 古い形式や _delta_all がない場合
            if not delta_all and not prev_ts:
                prev = HistoryManager.get_previous(
                    r["device"], r["host"], r.get("protocol", "telnet"))
                if prev:
                    delta_all = HistoryManager.compute_delta(parsed, prev)
                    prev_ts   = prev.get("timestamp")
                    prev_src  = prev.get("source", "")
            prev_note = ""
            if prev_ts:
                src_label = "（自動）" if prev_src == "auto" else "（手動）" if prev_src == "manual" else ""
                prev_note = f"  [前回: {prev_ts}{src_label}]"

            if errors:
                n = sum(len(v) for v in errors.values())
                # 増分ありのカウンター数を算出
                n_delta = sum(
                    1 for port, cs in errors.items()
                    for cn in cs
                    if (delta_all.get(port, {}).get(cn, {}).get("delta") or 0) > 0
                )
                delta_tag = f" / 前回比+{n_delta}件" if n_delta else ""
                lines.append(f"  ⚠ {r['device']} ({r['host']}){vtag}{time_tag} — エラーカウンター {n}件{delta_tag}{prev_note}")
                for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                    for cn, cv in sorted(counters.items()):
                        d_info = delta_all.get(port, {}).get(cn)
                        if d_info and d_info.get("previous") is not None:
                            d = d_info["delta"]
                            if d > 0:
                                lines.append(f"      {port}: {cn} = {cv} (前回比 +{d})")
                            elif d < 0:
                                lines.append(f"      {port}: {cn} = {cv} (前回比 {d})")
                            else:
                                lines.append(f"      {port}: {cn} = {cv} (変化なし)")
                        else:
                            lines.append(f"      {port}: {cn} = {cv}")
            else:
                lines.append(f"  ✔ {r['device']} ({r['host']}){vtag}{time_tag} — エラーカウンターなし{prev_note}")

        lines.append("")
        lines.append("詳細は添付レポートを参照してください。")
        return "\n".join(lines)


# ============================================================
# HTMLトレンドレポート生成 (履歴JSONから時系列チャート)
# ============================================================
class HTMLTrendReportGenerator:
    """~/.net_counter/history/*.json から時系列グラフ付きHTMLレポートを生成"""

    # チャートで表示する色 (最大8系列)
    COLORS = ["#E57373", "#FFA000", "#64B5F6", "#81C784",
              "#BA68C8", "#4DD0E1", "#FFD54F", "#F06292"]
    MAX_SERIES_PER_DEVICE = 6
    MAX_POINTS = 50

    def __init__(self, history_dir: Path):
        self.history_dir = history_dir

    def generate(self, output_path: Path, period_days=None) -> int:
        """
        運用レポート HTML を生成してファイルに書き出す。
        period_days: None=全期間、整数=過去N日間に絞る
        戻り値 = 対象機器数
        """
        self.period_days = period_days
        since = (datetime.now() - timedelta(days=period_days)
                  if period_days else None)
        # データ収集
        devices = self._collect_devices(since=since)
        stats = self._collect_stats(since=since)
        html = self._render_html(devices, stats, period_days)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        return len(devices)

    def _collect_stats(self, since=None) -> dict:
        """
        実行ログ + 過去履歴を統合して統計情報を返す。
        戻り値: {
          "total": int, "ok": int, "ng": int, "rate": float,
          "avg_elapsed": float, "oldest": str, "newest": str,
          "src_log": int, "src_history": int,
          "by_device": [{"dev","host","total","ok","ng","rate","avg_elapsed"}, ...],
          "by_error": [(err_msg, count), ...],
          "by_day": {day: {"ok": n, "ng": n}},
        }
        """
        # exec_log.jsonl から取得 (正確、成功/失敗両方)
        primary = ExecutionLogger.load(since=since)
        seen = set((e.get("ts"), e.get("dev"), e.get("host"))
                    for e in primary)
        log_n = len(primary)
        hist_n = 0

        # history/*.json から補完 (成功のみ)
        if self.history_dir.exists():
            for json_file in self.history_dir.glob("*.json"):
                try:
                    with open(json_file, "r", encoding="utf-8") as f:
                        history = json.load(f)
                    if not isinstance(history, list):
                        continue
                    stem = json_file.stem
                    parts = stem.rsplit("_", 2)
                    if len(parts) == 3:
                        dev, host, proto = parts
                    else:
                        dev, host, proto = stem, "", "telnet"
                    for entry in history:
                        ts = entry.get("timestamp", "")
                        key = (ts, dev, host)
                        if key in seen:
                            continue
                        if since is not None:
                            try:
                                dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
                                if dt < since:
                                    continue
                            except ValueError:
                                continue
                        primary.append({
                            "ts": ts, "dev": dev, "host": host,
                            "vendor": entry.get("vendor", ""),
                            "proto": entry.get("protocol", proto),
                            "status": "ok",
                            "elapsed": entry.get("elapsed", 0) or 0,
                            "error": "",
                        })
                        seen.add(key)
                        hist_n += 1
                except Exception:
                    continue

        total = len(primary)
        ok_cnt = sum(1 for e in primary if e.get("status") == "ok")
        ng_cnt = total - ok_cnt
        rate = (ok_cnt / total * 100) if total else 0
        elapsed_sum = sum(e.get("elapsed", 0) or 0 for e in primary)
        avg_elapsed = elapsed_sum / total if total else 0
        tss = sorted([e.get("ts", "") for e in primary if e.get("ts")])
        oldest = tss[0] if tss else "-"
        newest = tss[-1] if tss else "-"

        # 機器別
        dev_stats = {}
        for e in primary:
            key = (e.get("dev", "?"), e.get("host", "?"))
            if key not in dev_stats:
                dev_stats[key] = {"ok": 0, "ng": 0, "total": 0,
                                    "elapsed": 0.0}
            dev_stats[key]["total"] += 1
            dev_stats[key]["elapsed"] += e.get("elapsed", 0) or 0
            if e.get("status") == "ok":
                dev_stats[key]["ok"] += 1
            else:
                dev_stats[key]["ng"] += 1
        by_device = []
        for (dev, host), s in dev_stats.items():
            r = (s["ok"] / s["total"] * 100) if s["total"] else 0
            a = s["elapsed"] / s["total"] if s["total"] else 0
            by_device.append({
                "dev": dev, "host": host, "total": s["total"],
                "ok": s["ok"], "ng": s["ng"], "rate": r,
                "avg_elapsed": a,
            })
        by_device.sort(key=lambda x: (-x["ng"], -x["total"]))

        # エラー種別
        err_stats = {}
        for e in primary:
            if e.get("status") == "ok":
                continue
            err_msg = (e.get("error", "") or "不明なエラー").strip()[:80]
            if not err_msg:
                err_msg = "不明なエラー"
            err_stats[err_msg] = err_stats.get(err_msg, 0) + 1
        by_error = sorted(err_stats.items(), key=lambda kv: -kv[1])[:15]

        # 日別集計
        by_day = {}
        for e in primary:
            ts = e.get("ts", "")
            if len(ts) < 10:
                continue
            d = ts[:10]
            if d not in by_day:
                by_day[d] = {"ok": 0, "ng": 0}
            if e.get("status") == "ok":
                by_day[d]["ok"] += 1
            else:
                by_day[d]["ng"] += 1

        return {
            "total": total, "ok": ok_cnt, "ng": ng_cnt, "rate": rate,
            "avg_elapsed": avg_elapsed, "oldest": oldest, "newest": newest,
            "src_log": log_n, "src_history": hist_n,
            "by_device": by_device, "by_error": by_error,
            "by_day": by_day,
        }

    def _collect_devices(self, since=None) -> list:
        """履歴JSONファイルを全読み込み。since指定時は期間フィルタ適用"""
        devices = []
        if not self.history_dir.exists():
            return devices
        for json_file in sorted(self.history_dir.glob("*.json")):
            try:
                with open(json_file, "r", encoding="utf-8") as f:
                    history = json.load(f)
                if not isinstance(history, list) or not history:
                    continue
                # 期間フィルタ
                if since is not None:
                    filtered = []
                    for e in history:
                        try:
                            dt = datetime.strptime(
                                e.get("timestamp", ""), "%Y-%m-%d %H:%M:%S")
                            if dt >= since:
                                filtered.append(e)
                        except ValueError:
                            continue
                    history = filtered
                    if not history:
                        continue
                # 最新 MAX_POINTS 件を時系列順に
                entries = list(reversed(history[:self.MAX_POINTS]))
                meta = {
                    "filename": json_file.stem,
                    "vendor": entries[-1].get("vendor", "?"),
                    "protocol": entries[-1].get("protocol", "?"),
                    "count": len(entries),
                    "latest_ts": entries[-1].get("timestamp", ""),
                }
                # ファイル名 "name_host_protocol" を分解
                parts = json_file.stem.rsplit("_", 2)
                if len(parts) == 3:
                    meta["device_name"] = parts[0]
                    meta["host"] = parts[1]
                else:
                    meta["device_name"] = json_file.stem
                    meta["host"] = ""
                # 各エントリからエラーカウンターの全ポート合計を時系列に
                series_by_counter = self._extract_series(entries)
                devices.append((meta["device_name"], meta, entries, series_by_counter))
            except Exception:
                continue
        return devices

    def _extract_series(self, entries: list) -> dict:
        """エントリ群から {counter_name: [値1, 値2, ...]} を抽出 (時系列順)"""
        all_counter_series = {}
        for entry in entries:
            counters = entry.get("counters", {})
            # 全ポートのエラーカウンターを合計
            totals = {}
            for _port, cntrs in counters.items():
                if not isinstance(cntrs, dict):
                    continue
                for name, val in cntrs.items():
                    if not is_error_counter(name):
                        continue
                    if not isinstance(val, int):
                        continue
                    totals[name] = totals.get(name, 0) + val
            # 各カウンターに値を追加 (無ければ 0)
            for name in list(all_counter_series.keys()) + list(totals.keys()):
                if name not in all_counter_series:
                    all_counter_series[name] = []
                # 系列長を揃える (長さが今の追加位置に揃ってなければ0埋め)
        # 全エラーカウンター (値0でも含む、系列の長さを揃える)
        all_counter_series = {}
        for i, entry in enumerate(entries):
            counters = entry.get("counters", {})
            totals = {}
            for _port, cntrs in counters.items():
                if not isinstance(cntrs, dict):
                    continue
                for name, val in cntrs.items():
                    if is_error_counter(name) and isinstance(val, int):
                        totals[name] = totals.get(name, 0) + val
            # エントリの時点で全てのカウンターに値を (0 or 実値)
            for name in all_counter_series:
                all_counter_series[name].append(totals.get(name, 0))
            for name, val in totals.items():
                if name not in all_counter_series:
                    # 過去エントリは 0 で埋める
                    all_counter_series[name] = [0] * i + [val]
        # 最大値でソート
        ranked = sorted(all_counter_series.items(),
                         key=lambda kv: max(kv[1]) if kv[1] else 0,
                         reverse=True)
        # チャート用: 非零のみ・上位MAX_SERIES_PER_DEVICE件
        chart_filtered = [(k, v) for k, v in ranked if v and max(v) > 0]
        chart_series = dict(chart_filtered[:self.MAX_SERIES_PER_DEVICE])
        # 全件 (値0含む) — サマリーテーブル用
        all_series = dict(ranked)
        return {
            "chart": chart_series,
            "all": all_series,
            "total_detected": len(all_series),
            "nonzero_count": len(chart_filtered),
            "chart_shown": len(chart_series),
        }

    def _render_html(self, devices: list, stats: dict = None,
                     period_days=None) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        device_count = len(devices)
        period_label = (f"過去{period_days}日" if period_days else "全期間")
        stats = stats or {"total": 0, "ok": 0, "ng": 0, "rate": 0,
                           "avg_elapsed": 0, "oldest": "-", "newest": "-",
                           "src_log": 0, "src_history": 0,
                           "by_device": [], "by_error": [], "by_day": {}}

        # HTMLヘッダー
        head = """<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="UTF-8">
<title>NET::COUNTER 運用レポート</title>
<style>
* { box-sizing: border-box; }
body {
    background: #0a0a0a; color: #00FFCC;
    font-family: "Consolas", "Courier New", "MS Gothic", monospace;
    margin: 0; padding: 20px;
}
h1 { color: #00FFCC; border-bottom: 2px solid #00809F;
     padding-bottom: 10px; margin-top: 0; font-size: 1.5em; }
h2 { color: #FFA000; border-bottom: 1px solid #333;
     padding-bottom: 6px; margin-top: 32px; font-size: 1.15em; }
.meta { color: #888; margin-bottom: 20px; font-size: 0.9em; }
.section { background: #141414; padding: 16px; margin: 14px 0;
           border-left: 4px solid #00809F; border-radius: 2px; }
.section.err { border-left-color: #E57373; }
.device { background: #141414; padding: 16px; margin: 14px 0;
          border-left: 4px solid #00809F; border-radius: 2px; }
.device h3 { color: #00FFCC; margin: 0 0 6px 0; font-size: 1.1em; }
.device .meta-line { color: #AAA; font-size: 0.85em; margin-bottom: 12px; }
.chart-wrap { background: #0a0a0a; padding: 10px; border: 1px solid #222; }
canvas { max-height: 320px !important; }
.kpi-grid { display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 12px; margin-bottom: 10px; }
.kpi { background: #0f0f0f; border: 1px solid #222; padding: 10px 14px;
       border-radius: 2px; }
.kpi .label { color: #888; font-size: 0.8em; }
.kpi .value { color: #00FFCC; font-size: 1.4em; font-weight: bold;
              margin-top: 2px; }
.kpi .value.ok { color: #81C784; }
.kpi .value.err { color: #E57373; }
.kpi .value.warn { color: #FFA000; }
table { width: 100%; border-collapse: collapse; margin-top: 12px;
        font-size: 0.88em; }
th, td { padding: 6px 10px; border: 1px solid #2a2a2a; text-align: right; }
th { background: #1c1c1c; color: #00FFCC; font-size: 0.85em; }
td.label { text-align: left; color: #FFA000; }
td.num-high { color: #E57373; font-weight: bold; }
td.num-ok { color: #81C784; }
td.num-err { color: #E57373; font-weight: bold; }
td.num-warn { color: #FFA000; }
td.num-dim { color: #555; }
.src-note { color: #666; font-size: 0.8em; margin-top: 10px;
            padding-top: 8px; border-top: 1px dashed #222; }
.no-data { color: #555; font-style: italic; padding: 20px 10px;
           text-align: center; }
.footer { color: #444; font-size: 0.75em; margin-top: 30px;
          border-top: 1px solid #1f1f1f; padding-top: 10px; }
</style>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0"></script>
</head>
<body>
"""
        out = [head]
        out.append('<h1>📊 NET::COUNTER 運用レポート</h1>')
        out.append(f'<div class="meta">生成日時: {now}<br>'
                    f'対象期間: {period_label} / 対象機器数: {device_count}</div>')

        # --- 全体サマリー ---
        rate_cls = ("ok" if stats["rate"] >= 95 else
                    "warn" if stats["rate"] >= 80 else "err")
        ng_cls = "err" if stats["ng"] > 0 else ""
        out.append('<div class="section">')
        out.append('<h2 style="margin-top:0">📈 全体サマリー</h2>')
        out.append('<div class="kpi-grid">')
        out.append(f'<div class="kpi"><div class="label">実行回数</div>'
                    f'<div class="value">{stats["total"]:,}</div></div>')
        out.append(f'<div class="kpi"><div class="label">成功</div>'
                    f'<div class="value ok">{stats["ok"]:,}</div></div>')
        out.append(f'<div class="kpi"><div class="label">失敗</div>'
                    f'<div class="value {ng_cls}">{stats["ng"]:,}</div></div>')
        out.append(f'<div class="kpi"><div class="label">成功率</div>'
                    f'<div class="value {rate_cls}">{stats["rate"]:.1f}%</div></div>')
        out.append(f'<div class="kpi"><div class="label">平均実行時間</div>'
                    f'<div class="value">{stats["avg_elapsed"]:.2f}s</div></div>')
        out.append(f'<div class="kpi"><div class="label">最古ログ</div>'
                    f'<div class="value" style="font-size:0.95em">{self._esc(stats["oldest"])}</div></div>')
        out.append(f'<div class="kpi"><div class="label">最新ログ</div>'
                    f'<div class="value" style="font-size:0.95em">{self._esc(stats["newest"])}</div></div>')
        out.append('</div>')
        src_note = (f'データソース: 実行ログ {stats["src_log"]:,}件'
                     + (f' + 過去履歴 {stats["src_history"]:,}件 (成功のみ補完)'
                        if stats["src_history"] > 0 else ''))
        out.append(f'<div class="src-note">{src_note}</div>')
        out.append('</div>')

        # --- 機器別統計テーブル ---
        if stats["by_device"]:
            out.append('<div class="section">')
            out.append('<h2 style="margin-top:0">🖥 機器別 統計</h2>')
            out.append('<table>')
            out.append('<thead><tr>'
                        '<th class="label">機器名</th>'
                        '<th class="label">ホスト</th>'
                        '<th>実行</th><th>成功</th><th>失敗</th>'
                        '<th>成功率</th><th>平均時間</th>'
                        '</tr></thead><tbody>')
            for d in stats["by_device"]:
                r_cls = ("num-ok" if d["rate"] >= 95 else
                         "num-warn" if d["rate"] >= 80 else "num-err")
                ng_cls_row = "num-err" if d["ng"] > 0 else "num-dim"
                out.append('<tr>'
                            f'<td class="label">{self._esc(d["dev"])}</td>'
                            f'<td class="label" style="color:#888">{self._esc(d["host"])}</td>'
                            f'<td>{d["total"]:,}</td>'
                            f'<td class="num-ok">{d["ok"]:,}</td>'
                            f'<td class="{ng_cls_row}">{d["ng"]:,}</td>'
                            f'<td class="{r_cls}">{d["rate"]:.1f}%</td>'
                            f'<td>{d["avg_elapsed"]:.2f}s</td>'
                            '</tr>')
            out.append('</tbody></table>')
            out.append('</div>')

        chart_scripts = []

        # --- エラー種別内訳 (横棒チャート) ---
        if stats["by_error"]:
            out.append('<div class="section err">')
            out.append('<h2 style="margin-top:0;color:#E57373">⚠ エラー種別 内訳</h2>')
            out.append('<div class="chart-wrap">'
                        '<canvas id="err_chart" '
                        'style="max-height:360px !important"></canvas>'
                        '</div>')
            err_labels = [e[0] for e in stats["by_error"]]
            err_counts = [e[1] for e in stats["by_error"]]
            chart_scripts.append(f"""
new Chart(document.getElementById('err_chart'), {{
  type: 'bar',
  data: {{
    labels: {json.dumps(err_labels)},
    datasets: [{{
      label: '発生回数', data: {json.dumps(err_counts)},
      backgroundColor: '#E57373CC', borderColor: '#E57373', borderWidth: 1
    }}]
  }},
  options: {{
    indexAxis: 'y', responsive: true, maintainAspectRatio: false,
    plugins: {{ legend: {{ display: false }} }},
    scales: {{
      x: {{ beginAtZero: true,
            ticks: {{ color: '#888', precision: 0 }},
            grid: {{ color: '#1a1a1a' }} }},
      y: {{ ticks: {{ color: '#CCC', font: {{ size: 10 }} }},
            grid: {{ color: '#1a1a1a' }} }}
    }}
  }}
}});""")
            out.append('</div>')

        # --- 日別実行回数 (積み上げ棒) ---
        if stats["by_day"]:
            out.append('<div class="section">')
            out.append('<h2 style="margin-top:0">📅 日別 実行回数</h2>')
            out.append('<div class="chart-wrap">'
                        '<canvas id="day_chart"></canvas>'
                        '</div>')
            days_sorted = sorted(stats["by_day"].keys())
            oks = [stats["by_day"][d]["ok"] for d in days_sorted]
            ngs = [stats["by_day"][d]["ng"] for d in days_sorted]
            chart_scripts.append(f"""
new Chart(document.getElementById('day_chart'), {{
  type: 'bar',
  data: {{
    labels: {json.dumps(days_sorted)},
    datasets: [
      {{ label: '成功', data: {json.dumps(oks)},
         backgroundColor: '#81C784CC' }},
      {{ label: '失敗', data: {json.dumps(ngs)},
         backgroundColor: '#E57373CC' }}
    ]
  }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    plugins: {{
      legend: {{ labels: {{ color: '#CCC' }} }},
      tooltip: {{ mode: 'index', intersect: false }}
    }},
    scales: {{
      x: {{ stacked: true,
            ticks: {{ color: '#888', maxRotation: 40, font: {{ size: 9 }} }},
            grid: {{ color: '#1a1a1a' }} }},
      y: {{ stacked: true, beginAtZero: true,
            ticks: {{ color: '#888', precision: 0 }},
            grid: {{ color: '#1a1a1a' }} }}
    }}
  }}
}});""")
            out.append('</div>')

        # --- 機器別トレンドチャート (既存) ---
        if devices:
            out.append('<h2>📡 機器別 エラーカウンタートレンド</h2>')
        elif stats["total"] == 0:
            out.append('<div class="no-data">履歴データが見つかりません。'
                        '一度以上「取得実行」を行ってください。</div>')

        for idx, (name, meta, entries, series_info) in enumerate(devices):
            labels = [e.get("timestamp", "")[5:16] for e in entries]
            chart_series = series_info.get("chart", {})
            all_series = series_info.get("all", {})
            total_detected = series_info.get("total_detected", 0)
            nonzero_count = series_info.get("nonzero_count", 0)
            chart_shown = series_info.get("chart_shown", 0)

            out.append('<div class="device">')
            out.append(f'<h3>📡 {self._esc(name)}</h3>')
            out.append(f'<div class="meta-line">'
                        f'{self._esc(meta.get("host", ""))} / '
                        f'{self._esc(meta.get("vendor", ""))} / '
                        f'{self._esc(meta.get("protocol", ""))} / '
                        f'取得回数: {meta.get("count", 0)}回 / '
                        f'最終取得: {self._esc(meta.get("latest_ts", ""))}'
                        f'</div>')
            # 検出情報バッジ
            out.append(f'<div class="meta-line" style="color:#888">'
                        f'検出エラーカウンター: <b>{total_detected}</b>種類 '
                        f'(値&gt;0: <b style="color:#E57373">{nonzero_count}</b>種類 / '
                        f'グラフ表示: {chart_shown}種類)'
                        f'</div>')

            if not chart_series and not all_series:
                out.append('<div class="no-data">'
                            'エラーカウンターの履歴データがありません（すべて 0）'
                            '</div>')
            else:
                # チャート (非零の上位のみ)
                if chart_series:
                    out.append('<div class="chart-wrap">')
                    out.append(f'<canvas id="chart_{idx}"></canvas>')
                    out.append('</div>')
                else:
                    out.append('<div class="no-data">'
                                'エラーカウンター値がすべて 0 のためグラフは表示されません'
                                '</div>')

                # サマリーテーブル (全件 = 値0も含む)
                out.append('<table>')
                out.append('<thead><tr><th class="label">カウンター</th>'
                            '<th>最新</th><th>平均</th><th>最大</th>'
                            '<th>最小</th></tr></thead><tbody>')
                for cname, values in all_series.items():
                    if not values:
                        continue
                    latest = values[-1]
                    avg = sum(values) / len(values)
                    mx = max(values)
                    mn = min(values)
                    if mx == 0:
                        # すべて0: 薄いグレー表示
                        name_cls = "label" if False else ""
                        out.append(f'<tr style="color:#555">'
                                    f'<td class="label" style="color:#666">{self._esc(cname)}</td>'
                                    f'<td>{latest:,}</td>'
                                    f'<td>{avg:,.1f}</td>'
                                    f'<td>{mx:,}</td>'
                                    f'<td>{mn:,}</td>'
                                    f'</tr>')
                    else:
                        latest_cls = "num-high" if latest > 0 else ""
                        out.append(f'<tr>'
                                    f'<td class="label">{self._esc(cname)}</td>'
                                    f'<td class="{latest_cls}">{latest:,}</td>'
                                    f'<td>{avg:,.1f}</td>'
                                    f'<td>{mx:,}</td>'
                                    f'<td>{mn:,}</td>'
                                    f'</tr>')
                out.append('</tbody></table>')

                # Chart.js スクリプト (非零系列のみ)
                if chart_series:
                    datasets_js = []
                    for i, (cname, values) in enumerate(chart_series.items()):
                        color = self.COLORS[i % len(self.COLORS)]
                        datasets_js.append(
                            f'{{label: {json.dumps(cname)}, '
                            f'data: {json.dumps(values)}, '
                            f'borderColor: "{color}", '
                            f'backgroundColor: "{color}33", '
                            f'tension: 0.2, pointRadius: 2, borderWidth: 1.5}}')
                    chart_scripts.append(f"""
new Chart(document.getElementById('chart_{idx}'), {{
  type: 'line',
  data: {{
    labels: {json.dumps(labels)},
    datasets: [{', '.join(datasets_js)}]
  }},
  options: {{
    responsive: true, maintainAspectRatio: false,
    interaction: {{mode: 'index', intersect: false}},
    plugins: {{
      legend: {{labels: {{color: '#CCCCCC', font: {{size: 10}}}}}},
      tooltip: {{backgroundColor: '#000', borderColor: '#00809F', borderWidth: 1}}
    }},
    scales: {{
      x: {{ticks: {{color: '#888', maxRotation: 40, font: {{size: 9}}}},
           grid: {{color: '#1a1a1a'}}}},
      y: {{beginAtZero: true,
           ticks: {{color: '#888', font: {{size: 10}}}},
           grid: {{color: '#1a1a1a'}}}}
    }}
  }}
}});""")
            out.append('</div>')

        out.append('<div class="footer">NET::COUNTER COLLECTOR — '
                    '運用レポート (Chart.js 使用)</div>')
        out.append('<script>')
        out.extend(chart_scripts)
        out.append('</script>')
        out.append('</body></html>')
        return "\n".join(out)

    @staticmethod
    def _esc(s: str) -> str:
        """HTML特殊文字のエスケープ"""
        return (str(s).replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace('"', "&quot;"))


# ============================================================
# メインGUI
# ============================================================
def _dark_titlebar(window):
    """Windowsのタイトルバー(最小化/最大化/閉じるの行)をダーク化する。
    Windows以外・未対応OSでは何もしない（try/except安全）。"""
    import sys
    if sys.platform != "win32":
        return
    try:
        import ctypes
        try:
            window.update_idletasks()
        except Exception:
            pass
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id())
        if not hwnd:
            hwnd = window.winfo_id()
        dwm = ctypes.windll.dwmapi
        # イミーシブ・ダークモード（20=Win10 1903+/Win11、19=旧Win10）
        val = ctypes.c_int(1)
        for attr in (20, 19):
            try:
                if dwm.DwmSetWindowAttribute(
                        hwnd, attr, ctypes.byref(val),
                        ctypes.sizeof(val)) == 0:
                    break
            except Exception:
                continue
        # キャプション色（Win11 22000+ のみ・失敗無視）BG_DARK(#0a0a0a)
        try:
            colorref = ctypes.c_int((0x0a << 16) | (0x0a << 8) | 0x0a)
            dwm.DwmSetWindowAttribute(
                hwnd, 35, ctypes.byref(colorref), ctypes.sizeof(colorref))
        except Exception:
            pass
        # 非クライアント領域(タイトルバー)を強制再描画して即時反映させる
        try:
            SWP_NOMOVE = 0x0002
            SWP_NOSIZE = 0x0001
            SWP_NOZORDER = 0x0004
            SWP_FRAMECHANGED = 0x0020
            ctypes.windll.user32.SetWindowPos(
                hwnd, 0, 0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED)
        except Exception:
            pass
    except Exception:
        pass


_DARK_TB_PATCHED = False


def _install_dark_titlebar_hook():
    """tk.Toplevel 生成をフックし、全ダイアログのタイトルバーを自動でダーク化する。
    一度だけ適用。Windows以外では何もしない。"""
    global _DARK_TB_PATCHED
    import sys
    if _DARK_TB_PATCHED:
        return
    _DARK_TB_PATCHED = True
    if sys.platform != "win32":
        return
    try:
        _orig_init = tk.Toplevel.__init__

        def _patched_init(self, *args, **kwargs):
            _orig_init(self, *args, **kwargs)
            try:
                # 生成直後はHWND未確定のことがあるので少し遅延して適用
                self.after(10, lambda: _dark_titlebar(self))
            except Exception:
                pass

        tk.Toplevel.__init__ = _patched_init
    except Exception:
        pass


class NetCounterApp:
    """メインアプリケーション"""

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("1100x750")
        self.root.configure(bg=BG_DARK)
        self.root.minsize(600, 500)

        # データ
        self.devices: list[DeviceConfig] = []
        self.smtp_cfg = SmtpConfig()
        self.schedule_cfg = ScheduleConfig()
        self.general_cfg = GeneralConfig()
        self.results: list[dict] = []
        self.running = False
        self._cancel_event = threading.Event()  # 中止フラグ
        self._sched_job = None
        self._group_filter = "全て"  # 現在のグループフィルタ値
        self._log_lock = threading.Lock()
        self._results_lock = threading.Lock()
        self._collapsed_groups: set = set()  # 折りたたみ中のグループ名

        # --- 取得進捗の追跡 ---
        self._collect_start_time = None        # 取得開始時刻 (time.time())
        self._total_target_devices = 0         # 今回の取得対象機器数
        self._device_stages: dict = {}         # {dev_name: {"stage": str, "stage_start": float}}
        self._progress_tick_job = None         # 500ms 更新ジョブハンドル
        self._stage_row_widgets: dict = {}     # {dev_name: {"row": Frame, "icon": Label, "name": Label, "stage": Label, "elapsed": Label}}

        # 設定読み込み
        self._load_config()

        # 保存フォルダのグループ対応マイグレーション (v2構造への自動移行)
        # 旧: <base>/<device>/  → 新: <base>/<group>/<device>/
        try:
            self._migrate_to_group_folders_v2()
        except Exception as _me:
            # マイグレーション失敗しても本体の起動は続行する
            print(f"フォルダマイグレーション警告: {_me}")

        # UI構築
        self._build_ui()
        self._refresh_group_filter()
        self._refresh_device_list()

        # ウィンドウレイアウト復元
        self._load_layout()

        # スケジューラ起動
        self._start_scheduler()

        # ウィンドウ閉じる時
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        # タイトルバー(最小化/最大化の行)をダークテーマに合わせる
        self._apply_dark_titlebar(self.root)
        self.root.after(120, lambda: self._apply_dark_titlebar(self.root))

        # タスクトレイアイコン作成
        self._tray_icon = None
        self._create_tray_icon()

        # 最小化ボタンでもタスクトレイへ格納（pystray 利用可能時のみ）
        self._tray_minimize = True   # 最小化→トレイ格納を有効化
        try:
            self.root.bind("<Unmap>", self._on_minimize)
        except Exception:
            pass

        # アップデート確認（起動10秒後にバックグラウンドで実行）
        self.root.after(10000, self._check_update)

    def _check_update(self):
        """バックグラウンドでアップデートを確認する（設定間隔ごとに繰り返す）"""
        interval_h = getattr(self.general_cfg, "update_check_interval", 6)
        if interval_h <= 0:
            return  # 0 = 無効
        updater = AutoUpdater(self.root, self._toolbar_frame)
        updater.check_async()
        # 次回チェックをスケジュール
        self.root.after(interval_h * 60 * 60 * 1000, self._check_update)

    # ============================================================
    # UI 構築
    # ============================================================
    def _apply_dark_titlebar(self, window):
        """ルート等のウィンドウにダークタイトルバーを適用（共通関数へ委譲）。"""
        _dark_titlebar(window)

    def _build_header_banner(self, parent):
        """幾何学パターン(ヘックスメッシュ)入りヘッダーバナー。
        Canvas描画に失敗した場合は従来の単純タイトルにフォールバックする。"""
        import math
        import tkinter.font as tkfont

        H = 56

        def _mix(a, b, t):
            return "#%02x%02x%02x" % tuple(
                int(a[i] + (b[i] - a[i]) * t) for i in range(3))

        def _hx(c):
            return "#%02x%02x%02x" % c

        BG_T  = (12, 28, 38)
        BG_B  = (6, 12, 18)
        MESH  = (18, 64, 78)
        CY    = (0, 200, 224)
        CY_HI = (60, 240, 255)
        CY_DK = (0, 128, 159)
        DIMc  = (110, 130, 140)
        TXT   = (210, 238, 244)

        try:
            cv = tk.Canvas(parent, height=H, bg=BG_DARK,
                           highlightthickness=0, bd=0)
            cv.pack(fill="x", padx=8, pady=(8, 4))

            f_title = tkfont.Font(family="Courier New", size=14, weight="bold")
            f_ver   = tkfont.Font(family="Courier New", size=9)
            self._header_last_w = -1

            # アイコン(棒グラフ)アニメーションの状態・ジオメトリ
            self._hdr_phase = 0.0
            self._hdr_anim_on = getattr(self, "_hdr_anim_on", False)
            badge_sz = H - 16
            badge_x = 10
            badge_y = (H - badge_sz) // 2
            n_bars = 4
            bpad = 8
            inner_w = badge_sz - bpad * 2
            bw = inner_w / (n_bars * 1.55)
            gap = (inner_w - bw * n_bars) / (n_bars - 1)
            base_y = badge_y + badge_sz - bpad
            max_h = badge_sz - bpad * 2 - 2
            title_x = badge_x + badge_sz + 12

            def draw_bars():
                if not cv.winfo_exists():
                    return
                cv.delete("hdrbars")
                for i in range(n_bars):
                    t = 0.5 + 0.5 * math.sin(self._hdr_phase + i * 0.95)
                    h = max_h * (0.28 + 0.72 * t)
                    bx = badge_x + bpad + i * (bw + gap)
                    by = base_y - h
                    cv.create_rectangle(bx, by, bx + bw, base_y,
                                        fill=_mix(CY_DK, CY, t),
                                        outline="", tags="hdrbars")
                    cv.create_rectangle(bx, by, bx + bw, by + 2,
                                        fill=_hx(CY_HI), outline="",
                                        tags="hdrbars")

            def tick():
                if not cv.winfo_exists():
                    self._hdr_anim_on = False
                    return
                self._hdr_phase += 0.30
                draw_bars()
                cv.after(90, tick)

            def redraw(event=None):
                w = cv.winfo_width()
                if w <= 1 or w == self._header_last_w:
                    return
                self._header_last_w = w
                cv.delete("all")

                # 縦グラデ背景
                for y in range(0, H, 2):
                    cv.create_line(0, y, w, y, fill=_mix(BG_T, BG_B, y / H))

                # ヘックスメッシュ（幾何学模様・薄め）
                r = 15
                dx = r * 1.5
                dy = r * math.sqrt(3)
                mesh_col = _mix(BG_B, MESH, 1.0)
                col = 0
                x = -r
                while x < w + r:
                    yoff = 0 if col % 2 == 0 else dy / 2
                    yy = -r + yoff
                    while yy < H + r:
                        pts = []
                        for k in range(6):
                            ang = math.radians(60 * k)
                            pts += [x + r * math.cos(ang),
                                    yy + r * math.sin(ang)]
                        cv.create_polygon(pts, outline=mesh_col,
                                          fill="", width=1)
                        yy += dy
                    x += dx
                    col += 1

                # アイコンバッジ（小タイル）＋ベースライン
                cv.create_rectangle(badge_x, badge_y,
                                    badge_x + badge_sz, badge_y + badge_sz,
                                    fill="#0a141c", outline=_hx(CY_DK),
                                    width=1)
                cv.create_line(badge_x + bpad - 1, base_y,
                               badge_x + badge_sz - bpad + 1, base_y,
                               fill=_hx(CY_DK), width=1)

                # タイトル（NET:: 配色）
                x0 = title_x
                ty = H // 2
                for s, c in [("NET", CY_DK), ("::", CY_HI),
                             ("COUNTER COLLECTOR", TXT)]:
                    cv.create_text(x0, ty, text=s, anchor="w",
                                   font=f_title, fill=_hx(c))
                    x0 += f_title.measure(s)
                cv.create_text(x0 + 8, ty + 1, text=f"v{VERSION}",
                               anchor="w", font=f_ver, fill=_hx(DIMc))

                # アニメ棒グラフを即時描画（以降は tick が更新）
                draw_bars()

                # 下端アクセント線（シアン）
                cv.create_line(0, H - 2, w, H - 2, fill=_hx(CY_DK), width=2)

            cv.bind("<Configure>", redraw)
            self._header_canvas = cv
            # 棒グラフアニメーション開始（多重起動防止）
            if not self._hdr_anim_on:
                self._hdr_anim_on = True
                cv.after(150, tick)
        except Exception:
            # フォールバック: 従来の単純タイトル
            tf = tk.Frame(parent, bg=BG_DARK)
            tf.pack(fill="x", padx=8, pady=(8, 4))
            tk.Label(tf, text=f"🔍 {APP_TITLE}",
                     font=("Courier New", 14, "bold"),
                     fg=FG_CYAN, bg=BG_DARK).pack(side="left")
            tk.Label(tf, text=f"v{VERSION}", font=FONT_SMALL,
                     fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(8, 0))

    def _build_ui(self):
        """UI全体を構築"""

        # --- タイトルバー（幾何学パターン入りヘッダーバナー） ---
        self._build_header_banner(self.root)

        # --- ツールバー（動的再構築方式: 狭くなったら2段、広ければ1段） ---
        self._toolbar_container = tk.Frame(self.root, bg=BG_PANEL, relief="flat", bd=1)
        self._toolbar_frame = self._toolbar_container  # AutoUpdater から参照
        self._toolbar_container.pack(fill="x", padx=8, pady=(0, 4))

        self._toolbar_btn_style = {
            "font": FONT_MONO, "bg": BG_INPUT, "fg": FG_TEXT,
            "activebackground": "#2a3a4a", "activeforeground": FG_CYAN,
            "relief": "flat", "bd": 0, "padx": 12, "pady": 4, "cursor": "hand2"}

        # ボタン定義: (key, text, command, fg)。None はセパレータ
        self._toolbar_defs = [
            ("run",     "▶ カウンター取得",  self._run_collect,         FG_GREEN),
            ("mail",    "📧 メール送信",     self._send_mail,           FG_CYAN),
            None,
            ("smtp",    "⚙ メール設定",      self._edit_smtp,           None),
            ("sched",   "🕐 スケジュール",   self._edit_schedule,       FG_YELLOW),
            ("gen",     "⚡ 全般",           self._edit_general,        None),
            ("backuplog", "💾 バックアップ・ログ", self._edit_backuplog, None),
            ("kansei",  "📄 完成図書",        self._open_kansei_tosho,   FG_CYAN),
            ("report",  "📊 運用レポート",    self._generate_trend_report,     FG_CYAN),
            ("diff",    "🔍 差分ビューア",      self._open_diff_viewer,           FG_YELLOW),
        ]
        self._toolbar_quit_def = ("quit", "✕ 終了", self._confirm_quit, FG_RED)

        # ボタン参照保持（外部から btn_run 等として参照されるため、属性としても維持）
        self._toolbar_button_widgets = {}  # key -> Button widget
        self._toolbar_row_frames = []      # 現在表示中の行フレーム

        # ボタン幅の事前計測（destroy→recreate時も再利用するため）
        self._toolbar_item_widths = {}
        tmp_frame = tk.Frame(self.root, bg=BG_PANEL)
        tmp_frame.pack()
        for d in self._toolbar_defs + [self._toolbar_quit_def]:
            if d is None:
                continue
            key, text, cmd, fg = d
            opts = dict(self._toolbar_btn_style)
            if fg:
                opts["fg"] = fg
            b = tk.Button(tmp_frame, text=text, command=cmd, **opts)
            b.pack(side="left")
            b.update_idletasks()
            self._toolbar_item_widths[key] = b.winfo_reqwidth() + 4
        tmp_frame.destroy()
        self._sep_width = 17

        # デバウンス用
        self._toolbar_reflow_after_id = None
        self._toolbar_last_width = 0

        # リサイズバインド
        self.root.bind("<Configure>", self._on_root_configure)

        # 初期ビルド
        self.root.after(10, self._rebuild_toolbar_if_needed)

        # --- メインエリア（PanedWindow） ---
        # サッシュ(仕切り)は掴みやすいよう太め・可視・ハンドル付きにする
        self.paned = tk.PanedWindow(self.root, orient="horizontal",
                               bg="#2a3a4a", sashwidth=8, sashrelief="raised",
                               showhandle=True, handlesize=8)
        self.paned.pack(fill="both", expand=True, padx=8, pady=4)

        # 左パネル: 機器リスト
        left = tk.Frame(self.paned, bg=BG_PANEL, relief="flat")
        self.paned.add(left, width=380, minsize=280)

        tk.Label(left, text="📡 登録機器", font=FONT_HDR,
                 fg=FG_CYAN, bg=BG_PANEL).pack(anchor="w", padx=8, pady=(8, 4))

        # 機器管理ボタン行
        dev_btn_frame = tk.Frame(left, bg=BG_PANEL)
        dev_btn_frame.pack(fill="x", padx=8, pady=(0, 4))
        dev_btn = {"font": FONT_SMALL, "bg": BG_INPUT,
                    "activebackground": "#2a3a4a", "relief": "flat", "bd": 0,
                    "padx": 8, "pady": 3, "cursor": "hand2"}
        tk.Button(dev_btn_frame, text="＋ 追加", command=self._add_device,
                  fg=FG_TEXT, **dev_btn
        ).pack(side="left", padx=(0, 3))
        tk.Button(dev_btn_frame, text="✏ 編集", command=self._edit_device,
                  fg=FG_TEXT, **dev_btn
        ).pack(side="left", padx=(0, 3))
        tk.Button(dev_btn_frame, text="🗑 削除", command=self._delete_device,
                  fg=FG_TEXT, **dev_btn
        ).pack(side="left", padx=(0, 3))
        tk.Button(dev_btn_frame, text="🗑 全削除", command=self._delete_all_devices,
                  fg=FG_RED, **dev_btn
        ).pack(side="left")

        # グループフィルタ
        filter_frame = tk.Frame(left, bg=BG_PANEL)
        filter_frame.pack(fill="x", padx=8, pady=(0, 4))
        tk.Label(filter_frame, text="グループ:", font=FONT_SMALL,
                 fg=FG_DIM, bg=BG_PANEL).pack(side="left", padx=(0, 4))
        self.group_filter_var = tk.StringVar(value="全て")
        self.group_filter_combo = ttk.Combobox(
            filter_frame, textvariable=self.group_filter_var,
            values=["全て"], state="readonly",
            font=FONT_SMALL, width=20
        )
        self.group_filter_combo.pack(side="left", fill="x", expand=True)
        self.group_filter_combo.bind("<<ComboboxSelected>>",
                                      lambda e: self._on_group_filter_change())

        # Treeview (機器一覧)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Dark.Treeview",
                         background=BG_INPUT, foreground=FG_TEXT,
                         fieldbackground=BG_INPUT, rowheight=28,
                         font=FONT_MONO)
        style.configure("Dark.Treeview.Heading",
                         background=BG_PANEL, foreground=FG_CYAN,
                         font=FONT_HDR)
        style.map("Dark.Treeview",
                   background=[("selected", "#1a3a5a")],
                   foreground=[("selected", FG_CYAN)])

        # Progressbar (取得進捗用) のダークテーマ
        style.configure("Dark.Horizontal.TProgressbar",
                         troughcolor=BG_INPUT,
                         background=FG_CYAN,
                         bordercolor=BG_INPUT,
                         lightcolor=FG_CYAN, darkcolor=FG_CYAN,
                         borderwidth=0, thickness=12)

        tree_frame = tk.Frame(left, bg=BG_PANEL)
        tree_frame.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        self.tree = ttk.Treeview(
            tree_frame, columns=("vendor", "status"), show="tree headings",
            style="Dark.Treeview", selectmode="extended"
        )
        self.tree.heading("#0", text="機器 / グループ")
        self.tree.heading("vendor", text="ベンダー")
        self.tree.heading("status", text="有効")
        self.tree.column("#0", width=180, stretch=True, minwidth=100)
        self.tree.column("vendor", width=90, stretch=False, minwidth=60)
        self.tree.column("status", width=46, anchor="center", stretch=False, minwidth=46)

        tree_vsb = ttk.Scrollbar(tree_frame, orient="vertical",
                                  command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_vsb.set)
        tree_vsb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)

        # ダブルクリックで編集（状態列以外）
        self.tree.bind("<Double-1>", self._on_tree_dblclick)

        # 状態列クリックで有効/無効を切替
        self.tree.bind("<Button-1>", self._on_tree_click)

        # 折りたたみ状態の追跡
        self.tree.bind("<<TreeviewOpen>>", self._on_tree_group_toggle)
        self.tree.bind("<<TreeviewClose>>", self._on_tree_group_toggle)

        # 機器CSV入出力ボタン
        csv_frame = tk.Frame(left, bg=BG_PANEL)
        csv_frame.pack(fill="x", padx=8, pady=(0, 8))
        csv_btn = {"font": FONT_SMALL, "bg": BG_INPUT, "fg": FG_DIM,
                   "activebackground": "#2a3a4a", "relief": "flat", "bd": 0,
                   "padx": 8, "pady": 3, "cursor": "hand2"}
        tk.Button(csv_frame, text="📥 機器CSV取込", command=self._import_devices_csv,
                  **csv_btn).pack(side="left", padx=(0, 4))
        tk.Button(csv_frame, text="📤 機器CSV出力", command=self._export_devices_csv,
                  **csv_btn).pack(side="left")

        # 右パネル: 結果表示
        right = tk.Frame(self.paned, bg=BG_PANEL, relief="flat")
        self.paned.add(right, minsize=400)

        result_header = tk.Frame(right, bg=BG_PANEL)
        result_header.pack(fill="x", padx=8, pady=(8, 4))

        tk.Label(result_header, text="📋 結果", font=FONT_HDR,
                 fg=FG_CYAN, bg=BG_PANEL).pack(side="left", anchor="w")

        # クリア (右端)
        tk.Button(result_header, text="🧹 クリア", command=self._clear_results,
                  font=FONT_SMALL, bg=BG_INPUT, fg=FG_DIM,
                  activebackground="#2a3a4a", activeforeground=FG_CYAN,
                  relief="flat", bd=0, padx=8, pady=2, cursor="hand2"
        ).pack(side="right")

        # 結果CSV出力 (クリアの左)
        tk.Button(result_header, text="💾 結果CSV出力", command=self._export_csv,
                  font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                  activebackground="#2a3a4a", activeforeground=FG_CYAN,
                  relief="flat", bd=0, padx=8, pady=2, cursor="hand2"
        ).pack(side="right", padx=(0, 6))

        # --- 取得中の機器ステージを一覧表示する固定ヘッダー ---
        # 初期は pack しない（取得開始時に pack、終了時に pack_forget）
        self.stage_header = tk.Frame(right, bg=BG_PANEL)
        # タイトル行
        self.stage_header_title = tk.Label(
            self.stage_header,
            text="▼ 処理中の機器",
            font=FONT_HDR, fg=FG_CYAN, bg=BG_PANEL, anchor="w"
        )
        self.stage_header_title.pack(fill="x", padx=6, pady=(4, 2))
        # 機器ステージ行を並べるコンテナ
        self.stage_rows_frame = tk.Frame(self.stage_header, bg=BG_INPUT)
        self.stage_rows_frame.pack(fill="x", padx=6, pady=(0, 4))

        self.result_text = scrolledtext.ScrolledText(
            right, font=FONT_MONO, bg=BG_INPUT, fg=FG_TEXT,
            insertbackground=FG_CYAN, selectbackground="#1a3a5a",
            relief="flat", bd=0, wrap="none"
        )
        self.result_text.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # テキストタグ
        self.result_text.tag_configure("ok", foreground=FG_GREEN)
        self.result_text.tag_configure("err", foreground=FG_RED)
        self.result_text.tag_configure("warn", foreground=FG_YELLOW)
        self.result_text.tag_configure("info", foreground=FG_CYAN)
        self.result_text.tag_configure("dim", foreground=FG_DIM)
        # ステージ別ログタグ（取得中の段階を色で可視化）
        for _k in ("ping", "conn", "cmd", "backup", "done", "error"):
            self.result_text.tag_configure(
                f"s_{_k}", foreground=STAGE_COLORS[_k])

        # --- ステータスバー ---
        status_bar = tk.Frame(self.root, bg=BG_PANEL, height=28)
        status_bar.pack(fill="x", padx=8, pady=(0, 8))

        self.status_label = tk.Label(
            status_bar, text="準備完了", font=FONT_SMALL,
            fg=FG_DIM, bg=BG_PANEL, anchor="w"
        )
        self.status_label.pack(side="left", padx=8)

        # --- 取得進捗バー（取得中のみ表示。status_label の右隣） ---
        self.progress_container = tk.Frame(status_bar, bg=BG_PANEL)
        # pack は取得開始時に行う（初期は hidden）
        self.progress_bar = ttk.Progressbar(
            self.progress_container, mode="determinate",
            length=140, style="Dark.Horizontal.TProgressbar",
            maximum=100, value=0
        )
        self.progress_bar.pack(side="left", padx=(0, 6))
        self.progress_count_label = tk.Label(
            self.progress_container, text="0/0",
            font=FONT_SMALL, fg=FG_CYAN, bg=BG_PANEL
        )
        self.progress_count_label.pack(side="left")
        self.progress_elapsed_label = tk.Label(
            self.progress_container, text="",
            font=FONT_SMALL, fg=FG_DIM, bg=BG_PANEL
        )
        self.progress_elapsed_label.pack(side="left", padx=(6, 0))
        # 埋めスペーサー（progress_container が非表示の時に status_label を左寄せにするため）
        self.status_spacer = tk.Frame(status_bar, bg=BG_PANEL)
        self.status_spacer.pack(side="left", fill="x", expand=True)

        self.smtp_status = tk.Label(
            status_bar,
            text=f"SMTP: {self.smtp_cfg.preset}",
            font=FONT_SMALL, fg=FG_DIM, bg=BG_PANEL
        )
        self.smtp_status.pack(side="right", padx=8)

        self.sched_label = tk.Label(
            status_bar, text="🕐 スケジュール: OFF",
            font=FONT_SMALL, fg=FG_DIM, bg=BG_PANEL
        )
        self.sched_label.pack(side="right", padx=8)
        self._update_sched_label()

    # ============================================================
    # ツールバー動的再構築
    # ============================================================
    def _on_root_configure(self, event):
        """ウィンドウリサイズ: デバウンスして再構築"""
        if event.widget is not self.root:
            return
        w = event.width
        if w <= 1 or w == self._toolbar_last_width:
            return
        # 既存のスケジュールをキャンセルして再スケジュール
        if self._toolbar_reflow_after_id is not None:
            try:
                self.root.after_cancel(self._toolbar_reflow_after_id)
            except Exception:
                pass
        self._toolbar_reflow_after_id = self.root.after(
            80, self._rebuild_toolbar_if_needed)

    def _rebuild_toolbar_if_needed(self):
        """必要があればツールバーを再構築（幅が変わった時のみ）"""
        self._toolbar_reflow_after_id = None
        w = self.root.winfo_width()
        if w <= 1:
            self.root.after(50, self._rebuild_toolbar_if_needed)
            return
        if w == self._toolbar_last_width:
            return
        self._toolbar_last_width = w
        self._rebuild_toolbar(w)

    def _rebuild_toolbar(self, width: int):
        """ツールバーを動的に構築：幅に応じて1段/2段/3段を自動決定"""
        MARGIN = 8  # 右端の余白を最小に
        avail = max(200, width - MARGIN)

        # 既存行フレームを全て破棄
        for rf in self._toolbar_row_frames:
            rf.destroy()
        self._toolbar_row_frames = []
        self._toolbar_button_widgets = {}

        # 全アイテム（ボタン＋終了）を1つの列として扱い、幅制限で折り返す
        all_items = list(self._toolbar_defs) + [self._toolbar_quit_def]

        rows = [[]]  # 最低1行
        cur_used = 0
        for d in all_items:
            if d is None:
                # セパレータ
                if not rows[-1]:
                    continue
                w = self._sep_width
                if cur_used + w > avail:
                    continue
                rows[-1].append((None, w))
                cur_used += w
                continue
            key = d[0]
            bw = self._toolbar_item_widths.get(key, 100)
            if cur_used + bw > avail and rows[-1]:
                rows.append([])
                cur_used = 0
            rows[-1].append((d, bw))
            cur_used += bw

        # 行ごとにFrameとウィジェットを作成
        for row_idx, row_items in enumerate(rows):
            rf = tk.Frame(self._toolbar_container, bg=BG_PANEL)
            rf.pack(fill="x")
            self._toolbar_row_frames.append(rf)

            first = True
            for d, iw in row_items:
                if d is None:
                    tk.Frame(rf, bg=FG_DIM, width=1).pack(
                        side="left", fill="y", padx=8, pady=4)
                else:
                    key, text, cmd, fg = d
                    opts = dict(self._toolbar_btn_style)
                    if fg:
                        opts["fg"] = fg
                    b = tk.Button(rf, text=text, command=cmd, **opts)
                    padx = (8, 4) if first else (0, 4)
                    pady = 6 if row_idx == 0 else (0, 6)
                    b.pack(side="left", padx=padx, pady=pady)
                    self._toolbar_button_widgets[key] = b
                    first = False

    # 外部から btn_run 等で参照するためのプロパティ
    @property
    def btn_run(self):
        return self._toolbar_button_widgets.get("run")

    @property
    def btn_mail(self):
        return self._toolbar_button_widgets.get("mail")

    @property
    def btn_quit(self):
        return self._toolbar_button_widgets.get("quit")

    # ============================================================
    # 機器リスト操作
    # ============================================================
    def _refresh_device_list(self):
        """Treeview を更新（グループ階層表示 + フィルタ適用）。
        差分更新で高速化: 変更がない行は再生成しない。"""
        selected_group = self.group_filter_var.get() if hasattr(self, 'group_filter_var') else "全て"

        # --- 表示すべき内容を構築 ---
        groups = {}
        for i, dev in enumerate(self.devices):
            gname = dev.group or "(未分類)"
            if selected_group != "全て" and selected_group != gname:
                continue
            groups.setdefault(gname, []).append((i, dev))

        def sort_key(g):
            return (1 if g == "(未分類)" else 0, g)

        self.tree.tag_configure("disabled", foreground=FG_DIM)
        self.tree.tag_configure("enabled", foreground=FG_TEXT)
        self.tree.tag_configure("group", foreground=FG_CYAN)
        self.tree.tag_configure("group_mixed", foreground=FG_YELLOW)

        # 現在Treeviewに存在するiidを把握
        existing_iids = set(self.tree.get_children())
        for g_iid in list(existing_iids):
            existing_iids |= set(self.tree.get_children(g_iid))

        desired_group_order = sorted(groups.keys(), key=sort_key)
        desired_iids = set()

        # --- グループ行の差分更新 ---
        for pos, gname in enumerate(desired_group_order):
            members = groups[gname]
            enabled_count = sum(1 for _, d in members if d.enabled)
            total = len(members)
            group_iid = f"group::{gname}"
            desired_iids.add(group_iid)

            if enabled_count == total:
                group_status, group_tag = "☑", "group"
            elif enabled_count == 0:
                group_status, group_tag = "☐", "group"
            else:
                group_status, group_tag = "☒", "group_mixed"

            group_label = f"📁 {gname}  ({enabled_count}/{total})"

            if group_iid not in existing_iids:
                # 新規挿入
                self.tree.insert("", pos, iid=group_iid, text=group_label,
                                  values=("", group_status), tags=(group_tag,),
                                  open=(gname not in self._collapsed_groups))
            else:
                # 既存行を更新
                self.tree.item(group_iid, text=group_label,
                                values=("", group_status), tags=(group_tag,))
                # 位置を合わせる
                self.tree.move(group_iid, "", pos)

            # --- 機器行の差分更新 ---
            existing_children = set(self.tree.get_children(group_iid))
            for dev_pos, (i, dev) in enumerate(members):
                dev_iid = str(i)
                desired_iids.add(dev_iid)
                check = "☑" if dev.enabled else "☐"
                vendor_name = VENDORS.get(dev.vendor, {}).get("name", dev.vendor)
                proto = getattr(dev, "protocol", "telnet") or "telnet"
                if proto == "ssh":
                    vendor_name += " [SSH]"
                tag = "enabled" if dev.enabled else "disabled"
                dev_label = f"  {dev.name} ({dev.host})"

                if not self.tree.exists(dev_iid):
                    self.tree.insert(group_iid, dev_pos, iid=dev_iid,
                                      text=dev_label, values=(vendor_name, check),
                                      tags=(tag,))
                else:
                    # 既存行（別グループ配下の場合も含む）は move で再配置する。
                    # iid はツリー全体で一意のため、別親への insert は不可。
                    self.tree.item(dev_iid, text=dev_label,
                                    values=(vendor_name, check), tags=(tag,))
                    self.tree.move(dev_iid, group_iid, dev_pos)

            # 不要になった機器行を削除
            for old_iid in existing_children - desired_iids:
                if self.tree.exists(old_iid):
                    self.tree.delete(old_iid)

        # 不要になったグループ行を削除
        for old_iid in existing_iids - desired_iids:
            if self.tree.exists(old_iid):
                self.tree.delete(old_iid)

    def _refresh_group_filter(self):
        """グループフィルタのドロップダウンを現在の機器リストから更新"""
        groups = sorted({d.group or "(未分類)" for d in self.devices})
        values = ["全て"] + groups
        current = self.group_filter_var.get()
        self.group_filter_combo["values"] = values
        if current not in values:
            self.group_filter_var.set("全て")

    def _on_group_filter_change(self):
        """グループフィルタ変更時"""
        self._refresh_device_list()

    def _capture_group_open_state(self):
        """現在のTreeviewから各グループの展開状態を取得し _collapsed_groups に反映"""
        try:
            collapsed = set()
            for iid in self.tree.get_children():
                if iid.startswith("group::"):
                    gname = iid[len("group::"):]
                    is_open = self.tree.item(iid, "open")
                    if not bool(is_open) or is_open == 0 or is_open == "0":
                        collapsed.add(gname)
            self._collapsed_groups = collapsed
        except Exception:
            pass

    def _on_tree_click(self, event):
        """Treeview クリック: グループ/機器の有効状態列を切替"""
        region = self.tree.identify_region(event.x, event.y)
        if region != "cell":
            return
        col = self.tree.identify_column(event.x)
        # columns=("vendor", "status") なので、#2 が有効列
        if col != "#2":
            return
        row_id = self.tree.identify_row(event.y)
        if not row_id:
            return
        if row_id.startswith("group::"):
            # グループ: 配下の機器を一括切替
            gname = row_id[len("group::"):]
            members = [d for d in self.devices if (d.group or "(未分類)") == gname]
            if not members:
                return
            # 全て有効 → 全無効、それ以外（全無効 or 混在） → 全有効
            all_enabled = all(d.enabled for d in members)
            new_state = not all_enabled
            for d in members:
                d.enabled = new_state
            # 現在の展開状態を保存してからリフレッシュ
            self._capture_group_open_state()
            self._refresh_device_list()
            self._save_config()
        else:
            # 機器個別
            try:
                idx = int(row_id)
            except ValueError:
                return
            self.devices[idx].enabled = not self.devices[idx].enabled
            self._capture_group_open_state()
            self._refresh_device_list()
            self._save_config()

    def _on_tree_dblclick(self, event):
        """Treeview ダブルクリック: 有効列以外なら編集ダイアログを開く。
        ただしグループ行の場合は折りたたみ切替（デフォルト動作）のみ"""
        col = self.tree.identify_column(event.x)
        if col == "#2":  # 有効列はクリック処理に任せる
            return "break"
        row_id = self.tree.identify_row(event.y)
        if not row_id:
            return
        if row_id.startswith("group::"):
            # グループ行ダブルクリックは折りたたみ切替のデフォルト動作
            return
        self._edit_device()

    def _on_tree_group_toggle(self, event):
        """グループの展開/折りたたみ時に状態を記録"""
        # 全グループの現在の open 状態を取得
        collapsed = set()
        for iid in self.tree.get_children():
            if iid.startswith("group::"):
                gname = iid[len("group::"):]
                is_open = self.tree.item(iid, "open")
                # Tkinter の open は bool または 0/1
                if not bool(is_open) or is_open == 0 or is_open == "0":
                    collapsed.add(gname)
        self._collapsed_groups = collapsed
        # 設定保存（少し遅延させて連続イベントを吸収）
        if hasattr(self, '_collapse_save_after'):
            try:
                self.root.after_cancel(self._collapse_save_after)
            except Exception:
                pass
        self._collapse_save_after = self.root.after(300, self._save_config)

    def _get_selected_index(self) -> int:
        sel = self.tree.selection()
        if not sel:
            return -1
        # グループ行を除外
        for s in sel:
            if not s.startswith("group::"):
                try:
                    return int(s)
                except ValueError:
                    continue
        return -1

    def _get_selected_device_indices(self) -> list:
        """選択されている機器のインデックス一覧（グループ行除外）"""
        sel = self.tree.selection()
        result = []
        for s in sel:
            if s.startswith("group::"):
                continue
            try:
                result.append(int(s))
            except ValueError:
                continue
        return result

    def _get_existing_groups(self) -> list:
        """登録機器から現在のグループ名一覧を取得（空欄除く）"""
        return sorted({d.group for d in self.devices if d.group})

    def _add_device(self):
        DeviceDialog(self.root, "機器追加", callback=self._on_device_add,
                     existing_groups=self._get_existing_groups(),
                     global_source_ip=getattr(self.general_cfg, 'source_ip', ''))

    def _on_device_add(self, dev: DeviceConfig):
        self.devices.append(dev)
        self._refresh_device_list()
        self._refresh_group_filter()
        self._save_config()

    def _edit_device(self):
        indices = self._get_selected_device_indices()
        if not indices:
            messagebox.showwarning("選択", "編集する機器を選択してください", parent=self.root)
            return
        idx = indices[0]
        DeviceDialog(self.root, "機器編集", device=self.devices[idx],
                     callback=lambda dev: self._on_device_edit(idx, dev),
                     existing_groups=self._get_existing_groups(),
                     global_source_ip=getattr(self.general_cfg, 'source_ip', ''))

    def _on_device_edit(self, idx: int, dev: DeviceConfig):
        self.devices[idx] = dev
        self._refresh_device_list()
        self._refresh_group_filter()
        self._save_config()

    def _delete_device(self):
        indices = self._get_selected_device_indices()
        if not indices:
            messagebox.showwarning("選択", "削除する機器を選択してください", parent=self.root)
            return

        indices = sorted(indices, reverse=True)
        if len(indices) == 1:
            dev = self.devices[indices[0]]
            msg = f"{dev.name} ({dev.host}) を削除しますか？"
        else:
            names = [f"  {self.devices[i].name} ({self.devices[i].host})"
                     for i in sorted(indices)]
            msg = f"{len(indices)}台の機器を削除しますか？\n\n" + "\n".join(names)

        if messagebox.askyesno("確認", msg, parent=self.root):
            for i in indices:
                self.devices.pop(i)
            self._refresh_device_list()
            self._refresh_group_filter()
            self._save_config()

    def _delete_all_devices(self):
        """全機器を削除"""
        if not self.devices:
            messagebox.showwarning("データなし", "登録機器がありません", parent=self.root)
            return
        if messagebox.askyesno("全削除",
                f"登録されている {len(self.devices)}台 の機器を全て削除しますか？\n\n"
                "この操作は取り消せません。",
                parent=self.root):
            self.devices.clear()
            self._refresh_device_list()
            self._refresh_group_filter()
            self._save_config()
            self._log("\n✔ 全機器を削除しました", "warn")

    # ============================================================
    # 機器CSV入出力
    # ============================================================
    _CSV_HEADER = "name,host,port,protocol,username,password,enable_password,vendor,command,enabled,group,location,purpose"

    def _export_devices_csv(self):
        """機器リストをCSVに出力"""
        if not self.devices:
            messagebox.showwarning("データなし", "登録機器がありません", parent=self.root)
            return

        path = filedialog.asksaveasfilename(
            parent=self.root, defaultextension=".csv",
            initialfile="devices.csv",
            filetypes=[("CSV", "*.csv"), ("All", "*.*")]
        )
        if not path:
            return
        try:
            lines = [self._CSV_HEADER]
            for d in self.devices:
                row = [d.name, d.host, str(d.port),
                       getattr(d, "protocol", "telnet") or "telnet",
                       d.username, d.password, d.enable_password,
                       d.vendor, d.command,
                       "1" if d.enabled else "0",
                       d.group or "",
                       getattr(d, "location", "") or "",
                       getattr(d, "purpose",  "") or ""]
                # 簡易CSVエスケープ
                escaped = []
                for field in row:
                    if "," in field or '"' in field or "\n" in field:
                        escaped.append('"' + field.replace('"', '""') + '"')
                    else:
                        escaped.append(field)
                lines.append(",".join(escaped))

            with open(path, "w", encoding="utf-8-sig") as f:
                f.write("\n".join(lines))

            self._log(f"\n✔ 機器CSV出力: {path} ({len(self.devices)}台)", "ok")
            self.status_label.config(text=f"機器CSV出力: {path}")
        except Exception as e:
            messagebox.showerror("エラー", f"機器CSV出力に失敗しました:\n{e}", parent=self.root)

    def _import_devices_csv(self):
        """CSVファイルから機器リストを取込"""
        path = filedialog.askopenfilename(
            parent=self.root,
            filetypes=[("CSV", "*.csv"), ("All", "*.*")]
        )
        if not path:
            return
        try:
            import csv
            with open(path, "r", encoding="utf-8-sig") as f:
                reader = csv.reader(f)
                header = next(reader, None)
                if not header:
                    messagebox.showwarning("エラー", "CSVが空です", parent=self.root)
                    return

                # ヘッダーから列インデックスを特定（順序不問）
                h = [c.strip().lower() for c in header]
                col = {}
                for key in ["name", "host", "port", "protocol", "username", "password",
                            "enable_password", "vendor", "command", "enabled", "group",
                            "location", "purpose"]:
                    if key in h:
                        col[key] = h.index(key)

                if "host" not in col:
                    messagebox.showwarning("エラー",
                        "CSVに 'host' 列がありません\n"
                        f"ヘッダー: {','.join(header)}", parent=self.root)
                    return

                new_devices = []
                for row in reader:
                    if not row or not row[0].strip():
                        continue
                    def g(key, default=""):
                        idx = col.get(key)
                        if idx is not None and idx < len(row):
                            return row[idx].strip()
                        return default

                    vendor_id = g("vendor", "allied_telesis")
                    if vendor_id not in VENDORS:
                        vendor_id = "allied_telesis"
                    default_cmd = VENDORS[vendor_id]["command"]

                    proto = g("protocol", "telnet")
                    if proto not in ("telnet", "ssh"):
                        proto = "telnet"

                    dev = DeviceConfig(
                        name=g("name") or g("host"),
                        host=g("host"),
                        port=int(g("port", "22" if proto == "ssh" else "23") or "23"),
                        protocol=proto,
                        username=g("username"),
                        password=g("password"),
                        enable_password=g("enable_password"),
                        vendor=vendor_id,
                        command=g("command") or default_cmd,
                        enabled=g("enabled", "1") not in ("0", "false", "no", ""),
                        group=g("group"),
                        location=g("location"),
                        purpose=g("purpose"),
                    )
                    if dev.host:
                        new_devices.append(dev)

            if not new_devices:
                messagebox.showwarning("データなし", "取り込める機器がありませんでした",
                                       parent=self.root)
                return

            # 追加 or 置換を確認
            if self.devices:
                ans = messagebox.askyesnocancel(
                    "取込方法",
                    f"{len(new_devices)}台の機器を取り込みます。\n\n"
                    f"はい → 既存リストに追加（同一ホスト+接続方式は上書き）\n"
                    f"いいえ → 既存リストを置換\n"
                    f"キャンセル → 中止",
                    parent=self.root)
                if ans is None:
                    return
                if ans:
                    # 同一 host + protocol の既存機器を上書き、それ以外は追加
                    updated = 0
                    added = 0
                    for new_dev in new_devices:
                        key = (new_dev.host, new_dev.protocol)
                        found = False
                        for i, existing in enumerate(self.devices):
                            if (existing.host, existing.protocol) == key:
                                self.devices[i] = new_dev
                                updated += 1
                                found = True
                                break
                        if not found:
                            self.devices.append(new_dev)
                            added += 1
                    self._refresh_device_list()
                    self._refresh_group_filter()
                    self._save_config()
                    msg = f"\n✔ 機器CSV取込: {len(new_devices)}台 ← {path}"
                    if updated:
                        msg += f" (上書き{updated}台, 追加{added}台)"
                    self._log(msg, "ok")
                    self.status_label.config(
                        text=f"機器CSV取込完了: {len(new_devices)}台 (上書き{updated}, 追加{added})")
                    return
                else:
                    self.devices = new_devices
            else:
                self.devices = new_devices

            self._refresh_device_list()
            self._refresh_group_filter()
            self._save_config()
            self._log(f"\n✔ 機器CSV取込: {len(new_devices)}台 ← {path}", "ok")
            self.status_label.config(text=f"機器CSV取込完了: {len(new_devices)}台")

        except Exception as e:
            messagebox.showerror("エラー", f"CSV取込に失敗しました:\n{e}", parent=self.root)

    # ============================================================
    # カウンター取得
    # ============================================================
    def _filtered_enabled_devices(self) -> list:
        """グループフィルタと有効フラグを適用した機器リスト"""
        selected = self.group_filter_var.get() if hasattr(self, 'group_filter_var') else "全て"
        result = []
        for d in self.devices:
            if not d.enabled:
                continue
            if selected != "全て":
                dev_group = d.group or "(未分類)"
                if selected != dev_group:
                    continue
            result.append(d)
        return result

    def _run_collect(self):
        """全機器からカウンターを取得（グループフィルタ適用）"""
        if self.running:
            # 取得中なら中止ボタンとして動作
            self._cancel_event.set()
            self.btn_run.config(state="disabled", text="⏳ 中止中...")
            self._log("\n  ⏹ 中止要求を受け付けました（接続中の機器が終わり次第停止）", "warn")
            return

        enabled = self._filtered_enabled_devices()
        if not enabled:
            sel = self.group_filter_var.get() if hasattr(self, 'group_filter_var') else "全て"
            msg = "有効な機器が登録されていません"
            if sel != "全て":
                msg = f"グループ「{sel}」に有効な機器がありません"
            messagebox.showwarning("機器なし", msg, parent=self.root)
            return

        self.running = True
        self._cancel_event.clear()
        self.btn_run.config(state="normal", text="⏹ 中止", fg=FG_RED)
        self.results = []
        self.result_text.delete("1.0", "end")

        # 進捗表示開始 (固定ヘッダー + 進捗バー)
        self._begin_progress(enabled)

        self._log("=" * 60, "info")
        group_note = ""
        sel = self.group_filter_var.get() if hasattr(self, 'group_filter_var') else "全て"
        if sel != "全て":
            group_note = f" [グループ: {sel}]"
        self._log(f"  カウンター取得開始  ({len(enabled)} 台){group_note}", "info")
        self._log(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "dim")
        self._log("=" * 60, "info")
        self._log("")

        thread = threading.Thread(target=self._collect_thread_guarded, args=(enabled,), daemon=True)
        thread.start()

    def _collect_thread_guarded(self, devices: list[DeviceConfig]):
        """_collect_thread を例外安全に実行する。

        取得スレッドが例外や予期しない中断で完了処理(_collect_done)に到達
        できなくても、必ず _collect_done を呼んでボタン/実行状態を復帰させる。
        （これが無いと running=True・ボタン「中止中...」無効のまま固まり、
          以後カウンター取得ができなくなる）
        """
        try:
            self._collect_thread(devices)
        except Exception as e:
            try:
                self._thread_log(f"  ✘ 取得スレッドで予期しない例外: {e}")
            except Exception:
                pass
            # _collect_thread が末尾の完了呼び出しに到達できなかった場合の保険
            self.root.after(0, lambda: self._collect_done(cancelled=True))

    def _collect_thread(self, devices: list[DeviceConfig]):
        """バックグラウンドで機器にアクセス（並列実行対応）"""
        workers = max(1, min(20, self.general_cfg.parallel_workers))
        global_src = getattr(self.general_cfg, 'source_ip', '') or ''
        ping_chk = getattr(self.general_cfg, 'ping_before_collect', False)
        ping_to = getattr(self.general_cfg, 'ping_timeout', 2)
        backup_m = getattr(self.general_cfg, 'config_backup_mode', 'off')
        log_m = getattr(self.general_cfg, 'log_retrieve_mode', 'off')
        tech_m = getattr(self.general_cfg, 'tech_retrieve_mode', 'off')
        info_m = getattr(self.general_cfg, 'info_retrieve_mode', 'off')
        route_m = getattr(self.general_cfg, 'route_retrieve_mode', 'off')
        fdb_m = getattr(self.general_cfg, 'fdb_retrieve_mode', 'off')
        retry_cnt = max(0, min(3, getattr(self.general_cfg, 'retry_count', 1)))
        retry_ivl = max(1, getattr(self.general_cfg, 'retry_interval', 5))
        # 入力順を保持しつつ並列実行
        cancelled = False
        if workers <= 1 or len(devices) <= 1:
            # 順次実行
            for dev in devices:
                if self._cancel_event.is_set():
                    cancelled = True
                    break
                result = TelnetWorker.execute_with_retry(
                    dev, callback=self._thread_log,
                    global_source_ip=global_src,
                    ping_check=ping_chk, ping_timeout=ping_to,
                    backup_mode=backup_m,
                    log_mode=log_m, tech_mode=tech_m, info_mode=info_m,
                    route_mode=route_m, fdb_mode=fdb_m,
                    retry_count=retry_cnt, retry_interval=retry_ivl,
                    source="manual")
                with self._results_lock:
                    self.results.append(result)
        else:
            # 並列実行
            self._thread_log(f"  [並列] 同時実行数: {workers}")
            if retry_cnt > 0:
                self._thread_log(f"  [並列] リトライ: 最大{retry_cnt}回 / 間隔{retry_ivl}秒")
            results_by_index = [None] * len(devices)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                future_to_idx = {
                    pool.submit(TelnetWorker.execute_with_retry, dev,
                                 self._thread_log, global_src,
                                 ping_chk, ping_to, backup_m,
                                 log_m, tech_m, info_m,
                                 route_m, fdb_m,
                                 retry_cnt, retry_ivl, "manual"): i
                    for i, dev in enumerate(devices)
                }
                for future in as_completed(future_to_idx):
                    if self._cancel_event.is_set():
                        cancelled = True
                        for f in future_to_idx:
                            f.cancel()
                    idx = future_to_idx[future]
                    try:
                        results_by_index[idx] = future.result()
                    except Exception as e:
                        results_by_index[idx] = {
                            "device": devices[idx].name,
                            "host": devices[idx].host,
                            "vendor": devices[idx].vendor,
                            "protocol": getattr(devices[idx], "protocol", "telnet"),
                            "status": "error",
                            "output": "",
                            "error": f"並列実行エラー: {e}",
                            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "elapsed": 0.0,
                        }
            with self._results_lock:
                self.results.extend([r for r in results_by_index if r is not None])

        # 完了
        self.root.after(0, lambda: self._collect_done(cancelled=cancelled))

    def _collect_done(self, cancelled: bool = False):
        """取得完了後の処理"""
        self.running = False
        self._cancel_event.clear()
        self.btn_run.config(state="normal", text="▶ カウンター取得",
                            fg=FG_GREEN)

        # 進捗表示を終了 (固定ヘッダーとプログレスバーを隠す)
        self._end_progress()

        # 実行ログ記録 (成功/失敗を問わず)
        try:
            ExecutionLogger.append_many(self.results)
        except Exception:
            pass

        # configバックアップ結果のサマリー
        self._report_backup_summary(notify_changes=False)

        # システムログ/詳細ログ取得結果のサマリー
        self._report_devlog_summary()

        self._log("")
        self._log("=" * 60, "info")
        ok = sum(1 for r in self.results if r["status"] == "ok")
        ng = len(self.results) - ok
        total_elapsed = sum(r.get("elapsed", 0) for r in self.results)
        if cancelled:
            self._log(f"  ⏹ 中止 — 取得済み: {ok + ng}台 / 成功: {ok}  失敗: {ng}  合計: {total_elapsed:.1f}秒", "warn")
        else:
            self._log(f"  完了 — 成功: {ok}  失敗: {ng}  合計: {total_elapsed:.1f}秒", "ok" if ng == 0 else "warn")
        self._log("=" * 60, "info")

        # エラーカウンターサマリー（前回比付き）
        self._log("")
        self._log("── エラーカウンターサマリー ──", "warn")
        any_errors = False
        any_deltas = False
        for r in self.results:
            if r["status"] != "ok":
                continue
            parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
            errors = CounterParser.extract_errors(parsed)

            # 前回値との差分計算（save前に実施 — save後だと history[0] が今回値になるため）
            prev = HistoryManager.get_previous(
                r["device"], r["host"], r.get("protocol", "telnet"))
            delta_all = HistoryManager.compute_delta(parsed, prev) if prev else {}
            error_deltas = HistoryManager.extract_error_deltas(delta_all)

            # result に前回情報を格納（メール送信時のgenerate_summaryで利用）
            r["_prev_timestamp"] = prev["timestamp"] if prev else None
            r["_prev_source"]    = prev.get("source", "") if prev else None
            r["_delta_all"] = delta_all

            if errors:
                any_errors = True
                prev_note = f"  (前回: {prev['timestamp']})" if prev else "  (履歴なし — 初回取得)"
                self._log(f"\n  ⚠ {r['device']} ({r['host']}):{prev_note}", "warn")
                for port, counters in sorted(errors.items(), key=lambda x: _port_sort_key(x[0])):
                    for cname, cval in sorted(counters.items()):
                        # 増分があれば強調表示
                        d_info = delta_all.get(port, {}).get(cname)
                        if d_info and d_info.get("delta") is not None:
                            d = d_info["delta"]
                            if d > 0:
                                any_deltas = True
                                self._log(f"    {port}: {cname} = {cval} (前回比 +{d})", "err")
                            elif d < 0:
                                # 機器再起動などで値が減った
                                self._log(f"    {port}: {cname} = {cval} (前回比 {d} ※減少)", "warn")
                            else:
                                self._log(f"    {port}: {cname} = {cval} (変化なし)", "dim")
                        else:
                            self._log(f"    {port}: {cname} = {cval}", "err")

            # エラー以外で増分が発生したカウンター（参考）
            if error_deltas and not errors:
                # errorsには出ていないが前回比で増加しているエラーカウンター
                any_errors = True
                any_deltas = True
                prev_note = f"  (前回: {prev['timestamp']})" if prev else ""
                self._log(f"\n  ⚠ {r['device']} ({r['host']}) — 前回比増分のみ:{prev_note}", "warn")
                for port, counters in sorted(error_deltas.items(), key=lambda x: _port_sort_key(x[0])):
                    for cname, info in sorted(counters.items()):
                        self._log(f"    {port}: {cname} = {info['current']} (前回比 +{info['delta']})", "err")

            # 履歴に保存（手動取得 = source="manual"）
            HistoryManager.save(r, parsed, source="manual")

        if not any_errors:
            self._log("  ✔ 全機器でエラーカウンターなし", "ok")
        elif not any_deltas:
            self._log("")
            self._log("  ※ 前回比で増加したエラーカウンターはありません", "dim")

        # 生データ出力
        self._log("")
        self._log("── 詳細出力 ──", "dim")
        for r in self.results:
            proto_label = "SSH" if r.get("protocol") == "ssh" else "Telnet"
            elapsed = r.get("elapsed", 0)
            self._log(f"\n--- {r['device']} ({r['host']}) [{VENDORS.get(r.get('vendor',''), {}).get('name', r.get('vendor',''))}] {proto_label} {elapsed:.1f}秒 ---", "info")
            if r["status"] == "ok":
                self._log(r["output"])
            else:
                self._log(f"エラー: {r['error']}", "err")

        self._log("")
        self._log("📧 メール送信ボタンでレポートを送信できます", "dim")

        self.status_label.config(text=f"取得完了: {ok}台成功 / {ng}台失敗")

        # Treeview にステータス反映
        for i, dev in enumerate(self.devices):
            if not dev.enabled:
                continue
            for r in self.results:
                if r["host"] == dev.host and r["device"] == dev.name:
                    status = "✔ OK" if r["status"] == "ok" else "✘ Error"
                    try:
                        self.tree.set(str(i), "status", status)
                    except Exception:
                        pass

        # ログ保存
        self._save_log()

    def _thread_log(self, msg: str):
        """スレッドからのログ出力（メインスレッドにディスパッチ）。
        ログメッセージから機器名・ステージを判定し、色タグ付けと
        『処理中の機器』ヘッダーの更新も同時に行う。"""
        tag, dev_name, stage = self._classify_log_message(msg)
        self.root.after(0, lambda: self._on_thread_log(msg, tag, dev_name, stage))

    def _on_thread_log(self, msg: str, tag: str, dev_name, stage):
        """UIスレッド側: ログを追記し、必要なら機器ステージを更新"""
        self._log(msg, tag)
        if dev_name and stage:
            self._update_device_stage(dev_name, stage)

    @staticmethod
    def _classify_log_message(msg: str):
        """ログ本文から (text_tag, device_name, stage_key) を判定して返す。
        マッチしない場合は ("", None, None)。"""
        m = _LOG_DEV_RE.match(msg or "")
        if not m:
            return ("", None, None)
        dev_name = m.group(1).strip()
        body = m.group(2)

        # エラー系 (最優先)
        err_kw = ("失敗", "応答なし", "スキップ", "タイムアウト",
                   "接続断", "接続終了", "ネットワークエラー",
                   "認証失敗", "SSHエラー")
        if "✘" in body or any(kw in body for kw in err_kw):
            return ("s_error", dev_name, "error")

        # バックアップ完了 / 変更検知
        if ("✔ config バックアップ" in body
                or "config 変更検知" in body):
            return ("s_done", dev_name, "done")

        # システムログ/詳細ログ/診断情報 完了
        if ("✔ システムログ取得" in body
                or "✔ 詳細ログ取得" in body
                or "✔ 診断情報取得" in body):
            return ("s_done", dev_name, "done")

        # バックアップ中
        if "config バックアップ中" in body:
            return ("s_backup", dev_name, "backup")

        # システムログ/詳細ログ/診断情報 取得中
        if ("システムログ取得中" in body
                or "診断情報取得中" in body
                or "詳細ログ" in body and "取得中" in body):
            return ("s_backup", dev_name, "backup")

        # 取得完了 (counter 取得成功)
        if "✔ 取得完了" in body:
            return ("s_done", dev_name, "done")

        # Ping
        if "Ping確認中" in body:
            return ("s_ping", dev_name, "ping")

        # 接続
        if "接続中" in body or "SSH接続" in body:
            return ("s_conn", dev_name, "conn")

        # コマンド実行系 (NIC 検出やページング無効化も "コマンド段階" 扱い)
        if ("コマンド実行" in body or "ページング無効化" in body
                or "NIC" in body):
            return ("s_cmd", dev_name, "cmd")

        return ("", dev_name, None)

    def _log(self, text: str = "", tag: str = ""):
        """結果テキストにログを追記。MAX_LOG_LINES を超えたら先頭を削除"""
        self.result_text.insert("end", text + "\n", tag or ())
        # 行数チェック: float("end") は "行.列" 形式なので行数は int(index) - 1
        line_count = int(self.result_text.index("end-1c").split(".")[0])
        if line_count > MAX_LOG_LINES:
            excess = line_count - MAX_LOG_LINES
            self.result_text.delete("1.0", f"{excess + 1}.0")
        self.result_text.see("end")

    # ------------------------------------------------------------
    # 取得進捗の可視化 (UI)
    # ------------------------------------------------------------
    def _begin_progress(self, devices: list):
        """取得開始: 進捗行を表示。50台超はスクロール表示に切替"""
        self._collect_start_time = time.time()
        self._total_target_devices = len(devices)
        self._device_stages = {}
        self._stage_row_widgets = {}

        # 既存のヘッダー行を一旦破棄
        for child in list(self.stage_rows_frame.winfo_children()):
            child.destroy()

        MAX_VISIBLE = 20  # スクロールなしで表示する最大台数
        n = len(devices)

        if n > MAX_VISIBLE:
            # 多数台: スクロール可能なCanvasに切り替え
            ROW_H = 26
            visible_h = MAX_VISIBLE * ROW_H
            canvas = tk.Canvas(self.stage_rows_frame, bg=BG_INPUT,
                                highlightthickness=0, height=visible_h)
            vsb = ttk.Scrollbar(self.stage_rows_frame, orient="vertical",
                                  command=canvas.yview)
            canvas.configure(yscrollcommand=vsb.set)
            vsb.pack(side="right", fill="y")
            canvas.pack(side="left", fill="both", expand=True)
            inner = tk.Frame(canvas, bg=BG_INPUT)
            canvas_win = canvas.create_window((0, 0), window=inner, anchor="nw")

            def _sync(ev=None, cv=canvas, gf=inner):
                cv.configure(scrollregion=cv.bbox("all"))
            def _sync_w(ev, cv=canvas, win=canvas_win):
                cv.itemconfig(win, width=ev.width)
            inner.bind("<Configure>", _sync)
            canvas.bind("<Configure>", _sync_w)
            row_parent = inner
        else:
            row_parent = self.stage_rows_frame

        # 機器ごとに1行ずつLabel作成
        for dev in devices:
            name = dev.name
            self._device_stages[name] = {
                "stage": "wait",
                "stage_start": time.time(),
            }
            row = tk.Frame(row_parent, bg=BG_INPUT)
            row.pack(fill="x", padx=2, pady=1)

            icon_lbl = tk.Label(row, text=STAGE_ICONS["wait"],
                                  font=FONT_MONO, width=2,
                                  fg=STAGE_COLORS["wait"], bg=BG_INPUT)
            icon_lbl.pack(side="left")

            name_lbl = tk.Label(row, text=name,
                                  font=FONT_MONO, width=24, anchor="w",
                                  fg=FG_TEXT, bg=BG_INPUT)
            name_lbl.pack(side="left")

            stage_lbl = tk.Label(row, text=STAGE_LABELS["wait"],
                                   font=FONT_MONO, width=10, anchor="w",
                                   fg=STAGE_COLORS["wait"], bg=BG_INPUT)
            stage_lbl.pack(side="left")

            elapsed_lbl = tk.Label(row, text="0秒",
                                    font=FONT_SMALL, anchor="w",
                                    fg=FG_DIM, bg=BG_INPUT)
            elapsed_lbl.pack(side="left", padx=(4, 0))

            self._stage_row_widgets[name] = {
                "row": row, "icon": icon_lbl, "name": name_lbl,
                "stage": stage_lbl, "elapsed": elapsed_lbl,
            }

        # ヘッダーとプログレスバーを表示
        self.stage_header.pack(fill="x", padx=8, pady=(0, 4),
                                before=self.result_text)
        self.progress_bar.config(maximum=max(1, n), value=0)
        self.progress_count_label.config(text=f"0/{n}")
        self.progress_elapsed_label.config(text="経過 0秒")
        self.progress_container.pack(side="left", padx=(4, 0),
                                      before=self.status_spacer)

        self._schedule_progress_tick()

    def _update_device_stage(self, dev_name: str, stage: str):
        """1機器のステージを更新 (色・アイコン・ステージ開始時刻)"""
        if dev_name not in self._device_stages:
            return
        now = time.time()
        prev = self._device_stages[dev_name]["stage"]
        # 完了/失敗への遷移は上書き不可（バックアップ中に再び cmd が来ても戻さない）
        if prev in ("done", "error") and stage not in ("backup", "error"):
            # 例: 取得完了→バックアップ中→完了 の遷移は許可
            # （"done" の後でも "backup" 通知は受け入れる）
            return
        self._device_stages[dev_name]["stage"] = stage
        self._device_stages[dev_name]["stage_start"] = now

        # UI 更新
        w = self._stage_row_widgets.get(dev_name)
        if not w:
            return
        color = STAGE_COLORS.get(stage, FG_TEXT)
        w["icon"].config(text=STAGE_ICONS.get(stage, "·"), fg=color)
        w["stage"].config(text=STAGE_LABELS.get(stage, stage), fg=color)

        # 完了/失敗は進捗バーを前進
        if stage in ("done", "error"):
            done_count = sum(
                1 for s in self._device_stages.values()
                if s["stage"] in ("done", "error"))
            self.progress_bar.config(value=done_count)
            self.progress_count_label.config(
                text=f"{done_count}/{self._total_target_devices}")

    def _schedule_progress_tick(self):
        """500ms ごとに経過秒数表示を更新"""
        self._progress_tick()
        self._progress_tick_job = self.root.after(
            500, self._schedule_progress_tick)

    def _progress_tick(self):
        """経過秒数の表示を更新。完了/失敗済みの行は elapsed 更新をスキップ"""
        if self._collect_start_time is None:
            return
        now = time.time()
        total_elapsed = int(now - self._collect_start_time)
        try:
            self.progress_elapsed_label.config(text=f"経過 {total_elapsed}秒")
        except Exception:
            pass
        for name, info in self._device_stages.items():
            if info["stage"] in ("done", "error"):
                continue  # 完了行は elapsed を更新しない（軽量化）
            w = self._stage_row_widgets.get(name)
            if not w:
                continue
            elapsed = int(now - info["stage_start"])
            try:
                w["elapsed"].config(text=f"{elapsed}秒")
            except Exception:
                pass

    def _end_progress(self):
        """取得完了: ヘッダーとプログレスバーを隠す"""
        # 定期更新停止
        if self._progress_tick_job is not None:
            try:
                self.root.after_cancel(self._progress_tick_job)
            except Exception:
                pass
            self._progress_tick_job = None

        # ヘッダー・進捗バーを隠す
        try:
            self.stage_header.pack_forget()
        except Exception:
            pass
        try:
            self.progress_container.pack_forget()
        except Exception:
            pass

        self._collect_start_time = None

    def _clear_results(self):
        """結果表示とデータを両方クリア"""
        if self.running:
            messagebox.showwarning("実行中",
                "カウンター取得中はクリアできません。",
                parent=self.root)
            return

        has_data = bool(self.results) or bool(self.result_text.get("1.0", "end-1c").strip())
        if has_data:
            if not messagebox.askyesno("確認",
                    "結果の表示とデータを全てクリアしますか？\n\n"
                    "※ 保存済みのレポートファイルや履歴は削除されません。",
                    parent=self.root):
                return

        self.results = []
        self.result_text.delete("1.0", "end")
        self.status_label.config(text="結果をクリアしました")

    # ============================================================
    # メール送信
    # ============================================================
    def _send_mail(self):
        """結果をメール送信"""
        if not self.results:
            messagebox.showwarning("データなし", "先にカウンターを取得してください", parent=self.root)
            return

        if not self.smtp_cfg.to_addrs:
            messagebox.showwarning("設定不足", "メール送信先が設定されていません\n⚙ メール設定から設定してください",
                                   parent=self.root)
            return

        if not messagebox.askyesno("メール送信確認",
                f"以下にメールを送信しますか？\n\n"
                f"送信先: {self.smtp_cfg.to_addrs}\n"
                f"サーバー: {self.smtp_cfg.server}:{self.smtp_cfg.port}",
                parent=self.root):
            return

        self.btn_mail.config(state="disabled", text="📧 送信中...")
        self.status_label.config(text="メール送信中...", fg=FG_YELLOW)

        thread = threading.Thread(target=self._send_mail_thread, daemon=True)
        thread.start()

    def _send_mail_thread(self):
        try:
            now = datetime.now()
            tmpl = getattr(self.smtp_cfg, "subject_template", "ポートカウンターレポート {datetime}")
            subject = _expand_subject_template(tmpl, now)

            # 本文は簡潔なサマリーのみ
            body_text = ReportGenerator.generate_summary(self.results)

            # レポート生成（PDF: 機器ごと / Excel: 1ファイル）
            attach_paths = self._generate_mail_attachments()

            # 添付0件の場合は明示的に警告（静かな失敗の可視化）
            if not attach_paths:
                self.root.after(0, lambda: self._log(
                    "  ⚠ 添付ファイルが0件です（レポート生成に失敗した可能性）", "warn"))

            err = MailSender.send(self.smtp_cfg, subject, body_text,
                                  attachment_paths=attach_paths)

            self.root.after(0, lambda: self._send_mail_done(err))
        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            err_msg = f"{type(e).__name__}: {e}"
            def report_fail():
                self._log(f"  ✘ メール処理で例外発生: {err_msg}", "err")
                for line in tb.splitlines():
                    if line.strip():
                        self._log(f"    {line}", "dim")
                self._send_mail_done(err_msg)
            self.root.after(0, report_fail)

    def _generate_mail_attachments(self) -> list:
        """smtp_cfg.report_format に応じてレポートを生成。パスのリストを返す。
        PDF: 機器ごとに1ファイル / Excel: 全機器を1ファイル
        レポートは REPORT_DIR (スクリプトと同じフォルダの reports/) に保存"""
        fmt = self.smtp_cfg.report_format
        ts = datetime.now().strftime('%Y%m%d_%H%M%S')
        out_dir = REPORT_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        paths = []

        if fmt == "xlsx":
            out_file = out_dir / f"counter_{ts}.xlsx"
            gen_err = ReportGenerator.generate_xlsx(
                self.results, str(out_file), self.schedule_cfg)
            if not gen_err:
                paths.append(str(out_file))
                self.root.after(0, lambda: self._log(
                    f"  📄 Excel保存: {out_file}", "info"))
            else:
                self.root.after(0, lambda e=gen_err: self._log(
                    f"  Excel生成スキップ: {e}", "dim"))
        else:
            # PDF: エラーサマリー + 機器ごとに個別ファイル

            # 1. エラーサマリーPDF（最初の添付）
            summary_file = out_dir / f"error_summary_{ts}.pdf"
            s_err = ReportGenerator.generate_error_summary_pdf(
                self.results, str(summary_file))
            if not s_err:
                paths.append(str(summary_file))
                sp = str(summary_file)
                self.root.after(0, lambda sp=sp: self._log(
                    f"  📄 エラーサマリーPDF: {sp}", "warn"))
            else:
                self.root.after(0, lambda e=s_err: self._log(
                    f"  エラーサマリーPDF スキップ: {e}", "dim"))

            # 2. 機器ごとの詳細PDF
            for r in self.results:
                if r["status"] != "ok":
                    continue
                safe = r["device"].replace("/", "_").replace("\\", "_")[:30]
                out_file = out_dir / f"{safe}_{ts}.pdf"
                gen_err = ReportGenerator.generate_pdf(r, str(out_file))
                if not gen_err:
                    paths.append(str(out_file))
                    p = str(out_file)
                    self.root.after(0, lambda p=p: self._log(
                        f"  📄 PDF保存: {p}", "info"))
                else:
                    self.root.after(0, lambda e=gen_err, d=r["device"]: self._log(
                        f"  PDF生成スキップ ({d}): {e}", "dim"))

        # show log ZIPを添付（今回取得したログのみ。取得しなかった機器は添付しない）
        log_files = []
        for r in self.results:
            for key in ("syslog", "techlog", "infolog"):
                info = r.get(key)
                if info and info.get("saved") and info.get("file"):
                    log_files.append((r["device"], Path(info["file"])))

        if log_files:
            import zipfile
            zip_path = out_dir / f"device_logs_{ts}.zip"
            try:
                with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                    for dev_name, log_path in log_files:
                        if log_path.exists():
                            arcname = f"{dev_name}/{log_path.name}"
                            zf.write(log_path, arcname=arcname)
                zip_size_kb = zip_path.stat().st_size // 1024
                paths.append(str(zip_path))
                zp = str(zip_path)
                self.root.after(0, lambda zp=zp, n=len(log_files), kb=zip_size_kb: self._log(
                    f"  📦 ログZIP: {n}台分 ({kb}KB) → {zp}", "info"))
            except Exception as ze:
                self.root.after(0, lambda e=str(ze): self._log(
                    f"  ⚠ ログZIP生成失敗: {e}", "warn"))

        if paths:
            d = str(out_dir)
            self.root.after(0, lambda d=d: self._log(
                f"  📁 保存先: {d}  ({len(paths)}ファイル)", "dim"))
        else:
            # レポートが1件も生成できなかった場合は明示警告
            fmt_label = "Excel" if fmt == "xlsx" else "PDF"
            self.root.after(0, lambda: self._log(
                f"  ⚠ {fmt_label}レポートが生成されませんでした "
                f"(取得成功 {sum(1 for r in self.results if r.get('status') == 'ok')}台 / "
                f"結果 {len(self.results)}台)", "warn"))

        return paths

    def _send_mail_done(self, error: str):
        self.btn_mail.config(state="normal", text="📧 メール送信")
        if error:
            self.status_label.config(text=f"メール送信失敗: {error}", fg=FG_RED)
            self._log(f"\n✘ メール送信失敗: {error}", "err")
            messagebox.showerror("送信エラー", f"メール送信に失敗しました:\n{error}", parent=self.root)
        else:
            self.status_label.config(text="メール送信完了 ✔", fg=FG_GREEN)
            self._log(f"\n✔ メール送信完了 → {self.smtp_cfg.to_addrs}", "ok")
            messagebox.showinfo("送信完了", "メールを送信しました", parent=self.root)

    # ============================================================
    # CSV出力
    # ============================================================
    def _export_csv(self):
        """結果をCSVファイルに出力"""
        if not self.results:
            messagebox.showwarning("データなし", "先にカウンターを取得してください", parent=self.root)
            return

        now = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            parent=self.root, defaultextension=".csv",
            initialfile=f"port_counters_{now}.csv",
            filetypes=[("CSV", "*.csv"), ("All", "*.*")]
        )
        if not path:
            return

        try:
            lines = ["機器名,ホスト,接続方式,ポート,カウンター名,値,取得日時,所要時間(秒)"]
            for r in self.results:
                if r["status"] != "ok":
                    continue
                proto_label = "SSH" if r.get("protocol") == "ssh" else "Telnet"
                elapsed = r.get("elapsed", 0)
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                for port, counters in sorted(parsed.items(), key=lambda x: _port_sort_key(x[0])):
                    for cname, cval in sorted(counters.items()):
                        lines.append(f'{r["device"]},{r["host"]},{proto_label},{port},{cname},{cval},{r["timestamp"]},{elapsed:.1f}')

            with open(path, "w", encoding="utf-8-sig") as f:
                f.write("\n".join(lines))

            self._log(f"\n✔ 結果CSV出力: {path}", "ok")
            self.status_label.config(text=f"結果CSV出力完了: {path}")
        except Exception as e:
            messagebox.showerror("エラー", f"結果CSV出力に失敗しました:\n{e}", parent=self.root)

    # ============================================================
    # SMTP設定ダイアログ
    # ============================================================
    def _edit_smtp(self):
        SmtpDialog(self.root, self.smtp_cfg, callback=self._on_smtp_save)

    def _on_smtp_save(self, cfg: SmtpConfig):
        self.smtp_cfg = cfg
        self.smtp_status.config(text=f"SMTP: {cfg.preset}")
        self._save_config()

    # ============================================================
    # 全般設定
    # ============================================================
    def _edit_general(self):
        GeneralDialog(self.root, self.general_cfg, callback=self._on_general_save)

    def _on_general_save(self, cfg: GeneralConfig):
        try:
            self.general_cfg = cfg
            self._save_config()
            # 保存内容をサマリー表示
            self._log("\n✔ 全般設定を保存しました", "ok")
            self._log(f"  同時接続数: {cfg.parallel_workers} 台", "dim")
            src = (cfg.source_ip or "").strip()
            self._log(f"  送信元IP: {src if src else 'OS自動選択'}", "dim")
            if cfg.ping_before_collect:
                self._log(
                    f"  Ping事前確認: ON (タイムアウト {cfg.ping_timeout}秒)",
                    "dim")
            else:
                self._log("  Ping事前確認: OFF", "dim")
            self._log(
                f"  デスクトップ通知: {'ON' if cfg.notify_on_complete else 'OFF'}",
                "dim")
            bk_mode = getattr(cfg, 'config_backup_mode', 'off')
            bk_label = ConfigBackupManager.MODE_LABELS.get(bk_mode, bk_mode)
            self._log(f"  config バックアップ: {bk_label}", "dim")
            log_mode = getattr(cfg, 'log_retrieve_mode', 'off')
            log_label = DeviceLogManager.MODE_LABELS.get(log_mode, log_mode)
            self._log(f"  システムログ取得: {log_label}", "dim")
            info_mode = getattr(cfg, 'info_retrieve_mode', 'off')
            info_label = DeviceLogManager.MODE_LABELS.get(info_mode, info_mode)
            self._log(f"  診断情報取得: {info_label}", "dim")
            tech_mode = getattr(cfg, 'tech_retrieve_mode', 'off')
            tech_label = DeviceLogManager.MODE_LABELS.get(tech_mode, tech_mode)
            self._log(f"  詳細ログ (tech-support) 取得: {tech_label}", "dim")
            route_mode = getattr(cfg, 'route_retrieve_mode', 'off')
            route_label = DeviceLogManager.MODE_LABELS.get(route_mode, route_mode)
            self._log(f"  ルートテーブル取得: {route_label}", "dim")
            fdb_mode = getattr(cfg, 'fdb_retrieve_mode', 'off')
            fdb_label = DeviceLogManager.MODE_LABELS.get(fdb_mode, fdb_mode)
            self._log(f"  FDB/MACテーブル取得: {fdb_label}", "dim")
        except Exception as e:
            # 静かな失敗を可視化
            import traceback
            tb = traceback.format_exc()
            err_msg = f"{type(e).__name__}: {e}"
            try:
                self._log(f"\n✘ 全般設定の保存処理で例外: {err_msg}", "err")
                for line in tb.splitlines():
                    if line.strip():
                        self._log(f"    {line}", "dim")
            except Exception:
                print(f"[_on_general_save] 例外: {err_msg}")
                print(tb)

    # ============================================================
    # config バックアップ結果サマリー
    # ============================================================
    def _report_backup_summary(self, notify_changes: bool = False):
        """
        self.results 内の backup 情報からサマリーをログに出力し、
        変更検知があれば (notify_changes=True かつ 通知ON時) バルーン通知を発火。
        """
        changes = []
        saves = 0
        skipped = 0
        errors = 0
        for r in self.results:
            b = r.get("backup")
            if b is None:
                continue
            if b.get("error"):
                errors += 1
            elif b.get("saved"):
                saves += 1
                if b.get("changed"):
                    changes.append({
                        "device": r.get("device", "?"),
                        "added": b.get("added", 0),
                        "removed": b.get("removed", 0),
                    })
            else:
                skipped += 1

        # 何も実行されていなければ静かに終了
        if saves == 0 and errors == 0 and skipped == 0:
            return

        self._log("")
        self._log("── config バックアップ ──", "info")
        self._log(f"  保存: {saves}件  変更検知: {len(changes)}件  エラー: {errors}件",
                  "warn" if changes or errors else "ok")

        if changes:
            for c in changes:
                self._log(
                    f"  ⚠ {c['device']}: 設定変更検知 "
                    f"(+{c['added']}行 -{c['removed']}行)", "warn")

            # デスクトップ通知 (自動実行時のみ＆通知ON時)
            if notify_changes and getattr(
                    self.general_cfg, 'notify_on_complete', False):
                try:
                    body_lines = []
                    for c in changes[:3]:
                        body_lines.append(
                            f"{c['device']}: +{c['added']}行 -{c['removed']}行")
                    if len(changes) > 3:
                        body_lines.append(f"他 {len(changes) - 3}件")
                    show_notification(
                        f"config 変更検知 ({len(changes)}台)",
                        "\n".join(body_lines))
                except Exception:
                    pass

            # メール通知（自動実行時のみ・SMTP設定済みの場合）
            if notify_changes and self.smtp_cfg.to_addrs.strip():
                try:
                    now = datetime.now()
                    tmpl = getattr(self.smtp_cfg, "subject_auto_template",
                                   "【自動】ポートカウンターレポート {datetime}")
                    subject = "[設定変更あり] " + _expand_subject_template(tmpl, now)
                    lines = [f"設定変更を検知しました ({len(changes)}台)", ""]
                    for c in changes:
                        lines.append(
                            f"  ■ {c['device']}: +{c['added']}行 -{c['removed']}行")
                    lines += ["", "詳細は差分ビューアで確認してください。"]
                    body = "\n".join(lines)
                    def _send():
                        err = MailSender.send(self.smtp_cfg, subject, body)
                        if err:
                            self.root.after(0, lambda: self._log(
                                f"  ✘ 設定変更メール送信失敗: {err}", "err"))
                        else:
                            self.root.after(0, lambda: self._log(
                                f"  📧 設定変更メール送信完了", "ok"))
                    threading.Thread(target=_send, daemon=True).start()
                except Exception as e:
                    self._log(f"  ✘ 設定変更メール送信エラー: {e}", "err")

    def _report_devlog_summary(self):
        """
        self.results 内の syslog/techlog 情報からサマリーをログに出力。
        各機器の取得有無/行数/サイズを簡潔に表示。
        """
        # システムログサマリー
        log_saves = 0
        log_errors = 0
        log_details = []
        for r in self.results:
            info = r.get("syslog")
            if info is None:
                continue
            if info.get("error"):
                log_errors += 1
                log_details.append({
                    "device": r.get("device", "?"),
                    "ok": False,
                    "msg": info["error"],
                })
            elif info.get("saved"):
                log_saves += 1
                delta = info.get("line_delta", 0)
                first = info.get("is_first", False)
                if first:
                    note = f"初回 {info.get('lines', 0)}行"
                elif delta > 0:
                    note = f"{info.get('lines', 0)}行 (前回比 +{delta}行)"
                elif delta < 0:
                    note = f"{info.get('lines', 0)}行 (前回比 {delta}行)"
                else:
                    note = f"{info.get('lines', 0)}行 (変化なし)"
                log_details.append({
                    "device": r.get("device", "?"),
                    "ok": True,
                    "msg": note,
                })

        if log_saves > 0 or log_errors > 0:
            self._log("")
            self._log("── システムログ取得 ──", "info")
            self._log(f"  保存: {log_saves}件  エラー: {log_errors}件",
                       "warn" if log_errors else "ok")
            for d in log_details:
                tag = "ok" if d["ok"] else "err"
                icon = "✔" if d["ok"] else "✘"
                self._log(f"  {icon} {d['device']}: {d['msg']}", tag)

        # 診断情報サマリー
        info_saves = 0
        info_errors = 0
        info_details = []
        for r in self.results:
            info = r.get("infolog")
            if info is None:
                continue
            if info.get("error"):
                info_errors += 1
                info_details.append({
                    "device": r.get("device", "?"),
                    "ok": False,
                    "msg": info["error"],
                })
            elif info.get("saved"):
                info_saves += 1
                size_kb = info.get("size", 0) / 1024
                info_details.append({
                    "device": r.get("device", "?"),
                    "ok": True,
                    "msg": f"{size_kb:.1f} KB ({info.get('lines', 0)}行)",
                })

        if info_saves > 0 or info_errors > 0:
            self._log("")
            self._log("── 診断情報 ──", "info")
            self._log(f"  保存: {info_saves}件  エラー: {info_errors}件",
                       "warn" if info_errors else "ok")
            for d in info_details:
                tag = "ok" if d["ok"] else "err"
                icon = "✔" if d["ok"] else "✘"
                self._log(f"  {icon} {d['device']}: {d['msg']}", tag)

        # tech-supportサマリー
        tech_saves = 0
        tech_errors = 0
        tech_details = []
        for r in self.results:
            info = r.get("techlog")
            if info is None:
                continue
            if info.get("error"):
                tech_errors += 1
                tech_details.append({
                    "device": r.get("device", "?"),
                    "ok": False,
                    "msg": info["error"],
                })
            elif info.get("saved"):
                tech_saves += 1
                size_kb = info.get("size", 0) / 1024
                tech_details.append({
                    "device": r.get("device", "?"),
                    "ok": True,
                    "msg": f"{size_kb:.1f} KB ({info.get('lines', 0)}行)",
                })

        if tech_saves > 0 or tech_errors > 0:
            self._log("")
            self._log("── 詳細ログ (tech-support) ──", "info")
            self._log(f"  保存: {tech_saves}件  エラー: {tech_errors}件",
                       "warn" if tech_errors else "ok")
            for d in tech_details:
                tag = "ok" if d["ok"] else "err"
                icon = "✔" if d["ok"] else "✘"
                self._log(f"  {icon} {d['device']}: {d['msg']}", tag)

    # ============================================================
    # HTMLトレンドレポート
    # ============================================================
    def _open_diff_viewer(self):
        """差分ビューアを開く"""
        DiffViewerDialog(self.root)

    def _open_kansei_tosho(self):
        """完成図書生成ダイアログを開く"""
        import sys as _sys
        # _BASE_DIR はモジュール冒頭で定義済み（exe / py 両対応）
        _BASE = _BASE_DIR
        # sys.path に追加（まだ入っていなければ）
        for _p in [str(_BASE), str(Path(__file__).resolve().parent)]:
            if _p not in _sys.path:
                _sys.path.insert(0, _p)

        try:
            from doc_parser import parse as doc_parse
            from doc_parser import detect_vendor, quick_hostname, is_confident
            from doc_generator.excel_gen import generate_excel
            from doc_generator.pdf_gen   import generate_pdf
            from doc_editor.editor_dialog import DocEditorDialog, apply_manual
        except ImportError as e:
            messagebox.showerror(
                "モジュール不足",
                f"完成図書モジュールが見つかりません。\n"
                f"doc_parser / doc_generator / doc_editor フォルダを\n"
                f"net_counter.py と同じ場所に配置してください。\n\n{e}",
                parent=self.root)
            return

        # 機器未登録でもパターンB（ファイル投入）は使えるため、
        # ここではブロックせず後段でモードを切り替える。
        _no_devices = not self.devices

        MANUAL_JSON_NAME = "doc_manual_data.json"
        OUTPUT_DIR = _BASE / "kansei_tosho"

        win = tk.Toplevel(self.root)
        win.title("📄 完成図書 生成")
        win.geometry("560x420")
        win.configure(bg=BG_DARK)
        win.transient(self.root)
        win.resizable(True, True)

        btn_opts = {"font": FONT_MONO, "relief": "flat", "bd": 0,
                    "padx": 14, "pady": 6, "cursor": "hand2"}

        tk.Label(win, text="📄 完成図書 生成",
                 font=(FONT_MONO[0], 13, "bold"),
                 fg=FG_CYAN, bg=BG_DARK).pack(pady=(16, 4))
        tk.Label(win,
                 text="取得済みのコンフィグ・ログから設定表・ポート収容表等を自動生成します。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK).pack(pady=(0, 12))

        win.geometry("640x560")

        # ── モード切替（A: 登録機器 / B: ファイル投入） ───────────
        mode_var = tk.StringVar(value="A")
        mode_bar = tk.Frame(win, bg=BG_DARK)
        mode_bar.pack(fill="x", padx=20, pady=(0, 6))
        _mode_btns: dict = {}

        def _switch_mode(m):
            mode_var.set(m)
            frame_a.pack_forget()
            frame_b.pack_forget()
            (frame_a if m == "A" else frame_b).pack(
                fill="both", expand=True, padx=20, pady=4)
            for k, b in _mode_btns.items():
                if k == m:
                    b.config(bg=FG_CYAN, fg=BG_DARK)
                else:
                    b.config(bg=BG_INPUT, fg=FG_DIM)

        for _m, _txt in (("A", "📡 登録機器から"), ("B", "📁 ファイル投入")):
            b = tk.Button(mode_bar, text=_txt, font=FONT_SMALL,
                          relief="flat", bd=0, padx=14, pady=5,
                          cursor="hand2",
                          command=lambda mm=_m: _switch_mode(mm))
            b.pack(side="left", padx=(0, 6))
            _mode_btns[_m] = b

        # ── 本体（モードで切替） ───────────────────────────────────
        body = tk.Frame(win, bg=BG_DARK)
        body.pack(fill="both", expand=True)

        # ===== モードA: 登録機器リスト =====
        frame_a = tk.Frame(body, bg=BG_DARK)
        tk.Label(frame_a, text="対象機器:", font=FONT_MONO, fg=FG_TEXT,
                 bg=BG_DARK).pack(anchor="w")
        list_frame = tk.Frame(frame_a, bg=BG_DARK)
        list_frame.pack(fill="both", expand=True, pady=4)
        vsb = ttk.Scrollbar(list_frame)
        vsb.pack(side="right", fill="y")
        lb = tk.Listbox(list_frame, selectmode="extended",
                        font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                        selectbackground=FG_CYAN, selectforeground=BG_DARK,
                        relief="flat", bd=0, yscrollcommand=vsb.set)
        lb.pack(fill="both", expand=True)
        vsb.config(command=lb.yview)
        for dev in self.devices:
            lb.insert("end", f"{dev.name}  ({dev.host})  [{dev.vendor}]")
        lb.select_set(0, "end")

        # ===== モードB: ファイル投入 =====
        frame_b = tk.Frame(body, bg=BG_DARK)
        _VENDOR_ITEMS = [(k, v.get("name", k)) for k, v in VENDORS.items()]
        _VNAME_BY_KEY = {k: n for k, n in _VENDOR_ITEMS}
        _VKEY_BY_NAME = {n: k for k, n in _VENDOR_ITEMS}
        _VNAME_LIST   = [n for _, n in _VENDOR_ITEMS]
        file_rows: list = []   # [{path, name_var, vendor_var, frame}]

        def _read_text_robust(p: Path) -> str:
            raw = p.read_bytes()
            for bom, enc in [(b'\xef\xbb\xbf', 'utf-8-sig'),
                             (b'\xff\xfe', 'utf-16-le'),
                             (b'\xfe\xff', 'utf-16-be')]:
                if raw.startswith(bom):
                    return raw.decode(enc, errors="replace")
            try:
                import chardet
                det = chardet.detect(raw)
                if det.get("confidence", 0) > 0.7 and det.get("encoding"):
                    return raw.decode(det["encoding"], errors="replace")
            except Exception:
                pass
            for enc in ("utf-8", "cp932", "euc-jp", "latin-1"):
                try:
                    return raw.decode(enc)
                except (UnicodeDecodeError, LookupError):
                    continue
            return raw.decode("utf-8", errors="replace")

        tk.Label(frame_b,
                 text="コンフィグファイルをドラッグ＆ドロップ、または下のボタンで選択。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK).pack(anchor="w")

        drop_zone = tk.Label(
            frame_b,
            text="⬇  ここにファイルをドロップ  ⬇",
            font=FONT_MONO, fg=FG_CYAN, bg=BG_INPUT,
            relief="flat", bd=0, height=2)
        drop_zone.pack(fill="x", pady=(4, 6))

        rows_wrap = _ScrollableFrame(frame_b)
        rows_wrap.pack(fill="both", expand=True)
        rows_host = rows_wrap.inner
        _empty_lbl = tk.Label(rows_host, text="（ファイル未投入）",
                              font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK)
        _empty_lbl.pack(pady=10)

        def _refresh_empty():
            if file_rows:
                _empty_lbl.pack_forget()
            else:
                _empty_lbl.pack(pady=10)

        def _remove_row(entry):
            try:
                entry["frame"].destroy()
            except Exception:
                pass
            if entry in file_rows:
                file_rows.remove(entry)
            _refresh_empty()
            _log(f"投入ファイル: {len(file_rows)}件")

        def _add_file(path: Path):
            if not path.exists() or not path.is_file():
                return
            if any(r["path"] == path for r in file_rows):
                return   # 重複投入はスキップ
            try:
                text = _read_text_robust(path)
            except Exception as e:
                _log(f"⚠ {path.name}: 読込失敗 {e}")
                return

            vkey, score, _ = detect_vendor(text)
            host = quick_hostname(text, vkey) or path.stem
            vname = _VNAME_BY_KEY.get(vkey, _VNAME_LIST[0])

            row = tk.Frame(rows_host, bg=BG_PANEL)
            row.pack(fill="x", pady=1)
            entry = {"path": path, "frame": row}

            # 1行目: ファイル名 + 削除
            top = tk.Frame(row, bg=BG_PANEL)
            top.pack(fill="x", padx=6, pady=(4, 0))
            conf_mark = "" if is_confident(score) else "  ⚠要確認"
            tk.Label(top, text=f"📄 {path.name}{conf_mark}",
                     font=FONT_SMALL,
                     fg=(FG_TEXT if is_confident(score) else FG_YELLOW),
                     bg=BG_PANEL, anchor="w").pack(side="left")
            tk.Button(top, text="✕", font=FONT_SMALL, relief="flat", bd=0,
                      bg=BG_PANEL, fg=FG_RED, cursor="hand2",
                      command=lambda e=entry: _remove_row(e)
                      ).pack(side="right")

            # 2行目: ベンダー + 表示名
            bot = tk.Frame(row, bg=BG_PANEL)
            bot.pack(fill="x", padx=6, pady=(0, 4))
            tk.Label(bot, text="ベンダー", font=FONT_SMALL,
                     fg=FG_DIM, bg=BG_PANEL).pack(side="left")
            vendor_var = tk.StringVar(value=vname)
            cb = ttk.Combobox(bot, textvariable=vendor_var,
                              values=_VNAME_LIST, state="readonly",
                              width=18, font=FONT_SMALL)
            cb.pack(side="left", padx=(4, 10))
            tk.Label(bot, text="表示名", font=FONT_SMALL,
                     fg=FG_DIM, bg=BG_PANEL).pack(side="left")
            name_var = tk.StringVar(value=host)
            tk.Entry(bot, textvariable=name_var, font=FONT_SMALL,
                     bg=BG_INPUT, fg=FG_TEXT, relief="flat", width=18
                     ).pack(side="left", padx=4)

            entry["name_var"] = name_var
            entry["vendor_var"] = vendor_var
            file_rows.append(entry)
            _refresh_empty()
            _log(f"投入: {path.name} → 推定 [{vkey or '不明'}] (score {score})")

        def _add_files_from_dialog():
            paths = filedialog.askopenfilenames(
                parent=win, title="コンフィグファイルを選択",
                filetypes=[("コンフィグ/テキスト",
                            "*.txt *.cfg *.conf *.config *.xml *.log"),
                           ("すべてのファイル", "*.*")])
            for p in paths:
                _add_file(Path(p))

        def _clear_files():
            for r in list(file_rows):
                _remove_row(r)

        def _on_drop(e):
            try:
                items = win.tk.splitlist(e.data)
            except Exception:
                items = [e.data.strip().strip("{}")]
            for it in items:
                _add_file(Path(str(it).strip().strip("{}")))

        # DnD 登録（tkinterdnd2 利用可能時のみ）
        try:
            from tkinterdnd2 import DND_FILES
            for w in (drop_zone, rows_wrap.canvas):
                w.drop_target_register(DND_FILES)
                w.dnd_bind("<<Drop>>", _on_drop)
        except Exception:
            drop_zone.config(
                text="（D&D不可: tkinterdnd2 未導入 → 下のボタンで選択）",
                fg=FG_DIM)

        fb_btns = tk.Frame(frame_b, bg=BG_DARK)
        fb_btns.pack(fill="x", pady=(6, 0))
        tk.Button(fb_btns, text="📂 ファイル選択...", font=FONT_SMALL,
                  relief="flat", bd=0, padx=10, pady=4, cursor="hand2",
                  bg=BG_INPUT, fg=FG_CYAN, command=_add_files_from_dialog
                  ).pack(side="left")
        tk.Button(fb_btns, text="全クリア", font=FONT_SMALL,
                  relief="flat", bd=0, padx=10, pady=4, cursor="hand2",
                  bg=BG_INPUT, fg=FG_DIM, command=_clear_files
                  ).pack(side="left", padx=6)

        # プロジェクト名
        pj_frame = tk.Frame(win, bg=BG_DARK)
        pj_frame.pack(fill="x", padx=20, pady=6)
        tk.Label(pj_frame, text="プロジェクト名:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).pack(side="left")
        pj_var = tk.StringVar(value="")
        tk.Entry(pj_frame, textvariable=pj_var, font=FONT_SMALL,
                 bg=BG_INPUT, fg=FG_TEXT, relief="flat", width=28
                 ).pack(side="left", padx=8)

        log_var = tk.StringVar(value="")
        tk.Label(win, textvariable=log_var, font=FONT_SMALL,
                 fg=FG_DIM, bg=BG_DARK, anchor="w").pack(fill="x", padx=20)

        def _log(msg):
            log_var.set(msg)
            win.update_idletasks()

        def _collect_docs_devices():
            sel = lb.curselection()
            if not sel:
                messagebox.showinfo("完成図書", "機器を選択してください。",
                                    parent=win)
                return None
            # 同一ホストの機器は1台に統合
            seen_hosts: dict = {}
            for idx in sel:
                dev = self.devices[idx]
                if dev.host not in seen_hosts:
                    seen_hosts[dev.host] = idx
            deduped_sel = list(seen_hosts.values())
            if len(deduped_sel) < len(sel):
                _log(f"ℹ 同一ホストの重複 {len(sel)-len(deduped_sel)}台をスキップ（統合）")

            docs = []
            for idx in deduped_sel:
                dev = self.devices[idx]
                _log(f"パース中: {dev.name} ...")

                # 最新コンフィグ取得（.txt → .bin の順でフォールバック）
                config_text = ""
                cfg_folder = ConfigBackupManager.device_folder(
                    dev.name, dev.host, dev.protocol, dev.group)
                _log(f"  [{dev.name}] 📂 {cfg_folder}")
                cfg_files = sorted(cfg_folder.glob("*.txt"), reverse=True)
                _log(f"  [{dev.name}] .txt:{len(cfg_files)}件")
                if cfg_files:
                    try:
                        config_text = cfg_files[0].read_text(
                            encoding="utf-8", errors="replace")
                        _log(f"  [{dev.name}] config {len(config_text)}文字")
                    except Exception as e:
                        _log(f"  [{dev.name}] 読込エラー: {e}")
                if not config_text:
                    bin_files = sorted(cfg_folder.glob("*.bin"), reverse=True)
                    if bin_files:
                        try:
                            raw = bin_files[0].read_bytes()
                            raw_text = ConfigBackupManager._decode_robust(raw)
                            config_text = ConfigBackupManager._clean_config_output(
                                raw_text, "show running-config")
                            _log(f"  [{dev.name}] .bin から {len(config_text)}文字")
                        except Exception:
                            pass

                # 最新 info ログ取得
                info_text = ""
                try:
                    info_folder = DeviceLogManager.device_folder(
                        "info", dev.name, dev.host, dev.protocol, dev.group)
                    info_files = sorted(info_folder.glob("*.txt"), reverse=True)
                    if info_files:
                        info_text = info_files[0].read_text(
                            encoding="utf-8", errors="replace")
                except Exception:
                    pass

                if not config_text and not info_text:
                    # コンフィグ未取得でも機器登録情報だけでDocumentを作成
                    _log(f"  [{dev.name}] ℹ コンフィグ未取得 → 機器情報のみで作成")
                    from doc_generator.models import DeviceDocument
                    vendor_display = VENDORS.get(dev.vendor, {}).get("name", dev.vendor)
                    doc = DeviceDocument(
                        hostname=dev.name,
                        vendor=dev.vendor,
                        vendor_name=vendor_display,
                        location=getattr(dev, "location", ""),
                        purpose=getattr(dev, "purpose", ""),
                    )
                    apply_manual([doc], _BASE / MANUAL_JSON_NAME)
                    docs.append(doc)
                    continue

                # HTMLログインページが返ってきた場合は検出してスキップ
                if config_text and re.search(
                        r'<html|<!DOCTYPE|<head>|Content-Type.*text/html',
                        config_text[:2000], re.IGNORECASE):
                    _log(f"⚠ {dev.name}: コンフィグがHTMLです（ログインページ？）スキップ")
                    continue

                doc = doc_parse(dev.vendor, config_text, info_text, dev.name)
                for err in doc.parse_errors:
                    _log(f"⚠ {dev.name}: {err}")

                # DeviceConfig の設置場所・用途を優先して反映
                if getattr(dev, "location", ""):
                    doc.location = dev.location
                if getattr(dev, "purpose", ""):
                    doc.purpose = dev.purpose

                # 手動補完データ適用（DeviceConfig 未設定の項目のみ上書き）
                apply_manual([doc], _BASE / MANUAL_JSON_NAME)
                docs.append(doc)

            return docs or None

        def _collect_docs_from_files():
            if not file_rows:
                messagebox.showinfo("完成図書",
                                    "ファイルを投入してください。", parent=win)
                return None
            docs = []
            for r in file_rows:
                path = r["path"]
                vkey = _VKEY_BY_NAME.get(r["vendor_var"].get(), "")
                name = r["name_var"].get().strip() or path.stem
                _log(f"パース中: {path.name} [{vkey}] ...")
                try:
                    config_text = _read_text_robust(path)
                except Exception as e:
                    _log(f"⚠ {path.name}: 読込失敗 {e}")
                    continue

                # HTMLログインページ混入の保険
                if re.search(r'<html|<!DOCTYPE|Content-Type.*text/html',
                             config_text[:2000], re.IGNORECASE) \
                        and vkey != "paloalto":
                    _log(f"⚠ {path.name}: HTMLのためスキップ")
                    continue

                doc = doc_parse(vkey, config_text, "", name)
                for err in doc.parse_errors:
                    _log(f"⚠ {path.name}: {err}")
                doc.config_file = path.name
                # 手動補完データ適用（表示名キーで紐付け）
                apply_manual([doc], _BASE / MANUAL_JSON_NAME)
                docs.append(doc)
            return docs or None

        def _collect_docs():
            if mode_var.get() == "B":
                return _collect_docs_from_files()
            return _collect_docs_devices()

        def _open_editor():
            docs = _collect_docs()
            if not docs:
                return
            DocEditorDialog(win, docs, _BASE / MANUAL_JSON_NAME,
                            callback=lambda _: _log("✔ 手動補完データを保存しました"))

        def _generate():
            docs = _collect_docs()
            if not docs:
                return
            OUTPUT_DIR.mkdir(exist_ok=True)
            pj = pj_var.get().strip() or "完成図書"
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            base_name = f"{pj}_{ts}"
            base_path = OUTPUT_DIR / f"{base_name}.xlsx"  # generate_excel が stem を使う
            pdf_path  = OUTPUT_DIR / f"{base_name}.pdf"
            try:
                _log("Excel生成中...")
                summary_path, config_path, port_path = generate_excel(
                    docs, base_path, project_name=pj)
                _log("PDF生成中...")
                generate_pdf(docs, pdf_path, project_name=pj)
                _log(f"✔ 生成完了 → {OUTPUT_DIR}")
                msg = (f"完成図書を生成しました。\n\n"
                       f"📊 {summary_path.name}\n"
                       f"📋 {config_path.name}\n"
                       f"🔌 {port_path.name}\n"
                       f"📄 {pdf_path.name}\n\n"
                       f"フォルダを開きますか？")
                if messagebox.askyesno("生成完了", msg, parent=win):
                    _open_folder(OUTPUT_DIR)
            except Exception as e:
                _log(f"✘ エラー: {e}")
                messagebox.showerror("生成エラー", str(e), parent=win)

        btn_frame = tk.Frame(win, bg=BG_DARK)
        btn_frame.pack(fill="x", padx=20, pady=(4, 16))
        tk.Button(btn_frame, text="✏ 手動補完エディタ", command=_open_editor,
                  bg=BG_INPUT, fg=FG_DIM, **btn_opts).pack(side="left", padx=(0, 8))
        tk.Button(btn_frame, text="📄 生成", command=_generate,
                  bg="#1a3a2a", fg=FG_GREEN, **btn_opts).pack(side="left")
        tk.Button(btn_frame, text="閉じる", command=win.destroy,
                  bg=BG_INPUT, fg=FG_DIM, **btn_opts).pack(side="right")

        # 初期モード（機器未登録なら自動でファイル投入モード）
        _switch_mode("B" if _no_devices else "A")

    def _edit_backuplog(self):
        """バックアップ・ログ設定ダイアログ"""
        cfg = self.general_cfg
        win = tk.Toplevel(self.root)
        win.title("💾 バックアップ・ログ設定")
        win.configure(bg=BG_DARK)
        win.transient(self.root)
        win.grab_set()
        win.resizable(False, False)

        pad = {"padx": 18, "pady": 8}
        frame = tk.Frame(win, bg=BG_DARK, padx=18, pady=14)
        frame.pack(fill="both", expand=True)

        MODES = ConfigBackupManager.MODES  # ("off","always","daily","weekly")
        MODE_LABELS = ConfigBackupManager.MODE_LABELS

        btn_opts = {"font": FONT_SMALL, "relief": "flat", "bd": 0,
                    "padx": 8, "pady": 3, "cursor": "hand2",
                    "bg": BG_INPUT, "fg": FG_DIM,
                    "activebackground": "#2a2a2a"}

        rows = [
            ("config バックアップ",   "config_backup_mode",   CONFIGS_DIR,          ConfigBackupManager.MODES, ConfigBackupManager.MODE_LABELS),
            ("システムログ取得",       "log_retrieve_mode",    LOGS_DIR / "log",     DeviceLogManager.MODES,    DeviceLogManager.MODE_LABELS),
            ("ルートテーブル取得",     "route_retrieve_mode",  LOGS_DIR / "route",   DeviceLogManager.MODES,    DeviceLogManager.MODE_LABELS),
            ("FDB/MACテーブル取得",   "fdb_retrieve_mode",    LOGS_DIR / "fdb",     DeviceLogManager.MODES,    DeviceLogManager.MODE_LABELS),
            ("診断情報取得",           "info_retrieve_mode",   LOGS_DIR / "info",    DeviceLogManager.MODES,    DeviceLogManager.MODE_LABELS),
            ("詳細ログ取得",           "tech_retrieve_mode",   LOGS_DIR / "tech",    DeviceLogManager.MODES,    DeviceLogManager.MODE_LABELS),
        ]

        vars_ = {}
        for i, (label, attr, folder, modes, labels) in enumerate(rows):
            # セパレーター（最初以外）
            if i > 0:
                tk.Frame(frame, bg=BG_PANEL, height=1).grid(
                    row=i*2-1, column=0, columnspan=3, sticky="ew",
                    padx=0, pady=4)

            r = i * 2
            tk.Label(frame, text=label + ":", font=FONT_MONO,
                     fg=FG_TEXT, bg=BG_DARK, anchor="e", width=22
            ).grid(row=r, column=0, sticky="e", padx=(0, 10), pady=6)

            var = tk.StringVar(value=getattr(cfg, attr, "off"))
            vars_[attr] = var

            cb = ttk.Combobox(frame, textvariable=var, state="readonly",
                               values=[labels[m] for m in modes],
                               width=10, font=FONT_SMALL)
            # 表示は label だが値は mode key — StringVar に key を入れるため変換
            # Combobox の値は label 文字列にして、保存時に逆引き
            label_to_key = {v: k for k, v in labels.items()}
            cur_key = getattr(cfg, attr, "off")
            var.set(labels.get(cur_key, labels["off"]))
            cb.grid(row=r, column=1, sticky="w", padx=(0, 10), pady=6)
            cb._label_to_key = label_to_key  # 保存時に使う

            tk.Button(frame, text="📂 フォルダを開く",
                      command=lambda f=folder: _open_folder(f),
                      **btn_opts
            ).grid(row=r, column=2, sticky="w", pady=6)

        # ボタン行
        tk.Frame(frame, bg=BG_PANEL, height=1).grid(
            row=len(rows)*2, column=0, columnspan=3, sticky="ew", pady=(10, 6))

        def _save_backuplog():
            # Combobox の表示ラベル → mode key に変換して保存
            updates = {}
            for i, (_, attr, _, modes, labels) in enumerate(rows):
                r = i * 2
                cb_widget = frame.grid_slaves(row=r, column=1)[0]
                label_str = vars_[attr].get()
                key = cb_widget._label_to_key.get(label_str, "off")
                updates[attr] = key

            import dataclasses
            new_cfg = dataclasses.replace(self.general_cfg, **updates)
            self._on_general_save(new_cfg)
            win.destroy()

        btn_frame = tk.Frame(frame, bg=BG_DARK)
        btn_frame.grid(row=len(rows)*2+1, column=0, columnspan=3,
                       sticky="ew", pady=(4, 0))

        # 左: 取得履歴リセット
        tk.Button(btn_frame, text="🗑 取得履歴リセット",
                  command=lambda: self._reset_devlog_history(win),
                  font=FONT_MONO, relief="flat", bd=0, padx=14, pady=6,
                  cursor="hand2", bg=BG_INPUT, fg="#e08a8a",
                  activebackground="#3a2222"
        ).pack(side="left")

        tk.Button(btn_frame, text="キャンセル", command=win.destroy,
                  font=FONT_MONO, relief="flat", bd=0, padx=14, pady=6,
                  cursor="hand2", bg=BG_INPUT, fg=FG_DIM,
                  activebackground="#2a2a2a"
        ).pack(side="right", padx=(6, 0))

        tk.Button(btn_frame, text="💾 保存", command=_save_backuplog,
                  font=FONT_MONO, relief="flat", bd=0, padx=14, pady=6,
                  cursor="hand2", bg=BG_INPUT, fg=FG_GREEN,
                  activebackground="#1a3a2a"
        ).pack(side="right")

        win.update_idletasks()
        w = win.winfo_reqwidth() + 20
        h = win.winfo_reqheight() + 10
        x = max(0, (win.winfo_screenwidth()  - w) // 2)
        y = max(0, (win.winfo_screenheight() - h) // 2 - 30)
        win.geometry(f"{w}x{h}+{x}+{y}")

    def _reset_devlog_history(self, parent=None):
        """ログ取得履歴(devlog_state.json)を削除し、次回取得で全機器を対象に戻す。
        任意で device_logs フォルダ内のログ本体も削除する。
        設定(config.json)・パスワード鍵(secret.key)には触れない。"""
        par = parent or self.root
        if not messagebox.askyesno(
                "取得履歴リセット",
                "ログ取得履歴をリセットします。\n"
                "次回の取得で全機器が取得対象になります。\n\n"
                "（設定・パスワードは消えません）\n\n"
                "よろしいですか？",
                parent=par):
            return

        also_logs = messagebox.askyesno(
            "ログ本体も削除しますか？",
            "ログ本体（device_logs フォルダ）も削除しますか？\n\n"
            "「はい」… 過去ログも全削除（前回比較ができなくなります）\n"
            "「いいえ」… 履歴のみリセット（過去ログは残す）",
            parent=par)

        removed, errors = [], []

        # 1) 取得履歴 devlog_state.json
        try:
            sf = DeviceLogManager.STATE_FILE
            if sf.exists():
                sf.unlink()
                removed.append("取得履歴 (devlog_state.json)")
            else:
                removed.append("取得履歴 (既に無し)")
        except Exception as e:
            errors.append(f"履歴削除失敗: {e}")

        # 2) ログ本体 device_logs（任意）
        if also_logs:
            try:
                import shutil
                if LOGS_DIR.exists():
                    shutil.rmtree(LOGS_DIR)
                    removed.append("ログ本体 (device_logs)")
                else:
                    removed.append("ログ本体 (既に無し)")
            except Exception as e:
                errors.append(f"ログ削除失敗: {e}")

        # 結果表示 + 結果ログ
        lines = []
        if removed:
            lines.append("削除しました:")
            lines += [f"  ・{r}" for r in removed]
        if errors:
            if lines:
                lines.append("")
            lines.append("エラー:")
            lines += [f"  ・{e}" for e in errors]
        msg = "\n".join(lines) if lines else "対象がありませんでした。"

        try:
            self._log(f"🗑 取得履歴リセット: {', '.join(removed) or 'なし'}",
                      "warn" if not errors else "err")
        except Exception:
            pass

        if errors:
            messagebox.showerror("取得履歴リセット", msg, parent=par)
        else:
            messagebox.showinfo("取得履歴リセット", msg, parent=par)

    def _open_folder_menu(self):
        """「フォルダを開く」ボタンのドロップダウンメニュー"""
        import subprocess, sys as _sys

        def open_folder(path: Path):
            path.mkdir(parents=True, exist_ok=True)
            try:
                if _sys.platform == "win32":
                    subprocess.Popen(["explorer", str(path)])
                elif _sys.platform == "darwin":
                    subprocess.Popen(["open", str(path)])
                else:
                    subprocess.Popen(["xdg-open", str(path)])
            except Exception as e:
                messagebox.showerror("エラー", f"フォルダを開けませんでした:\n{e}",
                                     parent=self.root)

        menu = tk.Menu(self.root, tearoff=0, bg=BG_PANEL, fg=FG_TEXT,
                       activebackground=FG_CYAN, activeforeground=BG_DARK,
                       font=FONT_MONO, bd=0, relief="flat")
        menu.add_command(
            label="📂 configs（running-configバックアップ）",
            command=lambda: open_folder(CONFIGS_DIR))
        menu.add_separator()
        menu.add_command(
            label="📂 log（システムログ）",
            command=lambda: open_folder(LOGS_DIR / "log"))
        menu.add_command(
            label="📂 route（ルートテーブル）",
            command=lambda: open_folder(LOGS_DIR / "route"))
        menu.add_command(
            label="📂 fdb（FDB/MACテーブル）",
            command=lambda: open_folder(LOGS_DIR / "fdb"))
        menu.add_command(
            label="📂 info（診断情報）",
            command=lambda: open_folder(LOGS_DIR / "info"))
        menu.add_command(
            label="📂 tech（詳細ログ）",
            command=lambda: open_folder(LOGS_DIR / "tech"))
        menu.add_separator()
        menu.add_command(
            label="📂 device_logs（全ログ親フォルダ）",
            command=lambda: open_folder(LOGS_DIR))

        # ボタンの位置にメニューを表示
        try:
            btn = self._toolbar_button_widgets.get("folder")
            x = btn.winfo_rootx()
            y = btn.winfo_rooty() + btn.winfo_height()
            menu.tk_popup(x, y)
        except Exception:
            menu.tk_popup(self.root.winfo_rootx() + 100,
                          self.root.winfo_rooty() + 80)
        finally:
            menu.grab_release()

    def _generate_trend_report(self):
        """運用レポート (HTML): 期間選択ダイアログ→HTML生成→ブラウザで開く"""
        self._ask_report_period(self._do_generate_report)

    def _ask_report_period(self, callback):
        """期間選択ダイアログ (過去7日/30日/90日/全期間) → callbackにdaysを渡す"""
        dlg = tk.Toplevel(self.root)
        dlg.title("運用レポート生成")
        dlg.configure(bg=BG_DARK)
        dlg.transient(self.root)
        dlg.grab_set()
        dlg.resizable(False, False)

        frm = tk.Frame(dlg, bg=BG_DARK, padx=20, pady=16)
        frm.pack(fill="both", expand=True)

        tk.Label(frm, text="📊 運用レポート生成", font=FONT_TITLE,
                 fg=FG_CYAN, bg=BG_DARK
        ).pack(anchor="w", pady=(0, 10))
        tk.Label(frm, text="集計期間を選択してください:",
                 font=FONT_MONO, fg=FG_DIM, bg=BG_DARK
        ).pack(anchor="w", pady=(0, 8))

        period_var = tk.StringVar(value="30")
        options = [("過去7日", "7"), ("過去30日", "30"),
                    ("過去90日", "90"), ("全期間", "all")]
        for label, val in options:
            tk.Radiobutton(
                frm, text=label, value=val, variable=period_var,
                font=FONT_MONO, fg=FG_TEXT, bg=BG_DARK,
                selectcolor=BG_INPUT, activebackground=BG_DARK,
                anchor="w"
            ).pack(fill="x", pady=1)

        btn_frame = tk.Frame(frm, bg=BG_DARK)
        btn_frame.pack(fill="x", pady=(12, 0))
        btn_opts = {"font": FONT_MONO, "relief": "flat", "bd": 0,
                    "padx": 14, "pady": 6, "cursor": "hand2"}

        def do_cancel():
            dlg.destroy()

        def do_generate():
            v = period_var.get()
            days = None if v == "all" else int(v)
            dlg.destroy()
            callback(days)

        tk.Button(btn_frame, text="キャンセル", command=do_cancel,
                  bg=BG_INPUT, fg=FG_DIM, **btn_opts
        ).pack(side="right", padx=(4, 0))
        tk.Button(btn_frame, text="🚀 生成", command=do_generate,
                  bg=BG_INPUT, fg=FG_GREEN, **btn_opts
        ).pack(side="right", padx=(4, 0))

        dlg.update_idletasks()
        w = max(320, dlg.winfo_reqwidth())
        h = dlg.winfo_reqheight()
        # 親ウィンドウの中央に配置
        x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - h) // 2
        dlg.geometry(f"{w}x{h}+{max(x,0)}+{max(y,0)}")

    def _do_generate_report(self, period_days):
        """指定期間で運用レポートHTMLを生成してブラウザで開く"""
        try:
            REPORT_DIR.mkdir(parents=True, exist_ok=True)
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            p_label = f"{period_days}d" if period_days else "all"
            output = REPORT_DIR / f"report_{p_label}_{ts}.html"
            period_name = (f"過去{period_days}日" if period_days else "全期間")
            self._log(f"\n📊 運用レポートを生成中... (期間: {period_name})", "cyan")

            gen = HTMLTrendReportGenerator(HISTORY_DIR)
            count = gen.generate(output, period_days=period_days)

            # データがあるかチェック (統計データまたは機器データ)
            # HTMLは生成済みなのでファイルは存在するが、中身が空のケースもある
            # → 単純に成功メッセージを出す。HTMLにはその旨が出る。
            self._log(f"  ✔ レポート生成完了 (対象機器: {count}台)", "ok")
            self._log(f"  出力: {output}", "dim")
            try:
                webbrowser.open(output.resolve().as_uri())
                self._log("  ブラウザで開いています...", "dim")
            except Exception as e:
                self._log(f"  ブラウザを開けませんでした: {e}", "error")
                messagebox.showinfo(
                    "運用レポート",
                    f"HTMLファイルを生成しました:\n{output}\n\n"
                    "ブラウザを自動で開けませんでした。\n"
                    "手動で開いてください。",
                    parent=self.root)
        except Exception as e:
            self._log(f"  ✗ 運用レポート生成エラー: {e}", "error")
            messagebox.showerror(
                "エラー",
                f"運用レポートの生成に失敗しました:\n{e}",
                parent=self.root)

    # ============================================================
    # スケジュール設定
    # ============================================================
    def _edit_schedule(self):
        ScheduleDialog(self.root, self.schedule_cfg, callback=self._on_schedule_save)

    def _on_schedule_save(self, cfg: ScheduleConfig):
        self.schedule_cfg = cfg
        self._save_config()
        self._update_sched_label()

    def _update_sched_label(self):
        """ステータスバーのスケジュール表示を更新"""
        cfg = self.schedule_cfg
        if cfg.enabled:
            day_names = ["月", "火", "水", "木", "金", "土", "日"]
            days_str = ",".join(day_names[d] for d in sorted(cfg.days)) if cfg.days else "なし"
            if cfg.mode == "interval":
                if cfg.interval_minutes >= 60:
                    h = cfg.interval_minutes // 60
                    m = cfg.interval_minutes % 60
                    interval_str = f"{h}時間{m}分" if m else f"{h}時間"
                else:
                    interval_str = f"{cfg.interval_minutes}分"
                s = getattr(cfg, 'interval_start', '08:00')
                e = getattr(cfg, 'interval_end', '18:00')
                self.sched_label.config(
                    text=f"🕐 {s}-{e} {interval_str}間隔 [{days_str}]",
                    fg=FG_YELLOW)
            elif cfg.mode == "periodic":
                unit_label = {"days": "日", "weeks": "週", "months": "ヶ月"}.get(
                    cfg.period_unit, "日")
                # 次回実行日を試算
                next_str = self._calc_next_periodic_date(cfg)
                next_part = f" → 次回: {next_str}" if next_str else ""
                self.sched_label.config(
                    text=f"🕐 {cfg.period_value}{unit_label}ごと "
                         f"{cfg.period_hour:02d}:{cfg.period_minute:02d}"
                         f"{next_part}",
                    fg=FG_YELLOW)
            elif cfg.mode == "calendar":
                entries = _parse_calendar_entries(
                    cfg.calendar_dates or "",
                    default_h=cfg.calendar_hour,
                    default_m=cfg.calendar_minute)
                count = len(entries)
                next_str = self._calc_next_calendar_date(cfg)
                next_part = f" → 次回: {next_str}" if next_str else ""
                self.sched_label.config(
                    text=f"🕐 カレンダー({count}日選択){next_part}",
                    fg=FG_YELLOW)
            else:
                self.sched_label.config(
                    text=f"🕐 {cfg.hour:02d}:{cfg.minute:02d} [{days_str}]",
                    fg=FG_YELLOW)
        else:
            self.sched_label.config(text="🕐 スケジュール: OFF", fg=FG_DIM)

    def _calc_next_periodic_date(self, cfg):
        """定期モードの次回実行日を YYYY-MM-DD で返す (失敗時は空文字)"""
        try:
            base = datetime.strptime(cfg.period_base_date, "%Y-%m-%d").date()
        except (ValueError, TypeError):
            return ""
        today = datetime.now().date()
        now_hm = (datetime.now().hour, datetime.now().minute)
        target_hm = (cfg.period_hour, cfg.period_minute)
        value = max(int(cfg.period_value or 1), 1)
        unit = cfg.period_unit or "days"

        # 今日が基準日以前 → 基準日が初回
        if today < base:
            return base.isoformat()

        if unit == "days":
            delta = (today - base).days
            # 次回まで何日か
            rem = (value - (delta % value)) % value
            next_date = today + timedelta(days=rem)
            # 今日がその日かつ実行時刻をまだ過ぎていない → 今日
            if rem == 0 and now_hm >= target_hm and cfg.period_last_fired == today.isoformat():
                next_date = today + timedelta(days=value)
            return next_date.isoformat()
        elif unit == "weeks":
            delta = (today - base).days
            wk = value * 7
            rem = (wk - (delta % wk)) % wk
            next_date = today + timedelta(days=rem)
            if rem == 0 and cfg.period_last_fired == today.isoformat():
                next_date = today + timedelta(days=wk)
            return next_date.isoformat()
        elif unit == "months":
            import calendar as _cal
            # 今月の対象日
            last_day = _cal.monthrange(today.year, today.month)[1]
            target_day = min(base.day, last_day)
            months_diff = (today.year - base.year) * 12 + (today.month - base.month)
            aligned_this_month = (months_diff >= 0 and months_diff % value == 0)

            if aligned_this_month and today.day < target_day:
                # 今月のまだ先の日
                return f"{today.year:04d}-{today.month:02d}-{target_day:02d}"
            if aligned_this_month and today.day == target_day \
                    and cfg.period_last_fired != today.isoformat():
                return today.isoformat()
            # 次の対象月を探す
            cur_year, cur_month = today.year, today.month
            for _ in range(value * 2 + 1):
                cur_month += 1
                if cur_month > 12:
                    cur_month = 1
                    cur_year += 1
                m_diff = (cur_year - base.year) * 12 + (cur_month - base.month)
                if m_diff > 0 and m_diff % value == 0:
                    ld = _cal.monthrange(cur_year, cur_month)[1]
                    td = min(base.day, ld)
                    return f"{cur_year:04d}-{cur_month:02d}-{td:02d}"
            return ""
        return ""

    def _calc_next_calendar_date(self, cfg):
        """カレンダーモードの次回実行日時を 'YYYY-MM-DD HH:MM' で返す (なければ空文字)"""
        entries = _parse_calendar_entries(
            cfg.calendar_dates or "",
            default_h=cfg.calendar_hour,
            default_m=cfg.calendar_minute)
        if not entries:
            return ""
        now = datetime.now()
        today = now.date()
        now_hm = (now.hour, now.minute)
        # 各エントリを datetime として比較
        candidates = []
        for d_str, h, m in entries:
            try:
                d = datetime.strptime(d_str, "%Y-%m-%d").date()
            except ValueError:
                continue
            candidates.append((d, h, m))
        candidates.sort()
        last_fired = cfg.calendar_last_fired or ""
        for d, h, m in candidates:
            # 過去の日 → スキップ
            if d < today:
                continue
            # 今日かつ既に過ぎた時刻 → スキップ
            if d == today and (h, m) < now_hm:
                continue
            # 今日かつ既に発火済み → スキップ
            if last_fired == f"{d.isoformat()}@{h:02d}:{m:02d}":
                continue
            return f"{d.isoformat()} {h:02d}:{m:02d}"
        return ""


    # ============================================================
    # スケジューラ
    # ============================================================
    def _start_scheduler(self):
        """毎分チェックのスケジューラを起動"""
        self._last_fired = ""  # 同じ分に二重実行しない為のガード
        self._check_schedule()

    def _check_schedule(self):
        """現在時刻がスケジュールに一致するか30秒毎にチェック"""
        try:
            cfg = self.schedule_cfg
            if cfg.enabled and not self.running:
                now = datetime.now()
                key = now.strftime("%Y%m%d%H%M")

                # 祝日スキップ (曜日ベースモード + 定期実行モードのみ適用、
                #  カレンダーモードは明示的な日付指定なので無視)
                if getattr(cfg, 'skip_holidays', False) \
                        and cfg.mode != "calendar" \
                        and is_jp_holiday(now.date()):
                    return

                # 定期実行モード (periodic): 曜日フィルター非適用
                if cfg.mode == "periodic":
                    self._check_periodic(cfg, now, key)
                # カレンダー指定モード (calendar): 曜日フィルター非適用
                elif cfg.mode == "calendar":
                    self._check_calendar(cfg, now, key)
                elif not cfg.days:
                    pass  # 曜日未選択なら他モードは何もしない

                # 曜日チェック
                elif now.weekday() not in cfg.days:
                    pass  # 今日は対象外

                elif cfg.mode == "interval":
                    # インターバルモード: 開始〜終了の範囲でN分ごと
                    # 開始/終了を分換算
                    try:
                        sh, sm = map(int, cfg.interval_start.split(":"))
                        eh, em = map(int, cfg.interval_end.split(":"))
                    except (ValueError, AttributeError):
                        sh, sm, eh, em = 8, 0, 18, 0
                    start_min = sh * 60 + sm
                    end_min = eh * 60 + em
                    now_min = now.hour * 60 + now.minute
                    intv = max(cfg.interval_minutes, 1)

                    # 実行すべき時刻か判定: start_min から intv 刻みで end_min まで
                    if start_min <= now_min <= end_min:
                        if (now_min - start_min) % intv == 0 and key != self._last_fired:
                            self._last_fired = key
                            self._log("")
                            self._log("=" * 60, "warn")
                            self._log(f"  🕐 インターバル自動実行 ({intv}分間隔)", "warn")
                            self._log(f"  {now.strftime('%Y-%m-%d %H:%M:%S')}", "dim")
                            self._log("=" * 60, "warn")
                            self._auto_collect_and_mail()

                else:
                    # 固定時刻モード (従来)
                    if (now.hour == cfg.hour
                            and now.minute == cfg.minute
                            and key != self._last_fired):
                        self._last_fired = key
                        self._log("")
                        self._log("=" * 60, "warn")
                        self._log("  🕐 スケジュール自動実行", "warn")
                        self._log(f"  {now.strftime('%Y-%m-%d %H:%M:%S')}", "dim")
                        self._log("=" * 60, "warn")
                        self._auto_collect_and_mail()
        except Exception:
            pass
        self._sched_job = self.root.after(30000, self._check_schedule)  # 30秒毎

    def _check_periodic(self, cfg, now, key):
        """定期実行モード (N日/週/月ごと) の判定＆実行。

        予定日時を過ぎていて当該周期が未実行なら、多少遅れても・別日でも
        キャッチアップ発火する。アプリ未起動やPC停止で予定の「分」を逃しても、
        次に起動した最初のタイミングで取りこぼし分を実行する(次周期まで待たない)。
        """
        # 基準日の解釈（未設定なら今日）
        try:
            base = datetime.strptime(cfg.period_base_date, "%Y-%m-%d").date()
        except (ValueError, TypeError):
            base = now.date()

        today = now.date()
        if today < base:
            return

        unit = cfg.period_unit or "days"
        value = max(int(cfg.period_value or 1), 1)

        # 今日以前で「直近の予定実行日」(last_due) を求める
        if unit in ("days", "weeks"):
            step = value * (7 if unit == "weeks" else 1)
            delta = (today - base).days
            last_due = base + timedelta(days=(delta // step) * step)
        elif unit == "months":
            # Nヶ月ごと: 基準日の日付に実行（月末超過は末日に調整）
            import calendar as _cal

            def _month_date(c):
                ty = base.year + (base.month - 1 + c) // 12
                tm = (base.month - 1 + c) % 12 + 1
                td = min(base.day, _cal.monthrange(ty, tm)[1])
                return datetime(ty, tm, td).date()

            months_diff = (today.year - base.year) * 12 + (today.month - base.month)
            cyc = (months_diff // value) * value
            last_due = _month_date(cyc)
            if last_due > today:          # 当月の予定日がまだ来ていない→ひと周期戻す
                last_due = _month_date(cyc - value)
        else:
            return

        if last_due < base:
            return

        # この周期分を既に実行済みなら何もしない
        try:
            last_fired = datetime.strptime(cfg.period_last_fired, "%Y-%m-%d").date()
        except (ValueError, TypeError):
            last_fired = None
        if last_fired is not None and last_fired >= last_due:
            return

        # 予定時刻に達しているか
        #  - 予定日当日: period_hour:period_minute 以降になったら発火
        #  - 予定日を過ぎている(取りこぼし): 即発火（キャッチアップ）
        sched_dt = datetime(last_due.year, last_due.month, last_due.day,
                            cfg.period_hour, cfg.period_minute)
        if now < sched_dt:
            return

        # 同一分の二重実行ガード
        if key == self._last_fired:
            return

        # 実行
        self._last_fired = key
        cfg.period_last_fired = today.isoformat()
        self._save_config()

        # ステータスバーの「次回」表示を即更新
        try:
            self._update_sched_label()
        except Exception:
            pass

        unit_label = {"days": "日", "weeks": "週", "months": "ヶ月"}.get(unit, "日")
        catchup = "（キャッチアップ）" if last_due < today else ""
        self._log("")
        self._log("=" * 60, "warn")
        self._log(f"  🕐 定期実行 ({value}{unit_label}ごと) "
                  f"{cfg.period_hour:02d}:{cfg.period_minute:02d}{catchup}", "warn")
        self._log(f"  予定日: {last_due.isoformat()} / "
                  f"{now.strftime('%Y-%m-%d %H:%M:%S')}", "dim")
        self._log("=" * 60, "warn")
        self._auto_collect_and_mail()

    def _check_calendar(self, cfg, now, key):
        """カレンダー指定モード: 選択された日付×時刻に発火"""
        # 同一分の二重実行ガード
        if key == self._last_fired:
            return

        today_iso = now.date().isoformat()
        # 新形式対応: [(date, hour, minute), ...]
        entries = _parse_calendar_entries(
            cfg.calendar_dates or "",
            default_h=cfg.calendar_hour,
            default_m=cfg.calendar_minute)

        # 今日の今時刻にマッチするエントリを探す
        fire_time = None
        for d, h, m in entries:
            if d == today_iso and h == now.hour and m == now.minute:
                fire_time = (h, m)
                break
        if fire_time is None:
            return

        # 同日同時刻の二重実行ガード (keyには分まで含むので万全)
        fire_key = f"{today_iso}@{fire_time[0]:02d}:{fire_time[1]:02d}"
        if cfg.calendar_last_fired == fire_key:
            return

        # 実行
        self._last_fired = key
        cfg.calendar_last_fired = fire_key
        self._save_config()

        # ステータスバーの「次回」表示を即更新（calendar_last_fired 更新を反映）
        try:
            self._update_sched_label()
        except Exception:
            pass

        self._log("")
        self._log("=" * 60, "warn")
        self._log(f"  🕐 カレンダー指定実行 "
                  f"{fire_time[0]:02d}:{fire_time[1]:02d}", "warn")
        self._log(f"  {now.strftime('%Y-%m-%d %H:%M:%S')}", "dim")
        self._log("=" * 60, "warn")
        self._auto_collect_and_mail()

    def _auto_collect_and_mail(self):
        """スケジュール実行: 取得 → PDF生成 → メール送信"""
        enabled = [d for d in self.devices if d.enabled]
        if not enabled:
            self._log("  スキップ: 有効な機器がありません", "dim")
            return
        if not self.smtp_cfg.to_addrs:
            self._log("  スキップ: メール送信先が未設定です", "dim")
            return

        self.running = True
        self.btn_run.config(state="disabled", text="⏳ 自動取得中...")
        self.results = []

        # 進捗表示開始 (固定ヘッダー + 進捗バー)
        self._begin_progress(enabled)

        def worker():
            self._collect_thread(enabled)
            # _collect_thread は完了時に _collect_done を呼ぶので、
            # ここでは改めて _auto_send_after_collect を走らせる（重複呼び出しに注意）

        # 自動実行用に直接並列取得を実行（_collect_done の代わりに _auto_send_after_collect を呼ぶ）
        def auto_worker():
            workers = max(1, min(20, self.general_cfg.parallel_workers))
            global_src = getattr(self.general_cfg, 'source_ip', '') or ''
            ping_chk = getattr(self.general_cfg, 'ping_before_collect', False)
            ping_to = getattr(self.general_cfg, 'ping_timeout', 2)
            backup_m = getattr(self.general_cfg, 'config_backup_mode', 'off')
            log_m = getattr(self.general_cfg, 'log_retrieve_mode', 'off')
            tech_m = getattr(self.general_cfg, 'tech_retrieve_mode', 'off')
            info_m = getattr(self.general_cfg, 'info_retrieve_mode', 'off')
            route_m = getattr(self.general_cfg, 'route_retrieve_mode', 'off')
            fdb_m = getattr(self.general_cfg, 'fdb_retrieve_mode', 'off')
            retry_cnt = max(0, min(3, getattr(self.general_cfg, 'retry_count', 1)))
            retry_ivl = max(1, getattr(self.general_cfg, 'retry_interval', 5))
            if workers <= 1 or len(enabled) <= 1:
                for dev in enabled:
                    result = TelnetWorker.execute_with_retry(
                        dev, callback=self._thread_log,
                        global_source_ip=global_src,
                        ping_check=ping_chk, ping_timeout=ping_to,
                        backup_mode=backup_m,
                        log_mode=log_m, tech_mode=tech_m, info_mode=info_m,
                        route_mode=route_m, fdb_mode=fdb_m,
                        retry_count=retry_cnt, retry_interval=retry_ivl,
                        source="auto")
                    with self._results_lock:
                        self.results.append(result)
            else:
                self._thread_log(f"  [並列] 同時実行数: {workers}")
                results_by_index = [None] * len(enabled)
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    future_to_idx = {
                        pool.submit(TelnetWorker.execute_with_retry, dev,
                                     self._thread_log, global_src,
                                     ping_chk, ping_to, backup_m,
                                     log_m, tech_m, info_m,
                                     route_m, fdb_m,
                                     retry_cnt, retry_ivl, "auto"): i
                        for i, dev in enumerate(enabled)
                    }
                    for future in as_completed(future_to_idx):
                        idx = future_to_idx[future]
                        try:
                            results_by_index[idx] = future.result()
                        except Exception as e:
                            results_by_index[idx] = {
                                "device": enabled[idx].name,
                                "host": enabled[idx].host,
                                "vendor": enabled[idx].vendor,
                                "protocol": getattr(enabled[idx], "protocol", "telnet"),
                                "status": "error",
                                "output": "",
                                "error": f"並列実行エラー: {e}",
                                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "elapsed": 0.0,
                            }
                with self._results_lock:
                    self.results.extend([r for r in results_by_index if r is not None])
            self.root.after(0, self._auto_send_after_collect)

        def _auto_guarded():
            # 自動取得スレッドを例外安全に。完了処理(_auto_send_after_collect)に
            # 到達できなくても必ずボタン/実行状態を復帰させる。
            try:
                auto_worker()
            except Exception as e:
                try:
                    self._thread_log(f"  ✘ 自動取得スレッドで予期しない例外: {e}")
                except Exception:
                    pass
                self.root.after(0, self._auto_send_after_collect)

        threading.Thread(target=_auto_guarded, daemon=True).start()

    def _auto_send_after_collect(self):
        """自動取得完了後にメール送信"""
        self.running = False
        self.btn_run.config(state="normal", text="▶ カウンター取得")

        # 進捗表示を終了 (固定ヘッダーとプログレスバーを隠す)
        self._end_progress()

        ok = sum(1 for r in self.results if r["status"] == "ok")
        ng = len(self.results) - ok
        total_elapsed = sum(r.get("elapsed", 0) for r in self.results)
        self._log(f"  自動取得完了 — 成功: {ok}  失敗: {ng}  合計: {total_elapsed:.1f}秒",
                  "ok" if ng == 0 else "warn")

        # 実行ログ記録 (成功/失敗を問わず)
        try:
            ExecutionLogger.append_many(self.results)
        except Exception:
            pass

        # デスクトップ通知
        if getattr(self.general_cfg, 'notify_on_complete', False):
            try:
                if ng == 0:
                    show_notification(
                        "NET::COUNTER 自動取得完了",
                        f"✔ {ok}台の取得に成功 ({total_elapsed:.1f}秒)")
                else:
                    show_notification(
                        "NET::COUNTER 自動取得: エラーあり",
                        f"成功 {ok}台 / 失敗 {ng}台 ({total_elapsed:.1f}秒)")
            except Exception:
                pass

        # configバックアップ結果のサマリー+変更検知通知
        self._report_backup_summary(notify_changes=True)

        # システムログ/詳細ログ取得結果のサマリー
        self._report_devlog_summary()

        # 履歴に保存（差分分析用）— save前に delta を result に格納しておく
        for r in self.results:
            if r.get("status") == "ok":
                parsed = CounterParser.parse(r["output"], r.get("vendor", "allied_telesis"))
                if "_delta_all" not in r:
                    # 自動取得は前回の自動取得との差分で比較
                    prev = HistoryManager.get_previous_auto(
                        r["device"], r["host"], r.get("protocol", "telnet"))
                    r["_delta_all"] = HistoryManager.compute_delta(parsed, prev) if prev else {}
                    r["_prev_timestamp"] = prev["timestamp"] if prev else None
                    r["_prev_source"]    = prev.get("source", "auto") if prev else None
                HistoryManager.save(r, parsed, source="auto")

        # ログ保存
        self._save_log()

        # メール送信（バックグラウンド）
        self._log("  📧 メール自動送信中...", "info")
        threading.Thread(target=self._auto_mail_thread, daemon=True).start()

    def _auto_mail_thread(self):
        """自動メール送信スレッド"""
        try:
            now = datetime.now()
            tmpl = getattr(self.smtp_cfg, "subject_auto_template",
                           "【自動】ポートカウンターレポート {datetime}")
            subject = _expand_subject_template(tmpl, now)

            body_text = ReportGenerator.generate_summary(self.results)
            attach_paths = self._generate_mail_attachments()

            # 添付0件の場合は明示的に警告（静かな失敗の可視化）
            n_attach = len(attach_paths) if attach_paths else 0
            if n_attach == 0:
                self.root.after(0, lambda: self._log(
                    "  ⚠ 添付ファイルが0件です（レポート生成に失敗した可能性）", "warn"))

            err = MailSender.send(self.smtp_cfg, subject, body_text,
                                  attachment_paths=attach_paths)

            def done():
                if err:
                    self._log(f"  ✘ 自動メール送信失敗: {err}", "err")
                else:
                    attach_info = (f" (添付 {n_attach}件)"
                                   if n_attach > 0 else " (添付なし)")
                    log_color = "ok" if n_attach > 0 else "warn"
                    self._log(
                        f"  ✔ 自動メール送信完了{attach_info} "
                        f"→ {self.smtp_cfg.to_addrs}", log_color)
                self.status_label.config(
                    text=f"自動実行完了: {datetime.now().strftime('%H:%M')}")
                self._update_sched_label()
            self.root.after(0, done)
        except Exception as e:
            import traceback
            tb = traceback.format_exc()
            err_msg = f"{type(e).__name__}: {e}"
            def report_fail():
                self._log(f"  ✘ 自動メール処理で例外発生: {err_msg}", "err")
                for line in tb.splitlines():
                    if line.strip():
                        self._log(f"    {line}", "dim")
                self.status_label.config(
                    text=f"自動メール処理エラー: {datetime.now().strftime('%H:%M')}",
                    fg=FG_RED)
            self.root.after(0, report_fail)

    # ============================================================
    # 保存フォルダの v2 構造マイグレーション
    # ============================================================
    def _migrate_to_group_folders_v2(self):
        """
        旧構造 <base>/<device>/  →  新構造 <base>/<group>/<device>/
        対象:
          - CONFIGS_DIR (configバックアップ)
          - LOGS_DIR / 'log'   (システムログ)
          - LOGS_DIR / 'tech'  (詳細ログ)
          - LOGS_DIR / 'info'  (診断情報)

        実装方針:
          - マーカーファイル '.migration_v2_done' が既にあればスキップ (冪等)
          - 各機器の「期待される v1 フォルダ名」を逆引きマップで特定
          - マッチした旧フォルダを新パスに移動 (shutil.move)
          - グループ不明の機器のフォルダは '(未分類)' に移動
          - 既に新パスが存在する場合、中の .txt ファイルのみ移動し旧フォルダは削除
        """
        if not self.devices:
            # 初回起動などで機器が0件なら何もしない (次回に任せる)
            return

        # (機器フォルダ名 → group) の逆引きマップを作成
        # configs と device_logs で _safe_name ルールが微妙に異なるので両方試す
        dev_to_group = {}
        for d in self.devices:
            grp = getattr(d, "group", "") or ""
            proto = getattr(d, "protocol", "telnet") or "telnet"
            # ConfigBackupManager 側
            cb_folder = ConfigBackupManager._safe_folder_name(
                d.name, d.host, proto)
            dev_to_group[cb_folder] = grp
            # DeviceLogManager 側
            dl_folder = DeviceLogManager._safe_name(
                f"{d.name}_{d.host}_{proto}")
            dev_to_group[dl_folder] = grp

        # 各ベースディレクトリを順に処理
        targets = [
            ("config", CONFIGS_DIR, ConfigBackupManager._safe_group_name),
            ("log",    LOGS_DIR / "log",  lambda g: DeviceLogManager._safe_name((g or "").strip() or "(未分類)")),
            ("tech",   LOGS_DIR / "tech", lambda g: DeviceLogManager._safe_name((g or "").strip() or "(未分類)")),
            ("info",   LOGS_DIR / "info", lambda g: DeviceLogManager._safe_name((g or "").strip() or "(未分類)")),
        ]

        import shutil
        total_moved = 0
        for label, base_dir, group_normalizer in targets:
            if not base_dir.exists() or not base_dir.is_dir():
                continue

            marker = base_dir / ".migration_v2_done"
            if marker.exists():
                continue  # 既にマイグレ済

            moved_in_this_dir = 0
            for entry in list(base_dir.iterdir()):
                # 既にグループフォルダとして存在するパターンを除外
                # (グループフォルダの中にファイルはなく、サブフォルダ=機器が入っている)
                if not entry.is_dir():
                    continue
                if entry.name.startswith("."):
                    continue  # 隠しファイル/マーカー

                # ▼判定: これはv1の「機器フォルダ」なのか、v2の「グループフォルダ」なのか
                # v1 = 直下に .txt が入っている
                # v2 = 直下にサブフォルダが入っている
                has_txt = any(
                    p.is_file() and p.suffix == ".txt"
                    for p in entry.iterdir())
                if not has_txt:
                    # v2 のグループフォルダの可能性 → 触らない
                    continue

                # v1 機器フォルダ候補として判定
                dev_folder_name = entry.name
                group = dev_to_group.get(dev_folder_name, None)
                if group is None:
                    # 機器が見つからない(削除済みなど) → '(未分類)'扱い
                    group = ""
                safe_group = group_normalizer(group)
                target_group_dir = base_dir / safe_group
                target_dev_dir = target_group_dir / dev_folder_name

                try:
                    target_group_dir.mkdir(parents=True, exist_ok=True)

                    if not target_dev_dir.exists():
                        # 丸ごとフォルダ移動
                        shutil.move(str(entry), str(target_dev_dir))
                    else:
                        # 宛先が既に存在 → 中のtxtだけ個別移動
                        for f in list(entry.iterdir()):
                            if not f.is_file():
                                continue
                            dst = target_dev_dir / f.name
                            if dst.exists():
                                # 重複はスキップ (既存を優先)
                                try:
                                    f.unlink()
                                except Exception:
                                    pass
                            else:
                                try:
                                    shutil.move(str(f), str(dst))
                                except Exception:
                                    pass
                        # 空になった旧フォルダを削除
                        try:
                            entry.rmdir()
                        except OSError:
                            pass
                    moved_in_this_dir += 1
                except Exception as e:
                    print(f"  マイグレ警告 [{label}] {dev_folder_name}: {e}")

            # マーカーを設置 (冪等性確保)
            try:
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_text(
                    f"migrated at {datetime.now().isoformat()}\n"
                    f"moved={moved_in_this_dir} folders\n",
                    encoding="utf-8")
            except Exception:
                pass
            total_moved += moved_in_this_dir

        if total_moved > 0:
            print(f"フォルダ構造を v2 (グループ/機器) に移行しました: "
                  f"{total_moved} フォルダ")

    # ============================================================
    # 設定の保存/読込
    # ============================================================
    def _save_config(self):
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        # 機器パスワードを暗号化してシリアライズ
        devices_data = []
        for d in self.devices:
            dd = asdict(d)
            for f in _ENCRYPT_DEVICE_FIELDS:
                if dd.get(f):
                    dd[f] = _PassCrypt.encrypt(dd[f])
            devices_data.append(dd)
        # SMTPパスワードを暗号化
        smtp_data = asdict(self.smtp_cfg)
        for f in _ENCRYPT_SMTP_FIELDS:
            if smtp_data.get(f):
                smtp_data[f] = _PassCrypt.encrypt(smtp_data[f])
        data = {
            "devices": devices_data,
            "smtp": smtp_data,
            "schedule": asdict(self.schedule_cfg),
            "general": asdict(self.general_cfg),
            "collapsed_groups": sorted(self._collapsed_groups),
        }
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def _load_config(self):
        if not CONFIG_FILE.exists():
            return
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            # 後方互換: vendor / protocol フィールドがない旧データを吸収
            devices = []
            migrated = False
            # ベンダー別: 旧デフォルトコマンド → 新デフォルトコマンドへの自動マイグレーション
            LEGACY_COMMAND_MIGRATION = {
                "fortigate": {
                    "diagnose hardware deviceinfo nic": VENDORS["fortigate"]["command"],
                },
                "extreme": {
                    "show ports statistics": VENDORS["extreme"]["command"],
                },
                "hp_aruba": {
                    "show interfaces counters errors": VENDORS["hp_aruba"]["command"],
                },
            }
            for d in data.get("devices", []):
                if "vendor" not in d:
                    d["vendor"] = "allied_telesis"
                elif d["vendor"] not in VENDORS:
                    d["vendor"] = "allied_telesis"
                if "protocol" not in d:
                    d["protocol"] = "telnet"
                elif d["protocol"] not in ("telnet", "ssh"):
                    d["protocol"] = "telnet"
                if "group" not in d:
                    d["group"] = ""
                # ベンダー別の旧デフォルトコマンドを新デフォルトに自動更新
                vendor_id = d["vendor"]
                if vendor_id in LEGACY_COMMAND_MIGRATION:
                    cur = (d.get("command") or "").strip()
                    cur_norm = cur.replace("\\n", "\n").strip()
                    migration_map = LEGACY_COMMAND_MIGRATION[vendor_id]
                    if cur_norm in migration_map:
                        d["command"] = migration_map[cur_norm]
                        migrated = True
                # パスワードを復号（enc: プレフィックス付きなら復号、平文なら無変換）
                for f in _ENCRYPT_DEVICE_FIELDS:
                    if d.get(f):
                        d[f] = _PassCrypt.decrypt(d[f])
                devices.append(DeviceConfig(**d))
            self.devices = devices
            smtp_data = data.get("smtp", {})
            if smtp_data:
                # SMTPパスワードを復号
                for f in _ENCRYPT_SMTP_FIELDS:
                    if smtp_data.get(f):
                        smtp_data[f] = _PassCrypt.decrypt(smtp_data[f])
                smtp_data.setdefault("subject_template", "ポートカウンターレポート {datetime}")
                smtp_data.setdefault("subject_auto_template", "【自動】ポートカウンターレポート {datetime}")
                try:
                    self.smtp_cfg = SmtpConfig(**smtp_data)
                except Exception:
                    self.smtp_cfg = SmtpConfig()
            sched_data = data.get("schedule", {})
            if sched_data:
                self.schedule_cfg = ScheduleConfig(**sched_data)
                # v34以前の旧 "multi" モードを fixed にマイグレーション
                # (times 文字列の最初の時刻を hour/minute に転写)
                if self.schedule_cfg.mode == "multi":
                    first_time = (self.schedule_cfg.times or "").split(",")[0].strip()
                    try:
                        hh, mm = first_time.split(":")
                        self.schedule_cfg.hour = int(hh)
                        self.schedule_cfg.minute = int(mm)
                    except (ValueError, AttributeError):
                        pass
                    self.schedule_cfg.mode = "fixed"
                    migrated = True
            gen_data = data.get("general", {})
            if gen_data:
                try:
                    self.general_cfg = GeneralConfig(**gen_data)
                except Exception:
                    self.general_cfg = GeneralConfig()
            # 並列数のバリデーション
            if self.general_cfg.parallel_workers < 1:
                self.general_cfg.parallel_workers = 1
            elif self.general_cfg.parallel_workers > 20:
                self.general_cfg.parallel_workers = 20
            # 折りたたみグループの復元
            collapsed = data.get("collapsed_groups", [])
            if isinstance(collapsed, list):
                self._collapsed_groups = set(collapsed)
            # マイグレーションが行われた場合、保存
            if migrated:
                try:
                    self._save_config()
                except Exception:
                    pass
        except Exception as e:
            print(f"設定読み込みエラー: {e}")

    def _save_log(self):
        """結果ログをファイルに保存"""
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            now = datetime.now().strftime("%Y%m%d_%H%M%S")
            path = LOG_DIR / f"counter_{now}.txt"
            report = ReportGenerator.generate_text(self.results)
            with open(path, "w", encoding="utf-8") as f:
                f.write(report)
        except Exception:
            pass

    def _save_layout(self):
        """ウィンドウサイズ・位置・ペイン幅を保存"""
        try:
            layout = {}
            # ウィンドウが最大化されているか
            is_zoomed = self.root.state() == "zoomed"
            layout["zoomed"] = is_zoomed
            if not is_zoomed:
                layout["geometry"] = self.root.geometry()
            # ペインの仕切り位置
            try:
                sash_x = self.paned.sash_coord(0)[0]
                layout["sash_x"] = sash_x
            except Exception:
                pass

            layout_file = CONFIG_DIR / "layout.json"
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            with open(layout_file, "w", encoding="utf-8") as f:
                json.dump(layout, f)
        except Exception:
            pass

    def _load_layout(self):
        """保存されたウィンドウレイアウトを復元"""
        try:
            layout_file = CONFIG_DIR / "layout.json"
            if not layout_file.exists():
                return
            with open(layout_file, "r", encoding="utf-8") as f:
                layout = json.load(f)

            # ウィンドウサイズ・位置
            if layout.get("zoomed"):
                self._want_zoomed = True
                try:
                    self.root.state("zoomed")
                except Exception:
                    pass
            elif "geometry" in layout:
                self.root.geometry(layout["geometry"])

            # ペイン仕切り位置（少し遅延して適用）
            if "sash_x" in layout:
                sash_x = layout["sash_x"]
                def apply_sash():
                    try:
                        self.paned.sash_place(0, sash_x, 0)
                    except Exception:
                        pass
                self.root.after(100, apply_sash)
        except Exception:
            pass

    def _on_minimize(self, event=None):
        """最小化ボタン押下時: タスクトレイへ格納（pystray 利用可能時のみ）。"""
        # ルートウィンドウ自身の Unmap のみ対象（子ウィジェットの Unmap は無視）
        if event is not None and getattr(event, "widget", None) is not self.root:
            return
        if not getattr(self, "_tray_minimize", False):
            return
        if not (HAS_PYSTRAY and getattr(self, "_tray_icon", None)):
            return
        try:
            if self.root.state() == "iconic":
                # 最小化アニメ完了後にトレイへ（withdraw）
                self.root.after(10, self.root.withdraw)
        except Exception:
            pass

    def _on_close(self):
        """ウィンドウ閉じるボタン: タスクトレイに最小化（pystray 利用可能時のみ）"""
        self._save_config()
        self._save_layout()
        if HAS_PYSTRAY and getattr(self, '_tray_icon', None):
            # トレイに格納
            self.root.withdraw()
        else:
            # pystray が無い場合は通常終了
            self._quit_app()

    def _quit_app(self):
        """アプリを完全終了"""
        self._save_config()
        self._save_layout()
        try:
            if getattr(self, '_tray_icon', None):
                self._tray_icon.stop()
        except Exception:
            pass
        try:
            self.root.destroy()
        except Exception:
            pass

    def _confirm_quit(self):
        """終了確認ダイアログを表示してアプリ終了"""
        msg = "アプリを終了しますか？"
        if self.schedule_cfg.enabled:
            msg += "\n\n※ スケジュール自動実行も停止します。"
        if messagebox.askyesno("終了確認", msg, parent=self.root):
            self._quit_app()

    def _create_tray_icon(self):
        """タスクトレイアイコンを作成して開始"""
        if not HAS_PYSTRAY:
            return
        try:
            # アイコン画像を読み込み
            icon_img = None
            ico_path = _find_app_icon()
            if ico_path:
                try:
                    icon_img = PILImage.open(str(ico_path))
                except Exception:
                    icon_img = None
            if icon_img is None:
                # フォールバック: 単色の正方形
                icon_img = PILImage.new('RGB', (64, 64), color=(0, 212, 255))

            def on_show(icon=None, item=None):
                self.root.after(0, self._show_window)

            def on_collect(icon=None, item=None):
                self.root.after(0, self._run_collect)

            def on_quit(icon=None, item=None):
                self.root.after(0, self._quit_app)

            menu = pystray.Menu(
                pystray.MenuItem("開く", on_show, default=True),
                pystray.MenuItem("▶ カウンター取得", on_collect),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("終了", on_quit),
            )
            self._tray_icon = pystray.Icon(
                "net_counter", icon_img, APP_TITLE, menu=menu)
            # 別スレッドでトレイループを起動（daemon）
            threading.Thread(target=self._tray_icon.run, daemon=True).start()
        except Exception as e:
            print(f"タスクトレイ初期化エラー: {e}")
            self._tray_icon = None

    def _show_window(self):
        """ウィンドウをトレイから復元"""
        try:
            self.root.deiconify()
            self.root.lift()
            self.root.focus_force()
        except Exception:
            pass


# ============================================================
# 機器設定ダイアログ
# ============================================================
class DeviceDialog:
    """機器の追加/編集ダイアログ（ベンダー選択・複数コマンド対応）"""

    def __init__(self, parent, title, device: DeviceConfig = None, callback=None,
                 existing_groups=None, global_source_ip: str = ""):
        self.callback = callback
        self.device = device or DeviceConfig()
        self._existing_groups = existing_groups or []
        self._global_source_ip = global_source_ip or ""

        self.win = tk.Toplevel(parent)
        self.win.title(title)
        self.win.configure(bg=BG_DARK)
        self.win.transient(parent)
        self.win.grab_set()

        lbl_opts = {"font": FONT_MONO, "fg": FG_DIM, "bg": BG_DARK, "anchor": "e"}
        ent_opts = {"font": FONT_MONO, "bg": BG_INPUT, "fg": FG_TEXT,
                    "insertbackground": FG_CYAN, "relief": "flat", "bd": 2}

        # メインフレーム（grid レイアウト）
        frame = tk.Frame(self.win, bg=BG_DARK, padx=16, pady=12)
        frame.pack(fill="both", expand=True)

        fields = [
            ("機器名:", "name", self.device.name),
            ("ホスト (IP):", "host", self.device.host),
            ("ポート:", "port", str(self.device.port)),
            ("ユーザー名:", "username", self.device.username),
            ("パスワード:", "password", self.device.password),
            ("Enable PW:", "enable_password", self.device.enable_password),
            ("設置場所:", "location", getattr(self.device, "location", "")),
            ("使用用途:", "purpose",  getattr(self.device, "purpose",  "")),
        ]

        self.entries = {}
        for row, (label, key, val) in enumerate(fields):
            tk.Label(frame, text=label, **lbl_opts).grid(
                row=row, column=0, sticky="e", padx=(0, 8), pady=6)
            ent = tk.Entry(frame, width=35, **ent_opts)
            if key in ("password", "enable_password"):
                ent.config(show="*")
            ent.grid(row=row, column=1, sticky="ew", pady=6)
            ent.insert(0, val)
            self.entries[key] = ent

        # プロトコル選択 (Telnet / SSH)
        row_proto = len(fields)
        tk.Label(frame, text="接続方式:", **lbl_opts).grid(
            row=row_proto, column=0, sticky="e", padx=(0, 8), pady=6)

        proto_frame = tk.Frame(frame, bg=BG_DARK)
        proto_frame.grid(row=row_proto, column=1, sticky="w", pady=6)

        cur_proto = getattr(self.device, "protocol", "telnet") or "telnet"
        self.protocol_var = tk.StringVar(value=cur_proto)
        proto_radio_opts = {"font": FONT_MONO, "bg": BG_DARK, "activebackground": BG_DARK,
                            "selectcolor": BG_INPUT, "variable": self.protocol_var,
                            "command": self._on_protocol_change}
        tk.Radiobutton(proto_frame, text="Telnet", value="telnet",
                       fg=FG_TEXT, **proto_radio_opts).pack(side="left", padx=(0, 12))
        tk.Radiobutton(proto_frame, text="SSH", value="ssh",
                       fg=FG_GREEN, **proto_radio_opts).pack(side="left")

        if not HAS_PARAMIKO:
            # paramiko 未インストール時は SSH を選択不可にしてヒント表示
            for w in proto_frame.winfo_children():
                if isinstance(w, tk.Radiobutton) and "SSH" in str(w.cget("text")):
                    w.config(state="disabled", fg=FG_DIM)
            tk.Label(proto_frame, text="(pip install paramiko)",
                     font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(8, 0))

        # ベンダー選択ドロップダウン
        row_vendor = row_proto + 1
        tk.Label(frame, text="ベンダー:", **lbl_opts).grid(
            row=row_vendor, column=0, sticky="e", padx=(0, 8), pady=6)

        style = ttk.Style()
        style.configure("Vendor.TCombobox",
                         fieldbackground=BG_INPUT, background=BG_INPUT,
                         foreground=FG_TEXT, selectbackground="#1a3a5a")

        self.vendor_var = tk.StringVar()
        cur_vendor_idx = VENDOR_IDS.index(self.device.vendor) \
            if self.device.vendor in VENDOR_IDS else 0
        self.vendor_var.set(VENDOR_NAMES[cur_vendor_idx])

        self.vendor_combo = ttk.Combobox(
            frame, textvariable=self.vendor_var,
            values=VENDOR_NAMES, state="readonly",
            font=FONT_MONO, width=33, style="Vendor.TCombobox"
        )
        self.vendor_combo.grid(row=row_vendor, column=1, sticky="ew", pady=6)
        self.vendor_combo.bind("<<ComboboxSelected>>", self._on_vendor_change)

        # コマンド入力欄 — 複数行 Text ウィジェット
        row_cmd = row_vendor + 1
        tk.Label(frame, text="コマンド:", **lbl_opts).grid(
            row=row_cmd, column=0, sticky="ne", padx=(0, 8), pady=6)
        self.cmd_text = tk.Text(
            frame, width=35, height=4,
            font=FONT_MONO, bg=BG_INPUT, fg=FG_TEXT,
            insertbackground=FG_CYAN, relief="flat", bd=2,
            wrap="none"
        )
        self.cmd_text.grid(row=row_cmd, column=1, sticky="ew", pady=6)
        # "\\n" 区切りで保存されたコマンドを改行に展開して表示
        display_cmd = self.device.command.replace("\\n", "\n")
        self.cmd_text.insert("1.0", display_cmd)

        # ヒントラベル
        row_hint = row_cmd + 1
        tk.Label(frame, text="※ 1行に1コマンド（複数IF取得時に行追加）",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, anchor="w"
        ).grid(row=row_hint, column=1, sticky="w", pady=(0, 4))

        # グループ入力（コンボボックス: 既存グループから選択 or 自由入力）
        row_group = row_hint + 1
        tk.Label(frame, text="グループ:", **lbl_opts).grid(
            row=row_group, column=0, sticky="e", padx=(0, 8), pady=6)
        self.group_var = tk.StringVar(value=self.device.group or "")
        group_combo = ttk.Combobox(
            frame, textvariable=self.group_var,
            values=self._existing_groups, state="normal",
            font=FONT_MONO, width=33
        )
        group_combo.grid(row=row_group, column=1, sticky="ew", pady=6)

        tk.Label(frame, text="※ 空欄可。同じ文字列で機器をグルーピングできます",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, anchor="w"
        ).grid(row=row_group + 1, column=1, sticky="w", pady=(0, 4))

        # --- 送信元IP（複数NIC環境用） ---
        row_src = row_group + 2
        tk.Label(frame, text="送信元IP:", **lbl_opts).grid(
            row=row_src, column=0, sticky="e", padx=(0, 8), pady=6)

        src_frame = tk.Frame(frame, bg=BG_DARK)
        src_frame.grid(row=row_src, column=1, sticky="ew", pady=6)

        self.source_ip_var = tk.StringVar(value=getattr(self.device, 'source_ip', '') or '')
        self.source_ip_entry = tk.Entry(
            src_frame, textvariable=self.source_ip_var, width=20,
            font=FONT_MONO, bg=BG_INPUT, fg=FG_TEXT,
            insertbackground=FG_CYAN, relief="flat", bd=2)
        self.source_ip_entry.pack(side="left")

        tk.Button(src_frame, text="🔍 検出", command=self._detect_source_ip,
                  font=FONT_SMALL, bg=BG_INPUT, fg=FG_CYAN,
                  relief="flat", bd=0, padx=8, pady=1, cursor="hand2"
        ).pack(side="left", padx=(6, 0))

        # ヒント表示
        hint_text = f"※ 空欄=全般設定({self._global_source_ip or '未設定'})を使用"
        tk.Label(frame, text=hint_text,
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, anchor="w"
        ).grid(row=row_src + 1, column=1, sticky="w", pady=(0, 4))

        frame.columnconfigure(1, weight=1)

        # 有効/無効チェック
        row_next = row_src + 2
        self.enabled_var = tk.BooleanVar(value=self.device.enabled)
        tk.Checkbutton(
            frame, text="有効", variable=self.enabled_var,
            font=FONT_MONO, fg=FG_GREEN, bg=BG_DARK,
            selectcolor=BG_INPUT, activebackground=BG_DARK
        ).grid(row=row_next, column=1, sticky="w", pady=(8, 4))

        # ボタンフレーム
        btn_frame = tk.Frame(self.win, bg=BG_DARK, padx=16)
        btn_frame.pack(fill="x", pady=(4, 12))

        btn_opts = {"font": FONT_MONO, "relief": "flat", "bd": 0,
                    "padx": 16, "pady": 6, "cursor": "hand2"}

        # 左側: 接続テストボタン
        self.btn_test = tk.Button(btn_frame, text="🔌 接続テスト", command=self._test_connection,
                  bg=BG_INPUT, fg=FG_CYAN, activebackground="#1a3a4a",
                  **btn_opts)
        self.btn_test.pack(side="left")

        # 右側: キャンセル・保存
        tk.Button(btn_frame, text="キャンセル", command=self.win.destroy,
                  bg=BG_INPUT, fg=FG_DIM, activebackground="#2a2a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        tk.Button(btn_frame, text="💾 保存", command=self._save,
                  bg=BG_INPUT, fg=FG_GREEN, activebackground="#1a3a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        # フォーカス
        self.entries["name"].focus_set()

        # ウィンドウサイズ確定
        self.win.update_idletasks()
        w = max(520, self.win.winfo_reqwidth())
        h = self.win.winfo_reqheight()
        self.win.geometry(f"{w}x{h}")
        self.win.resizable(False, False)

    def _get_cmd_text(self) -> str:
        """Text ウィジェットからコマンド文字列を取得（\\n 区切りで保存用に変換）"""
        raw = self.cmd_text.get("1.0", "end").strip()
        # 実際の改行 → "\\n" 区切りに変換して1つの文字列として保存
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
        return "\\n".join(lines) if len(lines) > 1 else (lines[0] if lines else "")

    def _set_cmd_text(self, cmd: str):
        """Text ウィジェットにコマンドをセット"""
        self.cmd_text.delete("1.0", "end")
        self.cmd_text.insert("1.0", cmd.replace("\\n", "\n"))

    def _on_protocol_change(self):
        """プロトコル変更時にポート番号を自動切替"""
        proto = self.protocol_var.get()
        current_port = self.entries["port"].get().strip()
        # デフォルトポート同士の切替のみ自動変更
        if proto == "ssh" and current_port == "23":
            self.entries["port"].delete(0, "end")
            self.entries["port"].insert(0, "22")
        elif proto == "telnet" and current_port == "22":
            self.entries["port"].delete(0, "end")
            self.entries["port"].insert(0, "23")

    def _on_vendor_change(self, event=None):
        """ベンダー変更時にデフォルトコマンドを更新"""
        vendor_name = self.vendor_var.get()
        idx = VENDOR_NAMES.index(vendor_name) if vendor_name in VENDOR_NAMES else 0
        vendor_id = VENDOR_IDS[idx]
        default_cmd = VENDORS[vendor_id]["command"]
        current_cmd = self._get_cmd_text()

        # 比較時は改行とバックスラッシュn（"\\n"）の表記差を揃える
        def _normalize(s: str) -> str:
            if not s:
                return ""
            return s.replace("\\n", "\n").strip()

        current_norm = _normalize(current_cmd)

        # 現在のコマンドが「どれかのベンダーのデフォルト」または空ならデフォルト扱い
        is_default = (not current_norm) or any(
            _normalize(VENDORS[v]["command"]) == current_norm for v in VENDORS
        )
        # ベンダー別の旧バージョンのデフォルト値も「デフォルト扱い」として自動更新対象に
        # (ベンダー変更先が vendor_id の場合のみ適用)
        LEGACY_DEFAULTS_BY_VENDOR = {
            "fortigate": {
                "diagnose hardware deviceinfo nic",  # v1.3.0 以前
            },
            "extreme": {
                "show ports statistics",  # no-refresh なし
            },
            "hp_aruba": {
                "show interfaces counters errors",  # Cisco 風の誤デフォルト
            },
        }
        legacy_for_current = LEGACY_DEFAULTS_BY_VENDOR.get(vendor_id, set())
        if not is_default and current_norm in legacy_for_current:
            is_default = True

        if is_default:
            # デフォルト扱い → そのまま置換
            self._set_cmd_text(default_cmd)
        else:
            # カスタムコマンド → 確認ダイアログ
            new_vendor_name = VENDORS[vendor_id]["name"]
            answer = messagebox.askyesno(
                "カスタムコマンドの扱い",
                f"現在のコマンド欄にはカスタムコマンドが入力されています。\n\n"
                f"【現在のコマンド】\n{current_norm}\n\n"
                f"【{new_vendor_name} のデフォルト】\n{default_cmd}\n\n"
                f"{new_vendor_name} のデフォルトコマンドに置き換えますか？\n\n"
                f"「はい」: デフォルトに置換\n"
                f"「いいえ」: 現在のカスタムコマンドを保持",
                parent=self.win,
            )
            if answer:
                self._set_cmd_text(default_cmd)

    def _get_vendor_id(self) -> str:
        """ドロップダウンの表示名からベンダーIDを返す"""
        vendor_name = self.vendor_var.get()
        idx = VENDOR_NAMES.index(vendor_name) if vendor_name in VENDOR_NAMES else 0
        return VENDOR_IDS[idx]

    def _test_connection(self):
        """現在の入力値で接続テストを実施（ログインまで）"""
        host = self.entries["host"].get().strip()
        if not host:
            messagebox.showwarning("入力エラー", "ホストを入力してください", parent=self.win)
            return

        proto = self.protocol_var.get()
        try:
            port = int(self.entries["port"].get().strip())
        except ValueError:
            port = 22 if proto == "ssh" else 23

        username = self.entries["username"].get().strip()
        password = self.entries["password"].get()

        # 送信元IP解決（ダイアログ上の値 → 全般設定）
        dev_src = self.source_ip_var.get().strip()
        if dev_src and not _validate_source_ip(dev_src):
            messagebox.showwarning("入力エラー",
                f"送信元IPの形式が不正です: {dev_src}",
                parent=self.win)
            return
        effective_src = _resolve_source_ip(dev_src, self._global_source_ip)

        # ボタン無効化
        self.btn_test.config(state="disabled", text="⏳ テスト中...")

        def worker():
            t_start = time.time()
            tn = None
            err_msg = None
            try:
                if proto == "ssh":
                    tn = SimpleSSH(host, port, timeout=TELNET_TIMEOUT,
                                    username=username, password=password,
                                    source_ip=effective_src)
                    time.sleep(0.5)
                    tn.read_all_available(wait=0.5)
                    tn.write(b"\r\n")
                    idx, _ = tn.read_until([b">", b"#", b"$"], timeout=READ_TIMEOUT)
                    if idx < 0:
                        err_msg = "プロンプトが取得できませんでした"
                else:
                    tn = SimpleTelnet(host, port, timeout=TELNET_TIMEOUT,
                                      source_ip=effective_src)
                    idx, _ = tn.read_until(
                        [b"login:", b"Login:", b"Username:", b"username:", b">", b"#"],
                        timeout=READ_TIMEOUT)
                    if idx in (0, 1, 2, 3):
                        tn.write(username.encode("ascii") + b"\r\n")
                        time.sleep(0.3)
                        idx2, _ = tn.read_until(
                            [b"Password:", b"password:"], timeout=READ_TIMEOUT)
                        if idx2 >= 0:
                            tn.write(password.encode("ascii") + b"\r\n")
                            time.sleep(0.7)
                    idx3, text3 = tn.read_until([b">", b"#"], timeout=READ_TIMEOUT)
                    if idx3 < 0:
                        err_msg = "プロンプトが取得できませんでした（認証失敗の可能性）"
            except Exception as e:
                err_msg = str(e)
            finally:
                if tn:
                    try:
                        tn.write(b"exit\r\n")
                        time.sleep(0.2)
                        tn.close()
                    except Exception:
                        pass

            elapsed = time.time() - t_start
            # UIスレッドで結果表示
            def show_result():
                self.btn_test.config(state="normal", text="🔌 接続テスト")
                proto_label = "SSH" if proto == "ssh" else "Telnet"
                src_info = f"\n送信元IP: {effective_src}" if effective_src else ""
                if err_msg:
                    messagebox.showerror(
                        "接続失敗",
                        f"{host}:{port} への{proto_label}接続に失敗しました{src_info}\n\n"
                        f"所要時間: {elapsed:.1f}秒\n"
                        f"エラー: {err_msg}",
                        parent=self.win)
                else:
                    messagebox.showinfo(
                        "接続成功",
                        f"{host}:{port} への{proto_label}接続に成功しました ✔{src_info}\n\n"
                        f"所要時間: {elapsed:.1f}秒\n"
                        f"認証OK・プロンプト取得OK",
                        parent=self.win)
            self.win.after(0, show_result)

        threading.Thread(target=worker, daemon=True).start()

    def _detect_source_ip(self):
        """自機のローカルIPを検出してポップアップメニューで選択"""
        ips = _get_local_ipv4_addresses()
        if not ips:
            messagebox.showinfo("検出結果",
                "ローカルIPアドレスを自動検出できませんでした。\n"
                "手動でIPアドレスを入力してください。",
                parent=self.win)
            return

        # ポップアップメニューで選択肢を提示
        menu = tk.Menu(self.win, tearoff=0, bg=BG_INPUT, fg=FG_TEXT,
                       activebackground="#1a3a5a")
        menu.add_command(label="(空欄 — 全般設定を使用)",
                         command=lambda: self.source_ip_var.set(""))
        menu.add_separator()
        for ip in ips:
            menu.add_command(label=ip, command=lambda v=ip: self.source_ip_var.set(v))
        # ボタン下に表示
        x = self.source_ip_entry.winfo_rootx()
        y = self.source_ip_entry.winfo_rooty() + self.source_ip_entry.winfo_height()
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()

    def _save(self):
        name = self.entries["name"].get().strip()
        host = self.entries["host"].get().strip()
        if not name or not host:
            messagebox.showwarning("入力エラー", "機器名とホストは必須です", parent=self.win)
            return

        proto = self.protocol_var.get()
        try:
            port = int(self.entries["port"].get().strip())
        except ValueError:
            port = 22 if proto == "ssh" else 23

        # 送信元IPバリデーション
        src_ip = self.source_ip_var.get().strip()
        if src_ip and not _validate_source_ip(src_ip):
            messagebox.showwarning("入力エラー",
                f"送信元IPの形式が不正です: {src_ip}\n"
                "IPv4 または IPv6 形式で入力してください（空欄可）",
                parent=self.win)
            return

        vendor_id = self._get_vendor_id()
        default_cmd = VENDORS.get(vendor_id, {}).get("command", "show platform port counters")
        cmd = self._get_cmd_text() or default_cmd

        dev = DeviceConfig(
            name=name,
            host=host,
            port=port,
            protocol=proto,
            username=self.entries["username"].get().strip(),
            password=self.entries["password"].get(),
            enable_password=self.entries["enable_password"].get(),
            vendor=vendor_id,
            command=cmd,
            enabled=self.enabled_var.get(),
            group=self.group_var.get().strip(),
            source_ip=src_ip,
            location=self.entries["location"].get().strip() if "location" in self.entries else "",
            purpose=self.entries["purpose"].get().strip()   if "purpose"  in self.entries else "",
        )

        if self.callback:
            self.callback(dev)
        self.win.destroy()


# ============================================================
# SMTP設定ダイアログ
# ============================================================
class SmtpDialog:
    """メール送信設定ダイアログ"""

    PRESETS = {
        "gmail": {"server": "smtp.gmail.com", "port": 587, "use_tls": True},
        "internal": {"server": "", "port": 25, "use_tls": False},
    }

    def __init__(self, parent, smtp_cfg: SmtpConfig, callback=None):
        self.callback = callback
        self.cfg = smtp_cfg

        self.win = tk.Toplevel(parent)
        self.win.title("メール設定")
        self.win.configure(bg=BG_DARK)
        self.win.transient(parent)
        self.win.grab_set()

        lbl_opts = {"font": FONT_MONO, "fg": FG_DIM, "bg": BG_DARK, "anchor": "e"}
        ent_opts = {"font": FONT_MONO, "bg": BG_INPUT, "fg": FG_TEXT,
                    "insertbackground": FG_CYAN, "relief": "flat", "bd": 2}

        # メインフレーム（grid レイアウト）
        frame = tk.Frame(self.win, bg=BG_DARK, padx=16, pady=12)
        frame.pack(fill="both", expand=True)

        # プリセット選択（row 0）
        tk.Label(frame, text="プリセット:", **lbl_opts).grid(
            row=0, column=0, sticky="e", padx=(0, 8), pady=6)
        self.preset_var = tk.StringVar(value=self.cfg.preset)

        preset_frame = tk.Frame(frame, bg=BG_DARK)
        preset_frame.grid(row=0, column=1, sticky="w", pady=6)

        for txt, val in [("Gmail", "gmail"), ("社内SMTP", "internal")]:
            tk.Radiobutton(
                preset_frame, text=txt, variable=self.preset_var, value=val,
                font=FONT_MONO, fg=FG_CYAN, bg=BG_DARK,
                selectcolor=BG_INPUT, activebackground=BG_DARK,
                command=self._apply_preset
            ).pack(side="left", padx=(0, 16))

        # フィールド（row 1〜7）
        fields = [
            ("SMTPサーバー:", "server", self.cfg.server),
            ("ポート:", "port", str(self.cfg.port)),
            ("ユーザー名:", "username", self.cfg.username),
            ("パスワード:", "password", self.cfg.password),
            ("差出人:", "from_addr", self.cfg.from_addr),
            ("宛先 (,区切り):", "to_addrs", self.cfg.to_addrs),
            ("件名接頭辞:", "subject_prefix", self.cfg.subject_prefix),
            ("件名 (手動):", "subject_template",
             getattr(self.cfg, "subject_template", "ポートカウンターレポート {datetime}")),
            ("件名 (自動):", "subject_auto_template",
             getattr(self.cfg, "subject_auto_template", "【自動】ポートカウンターレポート {datetime}")),
        ]

        self.entries = {}
        for i, (label, key, val) in enumerate(fields):
            r = i + 1
            tk.Label(frame, text=label, **lbl_opts).grid(
                row=r, column=0, sticky="e", padx=(0, 8), pady=6)
            ent = tk.Entry(frame, width=35, **ent_opts)
            if key == "password":
                ent.config(show="*")
            ent.grid(row=r, column=1, sticky="ew", pady=6)
            ent.insert(0, val)
            self.entries[key] = ent

        frame.columnconfigure(1, weight=1)

        # TLSチェック（row 8）
        row_tls = len(fields) + 1
        self.tls_var = tk.BooleanVar(value=self.cfg.use_tls)
        tk.Checkbutton(
            frame, text="STARTTLS を使用", variable=self.tls_var,
            font=FONT_MONO, fg=FG_TEXT, bg=BG_DARK,
            selectcolor=BG_INPUT, activebackground=BG_DARK
        ).grid(row=row_tls, column=1, sticky="w", pady=(8, 4))

        # レポート形式（row 9）
        row_fmt = row_tls + 1
        tk.Label(frame, text="添付形式:", **lbl_opts).grid(
            row=row_fmt, column=0, sticky="e", padx=(0, 8), pady=6)
        fmt_frame = tk.Frame(frame, bg=BG_DARK)
        fmt_frame.grid(row=row_fmt, column=1, sticky="w", pady=6)
        self.fmt_var = tk.StringVar(value=self.cfg.report_format)
        for txt, val in [("PDF", "pdf"), ("Excel", "xlsx")]:
            tk.Radiobutton(
                fmt_frame, text=txt, variable=self.fmt_var, value=val,
                font=FONT_MONO, fg=FG_CYAN, bg=BG_DARK,
                selectcolor=BG_INPUT, activebackground=BG_DARK
            ).pack(side="left", padx=(0, 16))

        # Gmailヒント（row 10）
        tk.Label(
            frame,
            text="※ 件名のプレースホルダー: {datetime} {date} {time} {year} {month} {day}",
            font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, anchor="w", justify="left"
        ).grid(row=row_fmt + 1, column=0, columnspan=2, sticky="w", pady=(4, 0))

        tk.Label(
            frame,
            text="※ Gmailはアプリパスワードが必要です\n"
                 "  Googleアカウント → セキュリティ → アプリパスワード",
            font=FONT_SMALL, fg=FG_YELLOW, bg=BG_DARK, anchor="w", justify="left"
        ).grid(row=row_fmt + 2, column=0, columnspan=2, sticky="w", pady=(2, 4))

        # ボタンフレーム
        btn_frame = tk.Frame(self.win, bg=BG_DARK, padx=16)
        btn_frame.pack(fill="x", pady=(4, 12))

        btn_opts = {"font": FONT_MONO, "relief": "flat", "bd": 0,
                    "padx": 16, "pady": 6, "cursor": "hand2"}

        tk.Button(btn_frame, text="テスト送信", command=self._test_send,
                  bg=BG_INPUT, fg=FG_YELLOW, activebackground="#3a3a1a",
                  **btn_opts).pack(side="left")

        tk.Button(btn_frame, text="キャンセル", command=self.win.destroy,
                  bg=BG_INPUT, fg=FG_DIM, activebackground="#2a2a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        tk.Button(btn_frame, text="💾 保存", command=self._save,
                  bg=BG_INPUT, fg=FG_GREEN, activebackground="#1a3a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        # ウィンドウサイズ確定
        self.win.update_idletasks()
        w = max(520, self.win.winfo_reqwidth())
        h = self.win.winfo_reqheight()
        self.win.geometry(f"{w}x{h}")
        self.win.resizable(False, False)

    def _apply_preset(self):
        preset = self.preset_var.get()
        p = self.PRESETS.get(preset, {})
        if "server" in p and p["server"]:
            self.entries["server"].delete(0, "end")
            self.entries["server"].insert(0, p["server"])
        if "port" in p:
            self.entries["port"].delete(0, "end")
            self.entries["port"].insert(0, str(p["port"]))
        self.tls_var.set(p.get("use_tls", True))

    def _build_cfg(self) -> SmtpConfig:
        try:
            port = int(self.entries["port"].get().strip())
        except ValueError:
            port = 587
        return SmtpConfig(
            preset=self.preset_var.get(),
            server=self.entries["server"].get().strip(),
            port=port,
            use_tls=self.tls_var.get(),
            username=self.entries["username"].get().strip(),
            password=self.entries["password"].get(),
            from_addr=self.entries["from_addr"].get().strip(),
            to_addrs=self.entries["to_addrs"].get().strip(),
            subject_prefix=self.entries["subject_prefix"].get().strip(),
            subject_template=self.entries["subject_template"].get().strip()
                             or "ポートカウンターレポート {datetime}",
            subject_auto_template=self.entries["subject_auto_template"].get().strip()
                                  or "【自動】ポートカウンターレポート {datetime}",
            report_format=self.fmt_var.get(),
        )

    def _test_send(self):
        cfg = self._build_cfg()
        if not cfg.to_addrs:
            messagebox.showwarning("入力エラー", "宛先を入力してください", parent=self.win)
            return

        err = MailSender.send(cfg, "テスト送信",
                              f"{APP_TITLE} からのテストメールです。\n\n"
                              f"日時: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
                              f"サーバー: {cfg.server}:{cfg.port}\n"
                              f"TLS: {cfg.use_tls}")
        if err:
            messagebox.showerror("テスト失敗", f"送信エラー:\n{err}", parent=self.win)
        else:
            messagebox.showinfo("テスト成功", "テストメールを送信しました", parent=self.win)

    def _save(self):
        cfg = self._build_cfg()
        if not cfg.server:
            messagebox.showwarning("入力エラー", "SMTPサーバーを入力してください", parent=self.win)
            return
        if self.callback:
            self.callback(cfg)
        self.win.destroy()


# ============================================================
# カレンダーピッカー (純Tkinter自作・1ヶ月表示・複数日選択)
# ============================================================
# ============================================================
# カレンダー日付＋時刻のシリアライズ (YYYY-MM-DD@HH:MM,... 形式)
# ============================================================
def _parse_calendar_entries(s: str, default_h: int = 9,
                             default_m: int = 0) -> list:
    """
    "2026-04-20@09:00,2026-04-23@10:30" → [(date, hour, min), ...]
    旧形式 "2026-04-20,2026-04-23" も受理（default_h:default_m を適用）
    """
    result = []
    for raw in (s or "").split(","):
        item = raw.strip()
        if not item:
            continue
        if "@" in item:
            d, t = item.split("@", 1)
            d = d.strip()
            try:
                hh, mm = t.strip().split(":")
                result.append((d, int(hh), int(mm)))
            except (ValueError, AttributeError):
                result.append((d, default_h, default_m))
        else:
            # v32以前の旧形式
            result.append((item, default_h, default_m))
    return result


def _format_calendar_entries(entries) -> str:
    """
    [(date, hour, min), ...] や {date: (hour, min)} を
    "2026-04-20@09:00,..." 形式に整形。
    """
    if isinstance(entries, dict):
        items = sorted(entries.items())
        parts = [f"{d}@{h:02d}:{m:02d}" for d, (h, m) in items]
    else:
        parts = [f"{d}@{h:02d}:{m:02d}" for d, h, m in sorted(entries)]
    return ",".join(parts)


class CalendarPicker(tk.Frame):
    """1ヶ月表示のカレンダーピッカー。複数日選択対応。日付ごとに時刻を持つ。"""

    DAY_HEADERS = ["日", "月", "火", "水", "木", "金", "土"]

    def __init__(self, parent, initial_entries=None, on_change=None,
                 default_hour_var=None, default_min_var=None, **kwargs):
        """
        initial_entries: [(date_str, hour, minute), ...] または {date_str: (hour, minute)}
        default_hour_var, default_min_var: 新規追加時のデフォルト時刻 StringVar
        """
        super().__init__(parent, bg=BG_DARK, **kwargs)
        self.today = datetime.now().date()
        self.current_year = self.today.year
        self.current_month = self.today.month
        # 選択日: {YYYY-MM-DD: (hour, minute)} の dict
        self.selected = {}
        if initial_entries:
            if isinstance(initial_entries, dict):
                self.selected = dict(initial_entries)
            else:
                for item in initial_entries:
                    if isinstance(item, tuple) and len(item) == 3:
                        d, h, m = item
                        self.selected[d] = (int(h), int(m))
        self.on_change = on_change
        self.default_hour_var = default_hour_var
        self.default_min_var = default_min_var
        self._enabled = True
        self._build_ui()
        self._render()
        self._render_list()

    def set_enabled(self, enabled: bool):
        """ピッカー全体の有効/無効を切替"""
        self._enabled = bool(enabled)
        self._render()
        self._render_list()

    def _build_ui(self):
        # ヘッダー: ◀ YYYY年M月 / YYYY年M月 ▶ [今月]  選択:N日
        header = tk.Frame(self, bg=BG_DARK)
        header.pack(fill="x", pady=(0, 4))

        btn_opts = {"font": FONT_MONO, "bg": BG_INPUT, "fg": FG_CYAN,
                    "activebackground": "#1a3a5a", "relief": "flat", "bd": 0,
                    "padx": 8, "pady": 2, "cursor": "hand2"}
        self.btn_prev = tk.Button(header, text="◀", command=self._prev_month,
                                   **btn_opts)
        self.btn_prev.pack(side="left")

        self.month_label = tk.Label(header, text="",
                                    font=("Courier New", 11, "bold"),
                                    fg=FG_CYAN, bg=BG_DARK, width=30)
        self.month_label.pack(side="left", padx=4)

        self.btn_next = tk.Button(header, text="▶", command=self._next_month,
                                   **btn_opts)
        self.btn_next.pack(side="left")

        self.btn_today = tk.Button(header, text="今月",
                                    command=self._jump_today,
                                    font=FONT_SMALL, bg=BG_INPUT, fg=FG_DIM,
                                    relief="flat", bd=0,
                                    padx=6, pady=1, cursor="hand2")
        self.btn_today.pack(side="left", padx=(6, 0))

        self.count_label = tk.Label(header, text="",
                                    font=FONT_SMALL, fg=FG_YELLOW, bg=BG_DARK)
        self.count_label.pack(side="right")

        # 非アクティブ時のバナー
        self.inactive_banner = tk.Label(
            self, text="⚠ このカレンダーは「カレンダー指定」モード選択時のみ操作可能です",
            font=("Courier New", 9, "bold"),
            fg="#FFA000", bg="#2a1a10",
            padx=8, pady=4, anchor="w")

        # 日付グリッド: 2ヶ月横並び
        calendars_frame = tk.Frame(self, bg=BG_DARK)
        calendars_frame.pack(pady=2)

        self.grid_frame = tk.Frame(calendars_frame, bg=BG_DARK, height=180, width=260)
        self.grid_frame.pack(side="left", padx=(0, 12))
        self.grid_frame.pack_propagate(False)
        self.grid_frame.grid_propagate(False)

        self.grid_frame2 = tk.Frame(calendars_frame, bg=BG_DARK, height=180, width=260)
        self.grid_frame2.pack(side="left")
        self.grid_frame2.pack_propagate(False)
        self.grid_frame2.grid_propagate(False)

        # フッター
        footer = tk.Frame(self, bg=BG_DARK)
        footer.pack(fill="x", pady=(4, 0))
        self._footer_btns = []
        for label, cmd in [("選択クリア", self._clear_all),
                            ("今月の平日を追加", self._add_weekdays_this_month),
                            ("今月の月初/月末を追加", self._add_month_endpoints),
                            ("毎月1日を1年分追加", self._add_monthly_first_day),
                            ("全てデフォルト時刻に揃える", self._apply_default_time_all)]:
            b = tk.Button(footer, text=label, command=cmd,
                           font=FONT_SMALL, bg=BG_INPUT, fg=FG_DIM,
                           relief="flat", bd=0, padx=6, pady=1, cursor="hand2")
            b.pack(side="left", padx=(0, 4))
            self._footer_btns.append(b)

        # 選択日リストパネル
        list_label = tk.Label(
            self, text="選択日リスト (日付ごとに時刻を個別設定可):",
            font=FONT_SMALL, fg=FG_CYAN, bg=BG_DARK, anchor="w")
        list_label.pack(fill="x", pady=(8, 2))
        self.list_frame = tk.Frame(self, bg=BG_DARK)
        self.list_frame.pack(fill="x")
        self._row_vars = {}  # date_str -> (hour_var, min_var)

    def _render(self):
        """現在の月と次の月を横並びで描画"""
        import calendar as _cal

        # 次の月を計算
        if self.current_month == 12:
            next_year, next_month = self.current_year + 1, 1
        else:
            next_year, next_month = self.current_year, self.current_month + 1

        self.month_label.config(
            text=f"{self.current_year}年{self.current_month}月  /  "
                 f"{next_year}年{next_month}月")
        self.count_label.config(text=f"選択: {len(self.selected)}日")

        # 非アクティブバナーの表示切替
        if not self._enabled:
            if not self.inactive_banner.winfo_ismapped():
                self.inactive_banner.pack(fill="x", pady=(2, 4),
                                           before=self.grid_frame.master)
        else:
            if self.inactive_banner.winfo_ismapped():
                self.inactive_banner.pack_forget()

        state = "normal" if self._enabled else "disabled"

        # 2ヶ月分描画
        for grid_f, year, month in [
            (self.grid_frame,  self.current_year, self.current_month),
            (self.grid_frame2, next_year,         next_month),
        ]:
            for child in grid_f.winfo_children():
                child.destroy()

            # 曜日ヘッダー
            for i, name in enumerate(self.DAY_HEADERS):
                if i == 0:
                    fg = "#E57373"
                elif i == 6:
                    fg = "#64B5F6"
                else:
                    fg = FG_DIM
                tk.Label(grid_f, text=name, font=FONT_MONO,
                         fg=fg, bg=BG_DARK, width=4, pady=2
                ).grid(row=0, column=i)

            cal = _cal.Calendar(firstweekday=_cal.SUNDAY)
            weeks = cal.monthdayscalendar(year, month)

            for row_idx, week in enumerate(weeks):
                for col_idx, day in enumerate(week):
                    if day == 0:
                        continue
                    date_str = f"{year:04d}-{month:02d}-{day:02d}"
                    is_selected = date_str in self.selected
                    is_today = (year == self.today.year
                                and month == self.today.month
                                and day == self.today.day)
                    try:
                        this_date = datetime(year, month, day).date()
                    except ValueError:
                        continue
                    is_past = this_date < self.today
                    is_holiday = is_jp_holiday(this_date)

                    if not self._enabled:
                        if is_selected:
                            bg, fg, bold = "#2a3a44", "#6a8090", False
                        else:
                            bg, fg, bold = "#181c22", "#3a4048", False
                    elif is_selected:
                        bg, fg, bold = "#00809F", "#FFFFFF", True
                    elif is_past:
                        bg, fg, bold = BG_DARK, FG_DIM, False
                    elif col_idx == 0 or is_holiday:
                        bg, fg, bold = BG_INPUT, "#E57373", False
                    elif col_idx == 6:
                        bg, fg, bold = BG_INPUT, "#64B5F6", False
                    else:
                        bg, fg, bold = BG_INPUT, FG_TEXT, False

                    relief = "solid" if (is_today and self._enabled) else "flat"
                    bd = 2 if (is_today and self._enabled) else 0
                    btn_state = state
                    btn_cursor = "hand2"
                    if is_past and self._enabled:
                        btn_state = "disabled"
                        btn_cursor = "arrow"

                    btn = tk.Button(
                        grid_f, text=str(day),
                        font=("Courier New", 10, "bold" if bold else "normal"),
                        bg=bg, fg=fg,
                        activebackground="#1a3a5a",
                        relief=relief, bd=bd, width=3, pady=1, cursor=btn_cursor,
                        state=btn_state,
                        highlightthickness=1 if is_today else 0,
                        highlightbackground=FG_YELLOW if is_today else BG_DARK,
                        command=lambda d=date_str: self._toggle(d))
                    btn.grid(row=row_idx + 1, column=col_idx, padx=1, pady=1)

        # フッターボタンの状態同期
        for b in self._footer_btns:
            b.config(state=state)
        self.btn_prev.config(state=state)
        self.btn_next.config(state=state)
        self.btn_today.config(state=state)

    def _render_list(self):
        """選択日リスト: 常に3列表示、6行超の場合は内側スクロール"""
        # 既存ウィジェットを破棄
        for child in self.list_frame.winfo_children():
            child.destroy()

        if not self.selected:
            tk.Label(self.list_frame,
                     text="（カレンダーをクリックして日付を追加してください）",
                     font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, anchor="w"
            ).pack(fill="x", padx=4, pady=4)
            return

        state = "readonly" if self._enabled else "disabled"
        row_bg = BG_INPUT
        N_COLS = 3
        ROW_H_APPROX = 30
        MAX_VISIBLE_ROWS = 6
        MAX_VISIBLE_H = MAX_VISIBLE_ROWS * ROW_H_APPROX

        total = len(self.selected)
        n_rows = (total + N_COLS - 1) // N_COLS

        # サマリー行
        summary = tk.Frame(self.list_frame, bg=BG_DARK)
        summary.pack(fill="x", padx=2, pady=(0, 3))
        tk.Label(summary,
                 text=f"選択中 {total} 日 (日付 × 時刻):",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, anchor="w"
        ).pack(side="left", padx=(6, 0))

        # 行が多いかどうかで親コンテナを切替
        need_scroll = n_rows > MAX_VISIBLE_ROWS
        if need_scroll:
            # 内側スクロール用 Canvas + Scrollbar
            container = tk.Frame(self.list_frame, bg=BG_DARK,
                                  height=MAX_VISIBLE_H)
            container.pack(fill="x", padx=2)
            container.pack_propagate(False)

            canvas = tk.Canvas(container, bg=BG_DARK,
                                highlightthickness=0, bd=0)
            vbar = ttk.Scrollbar(container, orient="vertical",
                                  command=canvas.yview)
            canvas.configure(yscrollcommand=vbar.set)
            vbar.pack(side="right", fill="y")
            canvas.pack(side="left", fill="both", expand=True)

            grid_f = tk.Frame(canvas, bg=BG_DARK)
            canvas_win = canvas.create_window((0, 0), window=grid_f,
                                                anchor="nw")

            def _sync_scrollregion(_=None, cv=canvas, gf=grid_f):
                cv.configure(scrollregion=cv.bbox("all"))
            def _sync_width(event, cv=canvas, win=canvas_win):
                cv.itemconfig(win, width=event.width)
            grid_f.bind("<Configure>", _sync_scrollregion)
            canvas.bind("<Configure>", _sync_width)

            # マウスホイール: この canvas の上にカーソルがある時だけ反応
            def _on_wheel(event, cv=canvas):
                cv.yview_scroll(int(-event.delta / 120), "units")
            def _on_wheel_linux_up(event, cv=canvas):
                cv.yview_scroll(-1, "units")
            def _on_wheel_linux_down(event, cv=canvas):
                cv.yview_scroll(1, "units")

            def _bind_wheel(_=None):
                canvas.bind_all("<MouseWheel>", _on_wheel, add="+")
                canvas.bind_all("<Button-4>", _on_wheel_linux_up, add="+")
                canvas.bind_all("<Button-5>", _on_wheel_linux_down, add="+")
            def _unbind_wheel(_=None):
                try:
                    canvas.unbind_all("<MouseWheel>")
                    canvas.unbind_all("<Button-4>")
                    canvas.unbind_all("<Button-5>")
                except Exception:
                    pass
            # 実際はダイアログの外側スクロールと競合するため、
            # enter/leave で bind を切り替える方式を試みる。
            # (動作が不安定な環境ではユーザーがスクロールバーで操作可能)
            canvas.bind("<Enter>", _bind_wheel)
            canvas.bind("<Leave>", _unbind_wheel)
        else:
            grid_f = tk.Frame(self.list_frame, bg=BG_DARK)
            grid_f.pack(fill="x", padx=2)

        # 3列を均等に
        grid_f.columnconfigure(0, weight=1, uniform="cols")
        grid_f.columnconfigure(1, weight=1, uniform="cols")
        grid_f.columnconfigure(2, weight=1, uniform="cols")

        # 今日の日付には現在時刻以降のみ選択可とする下限
        today_iso = self.today.isoformat()
        today_min_time = self._min_time_for_today()

        # ソート済みの日付を列→行の順に配置（左列を先に埋める）
        dates_sorted = sorted(self.selected.keys())
        for i, date_str in enumerate(dates_sorted):
            row_idx = i // N_COLS
            col_idx = i % N_COLS
            h, m = self.selected[date_str]

            # 今日の場合、既存の過去時刻を自動補正
            if date_str == today_iso and today_min_time is not None:
                if (h, m) < today_min_time:
                    h, m = today_min_time
                    self.selected[date_str] = (h, m)

            row = tk.Frame(grid_f, bg=row_bg)
            row.grid(row=row_idx, column=col_idx,
                      sticky="ew", padx=2, pady=1)

            # 過去日はグレー表示
            try:
                d_obj = datetime.strptime(date_str, "%Y-%m-%d").date()
                is_past = d_obj < self.today
            except ValueError:
                is_past = False
            date_fg = FG_DIM if is_past else FG_TEXT

            tk.Label(row, text=date_str, font=FONT_MONO, fg=date_fg, bg=row_bg,
                     anchor="w", width=11).pack(side="left", padx=(6, 0), pady=2)

            # 時刻 Combobox (既存の StringVar を使い回し)
            if date_str not in self._row_vars:
                hv = tk.StringVar(value=f"{h:02d}")
                mv = tk.StringVar(value=f"{m:02d}")
                self._row_vars[date_str] = (hv, mv)
                hv.trace_add("write",
                              lambda *_a, d=date_str: self._on_row_time_change(d))
                mv.trace_add("write",
                              lambda *_a, d=date_str: self._on_row_time_change(d))
            else:
                hv, mv = self._row_vars[date_str]
                if hv.get() != f"{h:02d}":
                    hv.set(f"{h:02d}")
                if mv.get() != f"{m:02d}":
                    mv.set(f"{m:02d}")

            # 今日の行なら時刻下限を渡してドロップダウンを制限
            row_min_time = today_min_time if date_str == today_iso else None
            time_frame, _, _ = _make_time_dropdown(
                row, hv, mv, width=3, min_time=row_min_time)
            time_frame.configure(bg=row_bg)
            time_frame.pack(side="left", padx=(4, 0), pady=2)
            for w in time_frame.winfo_children():
                if isinstance(w, ttk.Combobox):
                    w.config(state=state)

            # × 削除ボタン
            tk.Button(row, text="×",
                       command=lambda d=date_str: self._remove(d),
                       font=("Courier New", 9, "bold"),
                       bg=row_bg, fg="#E57373",
                       activebackground="#3a1a1a", relief="flat", bd=0,
                       padx=6, pady=0, cursor="hand2",
                       state="normal" if self._enabled else "disabled"
            ).pack(side="right", padx=(0, 6))

    def _on_row_time_change(self, date_str):
        """選択リスト内で時刻が変更されたときに self.selected に反映"""
        if date_str not in self._row_vars:
            return
        hv, mv = self._row_vars[date_str]
        try:
            h = int(hv.get())
            m = int(mv.get())
            self.selected[date_str] = (h, m)
            if self.on_change:
                self.on_change()
        except ValueError:
            pass

    def _default_time(self) -> tuple:
        """新規追加時のデフォルト時刻を (hour, minute) で返す"""
        h = 9
        m = 0
        if self.default_hour_var is not None:
            try:
                h = int(self.default_hour_var.get())
            except (ValueError, AttributeError):
                pass
        if self.default_min_var is not None:
            try:
                m = int(self.default_min_var.get())
            except (ValueError, AttributeError):
                pass
        return (h, m)

    def _min_time_for_today(self):
        """今日の日付に使える最小時刻 (hour, minute) を返す。
        今日中に発火可能な時刻がなければ None を返す。"""
        now = datetime.now()
        h, m = now.hour, now.minute + 1  # 1分先のバッファ
        if m >= 60:
            m = 0
            h += 1
        if h >= 24:
            return None
        return (h, m)

    def _toggle(self, date_str: str):
        # 過去日は新規選択を拒否 (既選択の解除は × ボタンから)
        try:
            d_obj = datetime.strptime(date_str, "%Y-%m-%d").date()
            if d_obj < self.today and date_str not in self.selected:
                return
        except ValueError:
            pass
        if date_str in self.selected:
            self.selected.pop(date_str, None)
            self._row_vars.pop(date_str, None)
        else:
            t = self._default_time()
            # 今日の場合は現在時刻以降に補正
            if date_str == self.today.isoformat():
                min_t = self._min_time_for_today()
                if min_t is None:
                    # 日付変わり間近などで今日はもう発火不可 → 追加しない
                    return
                if t < min_t:
                    t = min_t
            self.selected[date_str] = t
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def _remove(self, date_str: str):
        """×ボタンからの削除 (カレンダー画面の色も連動解除)"""
        self.selected.pop(date_str, None)
        self._row_vars.pop(date_str, None)
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def _prev_month(self):
        self.current_month -= 1
        if self.current_month == 0:
            self.current_month = 12
            self.current_year -= 1
        self._render()

    def _next_month(self):
        self.current_month += 1
        if self.current_month == 13:
            self.current_month = 1
            self.current_year += 1
        self._render()

    def _jump_today(self):
        self.current_year = self.today.year
        self.current_month = self.today.month
        self._render()

    def _clear_all(self):
        self.selected.clear()
        self._row_vars.clear()
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def _add_weekdays_this_month(self):
        """表示中の月の平日をすべて選択に追加 (デフォルト時刻で、過去日はスキップ)"""
        import calendar as _cal
        _, last_day = _cal.monthrange(self.current_year, self.current_month)
        t = self._default_time()
        for day in range(1, last_day + 1):
            d = datetime(self.current_year, self.current_month, day).date()
            if d < self.today:
                continue   # 過去日はスキップ
            if d.weekday() < 5:
                self.selected.setdefault(d.isoformat(), t)
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def _add_month_endpoints(self):
        """表示中の月の月初と月末を追加 (デフォルト時刻で、過去日はスキップ)"""
        import calendar as _cal
        _, last_day = _cal.monthrange(self.current_year, self.current_month)
        first = datetime(self.current_year, self.current_month, 1).date()
        last = datetime(self.current_year, self.current_month, last_day).date()
        t = self._default_time()
        if first >= self.today:
            self.selected.setdefault(first.isoformat(), t)
        if last >= self.today:
            self.selected.setdefault(last.isoformat(), t)
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def _add_monthly_first_day(self):
        """今日以降1年分（12ヶ月）の毎月1日を追加（デフォルト時刻）"""
        from datetime import date
        t = self._default_time()
        added = 0
        base = self.today
        for i in range(12):
            month = (base.month + i - 1) % 12 + 1
            year = base.year + (base.month + i - 1) // 12
            d = date(year, month, 1)
            if d >= self.today:
                key = d.isoformat()
                if key not in self.selected:
                    self.selected[key] = t
                    added += 1
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def _apply_default_time_all(self):
        """全ての選択日をデフォルト時刻に揃える"""
        if not self.selected:
            return
        t = self._default_time()
        for d in list(self.selected.keys()):
            self.selected[d] = t
            if d in self._row_vars:
                hv, mv = self._row_vars[d]
                hv.set(f"{t[0]:02d}")
                mv.set(f"{t[1]:02d}")
        self._render()
        self._render_list()
        if self.on_change:
            self.on_change()

    def get_selected(self) -> list:
        """選択日のリスト [(date_str, hour, minute), ...] をソートして返す"""
        return [(d, h, m) for d, (h, m) in sorted(self.selected.items())]


# ============================================================
# 時刻プルダウンヘルパー (HH:MM を Combobox で選択)
# ============================================================
def _make_time_dropdown(parent, hour_var: tk.StringVar, min_var: tk.StringVar,
                         width: int = 4, min_time=None):
    """
    時刻選択用の Combobox ペア (HH:MM) を作る。
    min_time: (min_hour, min_minute) のタプル。指定時、これ以降の時刻のみ選択可能。
              (例: 今日の日付に対して現在時刻+1分を渡すと、過去時刻が選べなくなる)
    戻り値: (frame, hour_combo, min_combo)
    """
    frame = tk.Frame(parent, bg=BG_DARK)

    # スタイル (Comboboxの見た目をダークテーマに合わせる)
    style = ttk.Style()
    try:
        style.configure("Time.TCombobox",
                         fieldbackground=BG_INPUT,
                         background=BG_INPUT,
                         foreground=FG_CYAN,
                         arrowcolor=FG_CYAN,
                         selectbackground="#1a3a5a",
                         selectforeground=FG_CYAN,
                         bordercolor=BG_INPUT,
                         lightcolor=BG_INPUT,
                         darkcolor=BG_INPUT)
        style.map("Time.TCombobox",
                   fieldbackground=[("readonly", BG_INPUT)],
                   foreground=[("readonly", FG_CYAN)],
                   selectbackground=[("readonly", "#1a3a5a")],
                   selectforeground=[("readonly", FG_CYAN)])
    except Exception:
        pass

    # 時刻選択肢
    if min_time is None:
        hour_values = [f"{h:02d}" for h in range(24)]
    else:
        mh = min_time[0]
        hour_values = [f"{h:02d}" for h in range(mh, 24)]

    def _compute_min_values(hour_str):
        if min_time is None:
            return [f"{m:02d}" for m in range(60)]
        mh, mm = min_time
        try:
            h = int(hour_str)
            if h == mh:
                return [f"{m:02d}" for m in range(mm, 60)]
        except (ValueError, TypeError):
            pass
        return [f"{m:02d}" for m in range(60)]

    initial_min_values = _compute_min_values(hour_var.get())

    hour_cb = ttk.Combobox(frame, textvariable=hour_var,
                            values=hour_values, state="readonly",
                            width=width, font=FONT_MONO,
                            style="Time.TCombobox")
    hour_cb.pack(side="left")
    tk.Label(frame, text=":", font=("Courier New", 12, "bold"),
             fg=FG_CYAN, bg=BG_DARK).pack(side="left", padx=1)
    min_cb = ttk.Combobox(frame, textvariable=min_var,
                           values=initial_min_values, state="readonly",
                           width=width, font=FONT_MONO,
                           style="Time.TCombobox")
    min_cb.pack(side="left")

    # min_time 指定時は時の変更で分の選択肢を動的に切替
    if min_time is not None:
        def _on_hour_change(*_a):
            try:
                if not min_cb.winfo_exists():
                    return
                new_vals = _compute_min_values(hour_var.get())
                min_cb['values'] = new_vals
                # 現在の分が範囲外なら先頭に補正
                if min_var.get() not in new_vals and new_vals:
                    min_var.set(new_vals[0])
            except tk.TclError:
                pass
        hour_var.trace_add("write", _on_hour_change)

    return frame, hour_cb, min_cb


# ============================================================
# スクロール可能なフレーム (Canvas + Scrollbar)
# ============================================================
class _ScrollableFrame(tk.Frame):
    """
    縦スクロール可能なフレーム。 .inner に子ウィジェットを追加する。
    マウスホイール・トラックパッドでスクロール可能。
    """
    def __init__(self, parent, **kwargs):
        super().__init__(parent, bg=BG_DARK, **kwargs)
        self.canvas = tk.Canvas(self, bg=BG_DARK,
                                 highlightthickness=0, bd=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical",
                                        command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.scrollbar.set)

        self.scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        # 内部フレーム
        self.inner = tk.Frame(self.canvas, bg=BG_DARK)
        self._inner_window = self.canvas.create_window(
            (0, 0), window=self.inner, anchor="nw")

        self.inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        # マウスホイール (Windows/Mac: <MouseWheel>, Linux: Button-4/5)
        self.canvas.bind("<Enter>", self._bind_wheel)
        self.canvas.bind("<Leave>", self._unbind_wheel)

    def _on_inner_configure(self, event):
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _on_canvas_configure(self, event):
        # 横方向は Canvas の幅に合わせる
        self.canvas.itemconfig(self._inner_window, width=event.width)

    def _bind_wheel(self, _):
        self.canvas.bind_all("<MouseWheel>", self._on_wheel)
        self.canvas.bind_all("<Button-4>", self._on_wheel_linux)
        self.canvas.bind_all("<Button-5>", self._on_wheel_linux)

    def _unbind_wheel(self, _):
        self.canvas.unbind_all("<MouseWheel>")
        self.canvas.unbind_all("<Button-4>")
        self.canvas.unbind_all("<Button-5>")

    def _on_wheel(self, event):
        # Windows: event.delta は 120 単位
        self.canvas.yview_scroll(int(-event.delta / 120), "units")

    def _on_wheel_linux(self, event):
        if event.num == 4:
            self.canvas.yview_scroll(-1, "units")
        elif event.num == 5:
            self.canvas.yview_scroll(1, "units")


class ScheduleDialog:
    """自動取得＆メール送信のスケジュール設定（5モード対応）"""

    DAY_NAMES = ["月", "火", "水", "木", "金", "土", "日"]

    def __init__(self, parent, sched_cfg: ScheduleConfig, callback=None):
        self.callback = callback
        self.cfg = sched_cfg

        self.win = tk.Toplevel(parent)
        self.win.title("スケジュール設定")
        self.win.configure(bg=BG_DARK)
        self.win.transient(parent)
        self.win.grab_set()

        lbl_opts = {"font": FONT_MONO, "fg": FG_DIM, "bg": BG_DARK, "anchor": "e"}

        # ボタンフレーム（先に pack して確実に表示）
        btn_frame = tk.Frame(self.win, bg=BG_DARK, padx=16)
        btn_frame.pack(side="bottom", fill="x", pady=(4, 12))

        btn_opts = {"font": FONT_MONO, "relief": "flat", "bd": 0,
                    "padx": 16, "pady": 6, "cursor": "hand2"}

        tk.Button(btn_frame, text="キャンセル", command=self.win.destroy,
                  bg=BG_INPUT, fg=FG_DIM, activebackground="#2a2a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        tk.Button(btn_frame, text="💾 保存", command=self._save,
                  bg=BG_INPUT, fg=FG_GREEN, activebackground="#1a3a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        # メインフレーム (スクロール可能)
        scroll_wrap = _ScrollableFrame(self.win)
        scroll_wrap.pack(fill="both", expand=True)
        frame = tk.Frame(scroll_wrap.inner, bg=BG_DARK, padx=16, pady=12)
        frame.pack(fill="both", expand=True)

        # 有効/無効
        self.enabled_var = tk.BooleanVar(value=self.cfg.enabled)
        tk.Checkbutton(
            frame, text="スケジュール有効", variable=self.enabled_var,
            font=("Courier New", 11, "bold"), fg=FG_YELLOW, bg=BG_DARK,
            selectcolor=BG_INPUT, activebackground=BG_DARK
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))

        tk.Label(frame,
                 text="指定した曜日に自動でカウンターを取得し\nレポートをメール送信します",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left"
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 12))

        # ── モード選択 (2グループに分離) ──
        mode_label_font = ("Courier New", 11, "bold")

        # グループ1: 曜日ベース (fixed + interval) — 下の「実行曜日」が適用される
        mode_frame = tk.LabelFrame(
            frame, text="  🗓 曜日ベース — 毎週のパターン  ",
            font=mode_label_font,
            fg=FG_CYAN, bg=BG_DARK, bd=2, relief="groove",
            padx=12, pady=10, labelanchor="nw"
        )
        mode_frame.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        self.mode_var = tk.StringVar(value=self.cfg.mode)
        radio_opts = {"font": FONT_MONO, "bg": BG_DARK, "activebackground": BG_DARK,
                      "selectcolor": BG_INPUT, "variable": self.mode_var,
                      "command": self._on_mode_change}

        # --- 固定時刻 ---
        tk.Radiobutton(mode_frame, text="指定時刻 (1日1回)", value="fixed",
                       fg=FG_TEXT, **radio_opts).grid(row=0, column=0, sticky="w")

        self.fixed_frame = tk.Frame(mode_frame, bg=BG_DARK)
        self.fixed_frame.grid(row=0, column=1, sticky="w", padx=(12, 0))

        self.fixed_hour_var = tk.StringVar(value=f"{self.cfg.hour:02d}")
        self.fixed_min_var = tk.StringVar(value=f"{self.cfg.minute:02d}")
        fixed_time_frame, self.hour_ent, self.min_ent = _make_time_dropdown(
            self.fixed_frame, self.fixed_hour_var, self.fixed_min_var)
        fixed_time_frame.pack(side="left")

        # --- インターバル ---
        tk.Radiobutton(mode_frame, text="一定間隔で繰り返し", value="interval",
                       fg=FG_TEXT, **radio_opts).grid(row=1, column=0, sticky="w", pady=(8, 0))

        self.interval_frame = tk.Frame(mode_frame, bg=BG_DARK)
        self.interval_frame.grid(row=1, column=1, sticky="w", padx=(12, 0), pady=(8, 0))

        # 開始〜終了時刻
        time_ent_sm = {"font": FONT_MONO, "bg": BG_INPUT, "fg": FG_CYAN,
                       "insertbackground": FG_CYAN, "relief": "flat", "bd": 2,
                       "width": 6, "justify": "center"}
        self.int_start_var = tk.StringVar(value=getattr(self.cfg, 'interval_start', '08:00'))
        tk.Entry(self.interval_frame, textvariable=self.int_start_var,
                 **time_ent_sm).pack(side="left")
        tk.Label(self.interval_frame, text="〜", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=2)
        self.int_end_var = tk.StringVar(value=getattr(self.cfg, 'interval_end', '18:00'))
        tk.Entry(self.interval_frame, textvariable=self.int_end_var,
                 **time_ent_sm).pack(side="left")

        # 間隔入力
        self.int_row2 = tk.Frame(mode_frame, bg=BG_DARK)
        self.int_row2.grid(row=2, column=1, sticky="w", padx=(12, 0), pady=(4, 0))
        tk.Label(self.int_row2, text="間隔:", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left")
        self.interval_var = tk.StringVar(value=str(self.cfg.interval_minutes))
        int_ent = tk.Entry(self.int_row2, textvariable=self.interval_var,
                           width=5, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                           insertbackground=FG_CYAN, relief="flat", bd=2, justify="center")
        int_ent.pack(side="left", padx=(4, 0))
        tk.Label(self.int_row2, text="分", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(2, 0))

        # インターバルプリセット
        int_preset_frame = tk.Frame(mode_frame, bg=BG_DARK)
        int_preset_frame.grid(row=3, column=1, sticky="w", padx=(12, 0), pady=(2, 0))
        pbtn = {"font": FONT_SMALL, "bg": BG_INPUT, "fg": FG_DIM,
                "relief": "flat", "bd": 0, "padx": 6, "pady": 1, "cursor": "hand2"}
        for label, val in [("30分", "30"), ("1時間", "60"), ("2時間", "120"), ("4時間", "240"), ("6時間", "360"), ("12時間", "720")]:
            tk.Button(int_preset_frame, text=label,
                      command=lambda v=val: self.interval_var.set(v),
                      **pbtn).pack(side="left", padx=(0, 3))

        # グループ2: 日付ベース (periodic + calendar) — 曜日指定は無視される
        mode_frame2 = tk.LabelFrame(
            frame, text="  📅 日付ベース — 特定日の実行（曜日指定は無視）  ",
            font=mode_label_font,
            fg=FG_YELLOW, bg=BG_DARK, bd=2, relief="groove",
            padx=12, pady=10, labelanchor="nw"
        )
        mode_frame2.grid(row=5, column=0, columnspan=2, sticky="ew", pady=(0, 10))

        # --- 定期実行 (N日/週/月ごと) ---
        tk.Radiobutton(mode_frame2, text="定期実行 (N日/週/月ごと)", value="periodic",
                       fg=FG_TEXT, **radio_opts).grid(row=0, column=0, sticky="w")

        self.periodic_frame = tk.Frame(mode_frame2, bg=BG_DARK)
        self.periodic_frame.grid(row=0, column=1, sticky="w", padx=(12, 0))

        # 値 + 単位
        self.period_value_var = tk.StringVar(value=str(getattr(self.cfg, 'period_value', 3)))
        tk.Entry(self.periodic_frame, textvariable=self.period_value_var,
                 width=4, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                 insertbackground=FG_CYAN, relief="flat", bd=2,
                 justify="center").pack(side="left")

        self.period_unit_var = tk.StringVar(value=getattr(self.cfg, 'period_unit', 'days'))
        unit_opts = {"font": FONT_MONO, "bg": BG_DARK, "activebackground": BG_DARK,
                     "selectcolor": BG_INPUT, "variable": self.period_unit_var}
        tk.Radiobutton(self.periodic_frame, text="日", value="days",
                       fg=FG_TEXT, **unit_opts).pack(side="left", padx=(6, 0))
        tk.Radiobutton(self.periodic_frame, text="週", value="weeks",
                       fg=FG_TEXT, **unit_opts).pack(side="left", padx=(4, 0))
        tk.Radiobutton(self.periodic_frame, text="ヶ月", value="months",
                       fg=FG_TEXT, **unit_opts).pack(side="left", padx=(4, 0))
        tk.Label(self.periodic_frame, text="ごと", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(6, 0))

        # 定期モード: プリセット
        self.periodic_preset_frame = tk.Frame(mode_frame2, bg=BG_DARK)
        self.periodic_preset_frame.grid(row=1, column=1, sticky="w", padx=(12, 0), pady=(2, 0))
        for label, val, unit in [("3日ごと", "3", "days"), ("1週ごと", "1", "weeks"),
                                 ("2週ごと", "2", "weeks"), ("1ヶ月ごと", "1", "months")]:
            tk.Button(self.periodic_preset_frame, text=label,
                      command=lambda v=val, u=unit: self._apply_periodic_preset(v, u),
                      font=FONT_SMALL, bg=BG_INPUT, fg=FG_DIM,
                      relief="flat", bd=0, padx=6, pady=1, cursor="hand2"
            ).pack(side="left", padx=(0, 3))

        # 基準日 + 時刻
        self.periodic_date_frame = tk.Frame(mode_frame2, bg=BG_DARK)
        self.periodic_date_frame.grid(row=2, column=1, sticky="w", padx=(12, 0), pady=(4, 0))
        tk.Label(self.periodic_date_frame, text="基準日:", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left")
        default_base = getattr(self.cfg, 'period_base_date', '') or datetime.now().strftime("%Y-%m-%d")
        self.period_base_var = tk.StringVar(value=default_base)
        tk.Entry(self.periodic_date_frame, textvariable=self.period_base_var,
                 width=11, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                 insertbackground=FG_CYAN, relief="flat", bd=2,
                 justify="center").pack(side="left", padx=(4, 0))
        tk.Label(self.periodic_date_frame, text="時刻:", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(10, 0))
        self.period_hour_var = tk.StringVar(value=f"{getattr(self.cfg, 'period_hour', 9):02d}")
        self.period_min_var = tk.StringVar(value=f"{getattr(self.cfg, 'period_minute', 0):02d}")
        period_time_frame, self.period_hour_cb, self.period_min_cb = _make_time_dropdown(
            self.periodic_date_frame, self.period_hour_var, self.period_min_var)
        period_time_frame.pack(side="left", padx=(4, 0))

        # --- カレンダー指定 ---
        tk.Radiobutton(mode_frame2, text="カレンダー指定", value="calendar",
                       fg=FG_TEXT, **radio_opts).grid(row=3, column=0,
                                                        sticky="nw", pady=(12, 0))

        self.calendar_frame = tk.Frame(mode_frame2, bg=BG_DARK)
        self.calendar_frame.grid(row=3, column=1, sticky="w",
                                  padx=(12, 0), pady=(12, 0))

        # カレンダーピッカー本体
        initial_entries = _parse_calendar_entries(
            getattr(self.cfg, 'calendar_dates', '') or '',
            default_h=getattr(self.cfg, 'calendar_hour', 9),
            default_m=getattr(self.cfg, 'calendar_minute', 0))

        # 実行時刻 (新規追加時のデフォルト)
        # 先に StringVar を作って CalendarPicker に渡す
        self.cal_hour_var = tk.StringVar(
            value=f"{getattr(self.cfg, 'calendar_hour', 9):02d}")
        self.cal_min_var = tk.StringVar(
            value=f"{getattr(self.cfg, 'calendar_minute', 0):02d}")

        self.calendar_picker = CalendarPicker(
            self.calendar_frame,
            initial_entries=initial_entries,
            default_hour_var=self.cal_hour_var,
            default_min_var=self.cal_min_var,
            on_change=None)
        self.calendar_picker.pack()

        # デフォルト時刻の入力欄 (新規追加時に使用)
        cal_time_frame = tk.Frame(mode_frame2, bg=BG_DARK)
        cal_time_frame.grid(row=4, column=1, sticky="w",
                             padx=(12, 0), pady=(6, 0))
        tk.Label(cal_time_frame, text="新規追加のデフォルト時刻:", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left")
        cal_time_inner, self.cal_hour_entry, self.cal_min_entry = _make_time_dropdown(
            cal_time_frame, self.cal_hour_var, self.cal_min_var)
        cal_time_inner.pack(side="left", padx=(4, 0))

        tk.Button(
            cal_time_frame, text="🗓 リセット",
            command=lambda: (
                messagebox.askyesno(
                    "確認", "カレンダーの選択日をすべてクリアします。\nよろしいですか？",
                    parent=self.win) and self.calendar_picker._clear_all()
            ),
            font=FONT_SMALL, bg=BG_INPUT, fg=FG_YELLOW,
            activebackground="#2a2a1a", relief="flat", bd=0,
            padx=8, pady=2, cursor="hand2"
        ).pack(side="left", padx=(16, 0))

        tk.Label(mode_frame2,
                 text="※ クリックで日付を選択（再クリックで解除）。選択した日の実行時刻のみ取得します。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK
        ).grid(row=5, column=0, columnspan=2, sticky="w", pady=(2, 0))

        # ── 曜日選択 ── (上記「曜日ベース」のみに適用、日付ベースの上に配置)
        tk.Label(frame, text="実行曜日:", **lbl_opts).grid(
            row=3, column=0, sticky="ne", padx=(0, 8), pady=6)

        days_frame = tk.Frame(frame, bg=BG_DARK)
        days_frame.grid(row=3, column=1, sticky="w", pady=6)

        self.day_vars = []
        self._day_checkbuttons = []
        for i, name in enumerate(self.DAY_NAMES):
            var = tk.BooleanVar(value=(i in self.cfg.days))
            self.day_vars.append(var)
            fg = FG_CYAN if i < 5 else FG_YELLOW
            cb = tk.Checkbutton(
                days_frame, text=name, variable=var,
                font=FONT_MONO, fg=fg, bg=BG_DARK,
                selectcolor=BG_INPUT, activebackground=BG_DARK
            )
            cb.pack(side="left", padx=(0, 4))
            self._day_checkbuttons.append(cb)

        # プリセットボタン
        preset_frame = tk.Frame(frame, bg=BG_DARK)
        preset_frame.grid(row=4, column=1, sticky="w", pady=(4, 10))

        day_pbtn = {"font": FONT_SMALL, "bg": BG_INPUT, "fg": FG_DIM,
                    "relief": "flat", "bd": 0, "padx": 8, "pady": 2, "cursor": "hand2"}

        tk.Button(preset_frame, text="平日のみ", command=self._preset_weekday,
                  **day_pbtn).pack(side="left", padx=(0, 4))
        tk.Button(preset_frame, text="毎日", command=self._preset_everyday,
                  **day_pbtn).pack(side="left", padx=(0, 4))
        tk.Button(preset_frame, text="クリア", command=self._preset_clear,
                  **day_pbtn).pack(side="left")

        # 祝日スキップチェックボックス (全モード共通のオプション)
        self.skip_holidays_var = tk.BooleanVar(
            value=getattr(self.cfg, 'skip_holidays', False))
        holiday_frame = tk.Frame(frame, bg=BG_DARK)
        holiday_frame.grid(row=6, column=0, columnspan=2, sticky="w",
                            pady=(8, 0))
        tk.Checkbutton(
            holiday_frame, text="🎌 日本の祝日はスキップする",
            variable=self.skip_holidays_var,
            font=FONT_MONO, fg=FG_TEXT, bg=BG_DARK,
            selectcolor=BG_INPUT, activebackground=BG_DARK
        ).pack(side="left")
        tk.Label(holiday_frame,
                 text="  ※ カレンダー指定モードには適用されません",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK
        ).pack(side="left")

        frame.columnconfigure(1, weight=1)

        # 初期モードに合わせてUI状態を設定
        self._on_mode_change()

        # ウィンドウサイズ
        # scroll_wrap.inner の自然な reqwidth/reqheight を両方測って
        # ダイアログ幅・高さを決める。これを怠ると Canvas の既定サイズで
        # 小さく開いて実行曜日や日付ベース枠が隠れる。
        self.win.update_idletasks()
        scroll_wrap.inner.update_idletasks()
        inner_req_w = scroll_wrap.inner.winfo_reqwidth()
        inner_req_h = scroll_wrap.inner.winfo_reqheight()
        sb_w = scroll_wrap.scrollbar.winfo_reqwidth() or 16

        screen_w = self.win.winfo_screenwidth()
        screen_h = self.win.winfo_screenheight()
        max_w = int(screen_w * 0.9)
        max_h = int(screen_h * 0.85)

        # 幅: inner + スクロールバー + 余白（右端が切れないよう余白多め）
        needed_w = inner_req_w + sb_w + 28
        # カレンダー(2か月=各260px固定)＋操作ボタン列が切れないよう下限を確保
        try:
            self.calendar_picker.update_idletasks()
            cal_w = self.calendar_picker.winfo_reqwidth()
        except Exception:
            cal_w = 0
        needed_w = max(needed_w, cal_w + 80, 920)
        w = min(max(560, needed_w), max_w)

        # 高さ: inner + ボタンフレーム高さ + 余白
        #   ボタンフレームの実高さを測る
        try:
            btn_frame_h = self.win.children.get(
                list(self.win.children.keys())[0]
            ).winfo_reqheight() if self.win.children else 60
        except Exception:
            btn_frame_h = 60
        needed_h = inner_req_h + btn_frame_h + 24
        h = min(max(400, needed_h), max_h)

        self.win.geometry(f"{w}x{h}")
        # 横・縦ともリサイズ可（右端が切れた場合に手動で広げられるように）
        self.win.resizable(True, True)
        self.win.minsize(min(w, 880), min(400, h))

    def _on_mode_change(self):
        """モード切替時にUI状態を更新"""
        mode = self.mode_var.get()

        # Combobox は readonly/disabled、Entry は normal/disabled で制御
        def _set_state(widget, active: bool):
            if isinstance(widget, ttk.Combobox):
                widget.config(state="readonly" if active else "disabled")
            else:
                widget.config(state="normal" if active else "disabled")

        # 固定時刻: Combobox (hour + minute)
        active_f = (mode == "fixed")
        for w in self.fixed_frame.winfo_children():
            # fixed_time_frame → 中の Combobox
            if isinstance(w, tk.Frame):
                for child in w.winfo_children():
                    if isinstance(child, ttk.Combobox):
                        _set_state(child, active_f)
        # インターバル (時刻範囲Entry + 分数Entry)
        active_i = (mode == "interval")
        for w in self.interval_frame.winfo_children():
            if isinstance(w, tk.Entry):
                _set_state(w, active_i)
        for w in self.int_row2.winfo_children():
            if isinstance(w, tk.Entry):
                _set_state(w, active_i)
        # 定期実行 (periodic) — Entry/Radiobutton/Combobox を一括制御
        active_p = (mode == "periodic")
        for container in (self.periodic_frame, self.periodic_date_frame):
            for w in container.winfo_children():
                if isinstance(w, (tk.Entry, tk.Radiobutton, ttk.Combobox)):
                    _set_state(w, active_p)
                elif isinstance(w, tk.Frame):
                    for child in w.winfo_children():
                        if isinstance(child, ttk.Combobox):
                            _set_state(child, active_p)
        # カレンダー指定 (calendar) — ピッカー自体と時刻 Combobox を制御
        active_c = (mode == "calendar")
        self.calendar_picker.set_enabled(active_c)
        _set_state(self.cal_hour_entry, active_c)
        _set_state(self.cal_min_entry, active_c)
        # 定期・カレンダーモード時は曜日選択をグレーアウト（設定自体は保持）
        day_state = "disabled" if mode in ("periodic", "calendar") else "normal"
        for w in getattr(self, '_day_checkbuttons', []):
            w.config(state=day_state)

    def _apply_periodic_preset(self, value: str, unit: str):
        """定期モードのプリセット適用"""
        self.period_value_var.set(value)
        self.period_unit_var.set(unit)

    def _preset_weekday(self):
        for i, var in enumerate(self.day_vars):
            var.set(i < 5)

    def _preset_everyday(self):
        for var in self.day_vars:
            var.set(True)

    def _preset_clear(self):
        for var in self.day_vars:
            var.set(False)

    def _save(self):
        mode = self.mode_var.get()
        h, m = 9, 0
        interval_min = 120
        int_start = "08:00"
        int_end = "18:00"
        times_str = ""
        # --- periodic 用 ---
        p_unit = getattr(self.cfg, 'period_unit', 'days')
        p_value = getattr(self.cfg, 'period_value', 3)
        p_base = getattr(self.cfg, 'period_base_date', '')
        p_hour = getattr(self.cfg, 'period_hour', 9)
        p_min = getattr(self.cfg, 'period_minute', 0)
        p_last_fired = getattr(self.cfg, 'period_last_fired', '')
        # --- calendar 用 ---
        cal_dates = getattr(self.cfg, 'calendar_dates', '')
        cal_hour = getattr(self.cfg, 'calendar_hour', 9)
        cal_min = getattr(self.cfg, 'calendar_minute', 0)
        cal_last_fired = getattr(self.cfg, 'calendar_last_fired', '')

        if mode == "fixed":
            try:
                h = int(self.fixed_hour_var.get().strip())
                m = int(self.fixed_min_var.get().strip())
                if not (0 <= h <= 23 and 0 <= m <= 59):
                    raise ValueError
            except ValueError:
                messagebox.showwarning("入力エラー", "時刻は 00:00〜23:59 で指定してください",
                                       parent=self.win)
                return

        elif mode == "interval":
            try:
                interval_min = int(self.interval_var.get().strip())
                if interval_min < 1:
                    raise ValueError
            except ValueError:
                messagebox.showwarning("入力エラー", "間隔は1分以上の整数で指定してください",
                                       parent=self.win)
                return
            # 開始〜終了時刻のバリデーション
            import re as _re
            int_start = self.int_start_var.get().strip()
            int_end = self.int_end_var.get().strip()
            for t_label, t_val in [("開始時刻", int_start), ("終了時刻", int_end)]:
                if not _re.match(r'^\d{1,2}:\d{2}$', t_val):
                    messagebox.showwarning("入力エラー",
                        f"{t_label}の形式が不正です: {t_val}\nHH:MM で入力してください",
                        parent=self.win)
                    return
            # 正規化
            sp = int_start.split(":")
            int_start = f"{int(sp[0]):02d}:{int(sp[1]):02d}"
            ep = int_end.split(":")
            int_end = f"{int(ep[0]):02d}:{int(ep[1]):02d}"

        elif mode == "periodic":
            # 値のバリデーション
            try:
                p_value = int(self.period_value_var.get().strip())
                if p_value < 1:
                    raise ValueError
            except ValueError:
                messagebox.showwarning("入力エラー",
                    "間隔は1以上の整数で指定してください",
                    parent=self.win)
                return
            p_unit = self.period_unit_var.get() or "days"
            if p_unit not in ("days", "weeks", "months"):
                p_unit = "days"

            # 基準日のバリデーション
            p_base = self.period_base_var.get().strip()
            try:
                base_dt = datetime.strptime(p_base, "%Y-%m-%d")
            except (ValueError, TypeError):
                messagebox.showwarning("入力エラー",
                    f"基準日の形式が不正です: {p_base}\nYYYY-MM-DD で入力してください",
                    parent=self.win)
                return
            p_base = base_dt.strftime("%Y-%m-%d")  # 正規化

            # 時刻のバリデーション
            try:
                p_hour = int(self.period_hour_var.get().strip())
                p_min = int(self.period_min_var.get().strip())
                if not (0 <= p_hour <= 23 and 0 <= p_min <= 59):
                    raise ValueError
            except ValueError:
                messagebox.showwarning("入力エラー",
                    "実行時刻は 00:00〜23:59 で指定してください",
                    parent=self.win)
                return

            # 基準日が変わったら last_fired をリセット（設計変更の意図を反映）
            if p_base != getattr(self.cfg, 'period_base_date', '') or \
               p_unit != getattr(self.cfg, 'period_unit', 'days') or \
               p_value != getattr(self.cfg, 'period_value', 3):
                p_last_fired = ""

        elif mode == "calendar":
            # デフォルト時刻のバリデーション
            try:
                cal_hour = int(self.cal_hour_var.get().strip())
                cal_min = int(self.cal_min_var.get().strip())
                if not (0 <= cal_hour <= 23 and 0 <= cal_min <= 59):
                    raise ValueError
            except ValueError:
                messagebox.showwarning("入力エラー",
                    "デフォルト時刻は 00:00〜23:59 で指定してください",
                    parent=self.win)
                return

            # 選択された日付リストを取得 [(date, hour, minute), ...]
            selected_list = self.calendar_picker.get_selected()
            if not selected_list:
                if self.enabled_var.get():
                    if not messagebox.askyesno(
                        "確認",
                        "日付が1つも選択されていません。\n"
                        "この状態で保存するとスケジュール実行は発生しません。\n\n"
                        "このまま保存しますか？",
                        parent=self.win):
                        return

            # 新形式 "YYYY-MM-DD@HH:MM,..." で整形
            new_cal_dates = _format_calendar_entries(selected_list)

            # 日付リストが変わったら last_fired をリセット
            if new_cal_dates != getattr(self.cfg, 'calendar_dates', ''):
                cal_last_fired = ""
            cal_dates = new_cal_dates

        days = [i for i, var in enumerate(self.day_vars) if var.get()]

        cfg = ScheduleConfig(
            enabled=self.enabled_var.get(),
            mode=mode,
            hour=h,
            minute=m,
            days=days,
            interval_minutes=interval_min,
            interval_start=int_start,
            interval_end=int_end,
            times=times_str,
            period_unit=p_unit,
            period_value=p_value,
            period_base_date=p_base,
            period_hour=p_hour,
            period_minute=p_min,
            period_last_fired=p_last_fired,
            calendar_dates=cal_dates,
            calendar_hour=cal_hour,
            calendar_minute=cal_min,
            calendar_last_fired=cal_last_fired,
            skip_holidays=self.skip_holidays_var.get(),
        )
        if self.callback:
            self.callback(cfg)
        self.win.destroy()


# ============================================================
# 全般設定ダイアログ
# ============================================================
class StatsDialog:
    """📊 集計ビュー: 実行ログから取得回数・成功率・機器別統計を表示"""

    PERIODS = [
        ("過去7日", 7),
        ("過去30日", 30),
        ("過去90日", 90),
        ("全期間", None),
    ]

    def __init__(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.title("📊 集計ビュー")
        self.win.configure(bg=BG_DARK)
        self.win.transient(parent)
        self.win.geometry("760x620")

        # ヘッダー
        header = tk.Frame(self.win, bg=BG_DARK, padx=18, pady=12)
        header.pack(fill="x")
        tk.Label(header, text="📊 集計ビュー", font=FONT_TITLE,
                 fg=FG_CYAN, bg=BG_DARK).pack(side="left")
        # 期間選択
        tk.Label(header, text="期間:", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(20, 6))
        self.period_var = tk.StringVar(value="過去30日")
        period_cb = ttk.Combobox(
            header, textvariable=self.period_var,
            values=[p[0] for p in self.PERIODS], state="readonly",
            width=12, font=FONT_MONO)
        period_cb.pack(side="left")
        period_cb.bind("<<ComboboxSelected>>", lambda e: self._refresh())
        # 更新ボタン
        tk.Button(header, text="🔄 更新", command=self._refresh,
                  font=FONT_SMALL, bg=BG_INPUT, fg=FG_CYAN,
                  relief="flat", bd=0, padx=10, pady=3, cursor="hand2"
        ).pack(side="left", padx=(8, 0))
        # 閉じるボタン
        tk.Button(header, text="✕ 閉じる", command=self.win.destroy,
                  font=FONT_SMALL, bg=BG_INPUT, fg=FG_DIM,
                  relief="flat", bd=0, padx=10, pady=3, cursor="hand2"
        ).pack(side="right")

        # メインエリア (スクロール可)
        main_wrap = tk.Frame(self.win, bg=BG_DARK)
        main_wrap.pack(fill="both", expand=True, padx=18, pady=(0, 14))
        self.canvas = tk.Canvas(main_wrap, bg=BG_DARK,
                                 highlightthickness=0)
        sb = ttk.Scrollbar(main_wrap, orient="vertical",
                            command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self.content = tk.Frame(self.canvas, bg=BG_DARK)
        self._content_id = self.canvas.create_window(
            (0, 0), window=self.content, anchor="nw")
        self.content.bind("<Configure>",
            lambda e: self.canvas.configure(
                scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>",
            lambda e: self.canvas.itemconfigure(
                self._content_id, width=e.width))

        # マウスホイール
        self.canvas.bind_all("<MouseWheel>",
            lambda e: self.canvas.yview_scroll(
                int(-1 * (e.delta / 120)), "units"))

        self._refresh()

    @staticmethod
    def _load_combined_entries(since):
        """
        exec_log.jsonl + history/*.json を統合してエントリ一覧を返す。
        history側は成功実行のみ (v47以前の過去ログを拾う)。
        (timestamp, device, host) が重複する場合は exec_log 側を優先。
        戻り値: (entries, stat_info) — stat_info = {"log": N件, "history": M件}
        """
        primary = ExecutionLogger.load(since=since)
        seen = set((e.get("ts"), e.get("dev"), e.get("host"))
                    for e in primary)
        log_count = len(primary)
        history_count = 0

        # 過去の history JSON から成功実行を補完
        if HISTORY_DIR.exists():
            for json_file in HISTORY_DIR.glob("*.json"):
                try:
                    with open(json_file, "r", encoding="utf-8") as f:
                        history = json.load(f)
                    if not isinstance(history, list):
                        continue
                    # ファイル名から device/host/protocol を推定
                    # (HistoryManager._safe_filename 形式: "device_host_protocol")
                    stem = json_file.stem
                    parts = stem.rsplit("_", 2)
                    if len(parts) == 3:
                        dev, host, proto = parts
                    else:
                        dev, host, proto = stem, "", "telnet"
                    for entry in history:
                        ts = entry.get("timestamp", "")
                        key = (ts, dev, host)
                        if key in seen:
                            continue
                        # 期間フィルタ
                        if since is not None:
                            try:
                                dt = datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
                                if dt < since:
                                    continue
                            except ValueError:
                                continue
                        primary.append({
                            "ts": ts,
                            "dev": dev,
                            "host": host,
                            "vendor": entry.get("vendor", ""),
                            "proto": entry.get("protocol", proto),
                            "status": "ok",  # historyには成功のみ
                            "elapsed": entry.get("elapsed", 0) or 0,
                            "error": "",
                        })
                        seen.add(key)
                        history_count += 1
                except Exception:
                    continue

        return primary, {"log": log_count, "history": history_count}

    def _refresh(self):
        """選択期間でデータを再集計・再描画"""
        # 既存コンテンツ消去
        for w in self.content.winfo_children():
            w.destroy()

        # 期間を取得
        label = self.period_var.get()
        days = next((d for n, d in self.PERIODS if n == label), 30)
        since = datetime.now() - timedelta(days=days) if days else None

        # ログ読込み (exec_log + history 統合)
        entries, src_info = self._load_combined_entries(since)

        if not entries:
            tk.Label(self.content,
                     text="\n\n  📭 指定期間に実行ログがありません\n\n"
                          "  「▶ カウンター取得」を実行するとログが蓄積されます。\n"
                          "  ※ 過去の履歴 (~/.net_counter/history/) からも自動で\n"
                          "     成功実行を読み込みます。",
                     font=FONT_MONO, fg=FG_DIM, bg=BG_DARK,
                     justify="left", anchor="w"
            ).pack(anchor="w", padx=20, pady=20)
            return

        # 集計
        total = len(entries)
        ok_cnt = sum(1 for e in entries if e.get("status") == "ok")
        ng_cnt = total - ok_cnt
        rate = (ok_cnt / total * 100) if total else 0
        elapsed_sum = sum(e.get("elapsed", 0) or 0 for e in entries)
        avg_elapsed = elapsed_sum / total if total else 0

        # 最古・最新タイムスタンプ
        tss = sorted([e.get("ts", "") for e in entries if e.get("ts")])
        oldest = tss[0] if tss else "-"
        newest = tss[-1] if tss else "-"

        # サマリー
        self._render_summary(label, total, ok_cnt, ng_cnt, rate,
                              avg_elapsed, oldest, newest, src_info)

        # 機器別統計
        self._render_device_stats(entries)

        # エラー種別
        self._render_error_stats(entries)

        # 日別実行数
        self._render_daily_chart(entries)

    def _render_summary(self, period_label, total, ok, ng, rate,
                         avg_elapsed, oldest, newest, src_info=None):
        frm = tk.LabelFrame(
            self.content, text=" 全体サマリー ",
            font=FONT_HDR, fg=FG_CYAN, bg=BG_DARK,
            padx=14, pady=10, bd=1, relief="solid")
        frm.pack(fill="x", pady=(6, 10))

        rate_color = (FG_GREEN if rate >= 95 else
                       FG_YELLOW if rate >= 80 else FG_RED)

        rows = [
            ("対象期間:", period_label, FG_TEXT),
            ("実行回数:", f"{total:,} 回", FG_TEXT),
            ("成功:",     f"{ok:,} 回", FG_GREEN),
            ("失敗:",     f"{ng:,} 回", FG_RED if ng > 0 else FG_DIM),
            ("成功率:",   f"{rate:.1f} %", rate_color),
            ("平均実行時間:", f"{avg_elapsed:.2f} 秒/回", FG_TEXT),
            ("最古ログ:", oldest, FG_DIM),
            ("最新ログ:", newest, FG_DIM),
        ]
        for i, (k, v, fg) in enumerate(rows):
            r = i // 2
            c = (i % 2) * 2
            tk.Label(frm, text=k, font=FONT_MONO,
                     fg=FG_DIM, bg=BG_DARK, anchor="e", width=14
            ).grid(row=r, column=c, sticky="e", padx=(0, 8), pady=3)
            tk.Label(frm, text=v, font=FONT_MONO,
                     fg=fg, bg=BG_DARK, anchor="w"
            ).grid(row=r, column=c+1, sticky="w", padx=(0, 20), pady=3)

        # データソース情報
        if src_info:
            log_n = src_info.get("log", 0)
            hist_n = src_info.get("history", 0)
            if hist_n > 0:
                note = (f"データソース: 実行ログ {log_n:,}件 + "
                         f"過去履歴 {hist_n:,}件 (成功のみ補完)")
            else:
                note = f"データソース: 実行ログ {log_n:,}件"
            tk.Label(frm, text=note, font=FONT_SMALL,
                     fg=FG_DIM, bg=BG_DARK, anchor="w", justify="left"
            ).grid(row=(len(rows) + 1) // 2, column=0, columnspan=4,
                    sticky="w", pady=(6, 0))

    def _render_device_stats(self, entries):
        # 機器別集計
        stats = {}
        for e in entries:
            key = (e.get("dev", "?"), e.get("host", "?"))
            if key not in stats:
                stats[key] = {"ok": 0, "ng": 0, "total": 0,
                              "elapsed": 0.0, "vendor": e.get("vendor", "")}
            stats[key]["total"] += 1
            stats[key]["elapsed"] += e.get("elapsed", 0) or 0
            if e.get("status") == "ok":
                stats[key]["ok"] += 1
            else:
                stats[key]["ng"] += 1

        # 失敗多い順 → 実行回数多い順
        ranked = sorted(
            stats.items(),
            key=lambda kv: (-kv[1]["ng"], -kv[1]["total"]))

        frm = tk.LabelFrame(
            self.content, text=" 機器別 統計 ",
            font=FONT_HDR, fg=FG_CYAN, bg=BG_DARK,
            padx=10, pady=8, bd=1, relief="solid")
        frm.pack(fill="x", pady=(0, 10))

        # ヘッダー
        hdr = tk.Frame(frm, bg=BG_PANEL)
        hdr.pack(fill="x", pady=(0, 4))
        cols = [("機器名", 20, "w"), ("ホスト", 16, "w"),
                 ("実行", 6, "e"), ("成功", 6, "e"), ("失敗", 6, "e"),
                 ("成功率", 8, "e"), ("平均時間", 10, "e")]
        for name, w, anc in cols:
            tk.Label(hdr, text=name, font=FONT_HDR, fg=FG_CYAN, bg=BG_PANEL,
                     width=w, anchor=anc
            ).pack(side="left", padx=2)

        # 行
        for (dev, host), s in ranked:
            row = tk.Frame(frm, bg=BG_DARK)
            row.pack(fill="x")
            rate = (s["ok"] / s["total"] * 100) if s["total"] else 0
            avg_t = s["elapsed"] / s["total"] if s["total"] else 0
            rate_c = (FG_GREEN if rate >= 95 else
                       FG_YELLOW if rate >= 80 else FG_RED)
            ng_c = FG_RED if s["ng"] > 0 else FG_DIM
            vals = [(dev[:18], 20, "w", FG_TEXT),
                    (host[:14], 16, "w", FG_DIM),
                    (f'{s["total"]:,}', 6, "e", FG_TEXT),
                    (f'{s["ok"]:,}', 6, "e", FG_GREEN),
                    (f'{s["ng"]:,}', 6, "e", ng_c),
                    (f'{rate:.1f}%', 8, "e", rate_c),
                    (f"{avg_t:.2f}s", 10, "e", FG_DIM)]
            for v, w, anc, fg in vals:
                tk.Label(row, text=v, font=FONT_MONO, fg=fg, bg=BG_DARK,
                         width=w, anchor=anc
                ).pack(side="left", padx=2, pady=1)

    def _render_error_stats(self, entries):
        # エラー種別集計 (失敗のみ)
        err_stats = {}
        for e in entries:
            if e.get("status") == "ok":
                continue
            err_msg = (e.get("error", "") or "不明なエラー").strip()
            # 冒頭50文字で分類 (細かい差分を吸収)
            key = err_msg[:60]
            if not key:
                key = "不明なエラー"
            err_stats[key] = err_stats.get(key, 0) + 1

        if not err_stats:
            return

        frm = tk.LabelFrame(
            self.content, text=" エラー種別 内訳 ",
            font=FONT_HDR, fg=FG_RED, bg=BG_DARK,
            padx=10, pady=8, bd=1, relief="solid")
        frm.pack(fill="x", pady=(0, 10))

        total_err = sum(err_stats.values())
        ranked = sorted(err_stats.items(), key=lambda kv: -kv[1])
        for err, cnt in ranked[:15]:  # 上位15件
            pct = cnt / total_err * 100
            row = tk.Frame(frm, bg=BG_DARK)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=f"{cnt:>4}回",
                     font=FONT_MONO, fg=FG_RED, bg=BG_DARK, width=8, anchor="e"
            ).pack(side="left")
            tk.Label(row, text=f"({pct:5.1f}%)",
                     font=FONT_MONO, fg=FG_DIM, bg=BG_DARK, width=9, anchor="e"
            ).pack(side="left", padx=(4, 8))
            tk.Label(row, text=err, font=FONT_MONO,
                     fg=FG_TEXT, bg=BG_DARK, anchor="w", justify="left"
            ).pack(side="left", fill="x", expand=True)

    def _render_daily_chart(self, entries):
        # 日別集計
        daily = {}  # "YYYY-MM-DD" -> {"ok": n, "ng": n}
        for e in entries:
            ts = e.get("ts", "")
            if len(ts) < 10:
                continue
            d = ts[:10]
            if d not in daily:
                daily[d] = {"ok": 0, "ng": 0}
            if e.get("status") == "ok":
                daily[d]["ok"] += 1
            else:
                daily[d]["ng"] += 1

        if not daily:
            return

        frm = tk.LabelFrame(
            self.content, text=" 日別 実行回数 ",
            font=FONT_HDR, fg=FG_CYAN, bg=BG_DARK,
            padx=10, pady=8, bd=1, relief="solid")
        frm.pack(fill="x", pady=(0, 10))

        # ソート済み最新30日
        sorted_days = sorted(daily.keys())[-30:]
        max_count = max(sum(v.values()) for v in daily.values())

        for d in sorted_days:
            total = daily[d]["ok"] + daily[d]["ng"]
            ok = daily[d]["ok"]
            ng = daily[d]["ng"]
            # バー幅: max_countを50文字に正規化
            bar_len = int(total / max_count * 40) if max_count else 0
            ng_len = int(ng / max_count * 40) if max_count else 0
            ok_bar = "█" * (bar_len - ng_len)
            ng_bar = "█" * ng_len
            row = tk.Frame(frm, bg=BG_DARK)
            row.pack(fill="x", pady=0)
            tk.Label(row, text=d, font=FONT_MONO,
                     fg=FG_DIM, bg=BG_DARK, width=12, anchor="w"
            ).pack(side="left")
            tk.Label(row, text=ok_bar, font=FONT_MONO,
                     fg=FG_GREEN, bg=BG_DARK, anchor="w"
            ).pack(side="left")
            if ng_bar:
                tk.Label(row, text=ng_bar, font=FONT_MONO,
                         fg=FG_RED, bg=BG_DARK, anchor="w"
                ).pack(side="left")
            tk.Label(row, text=f"  {total:,}回 (成功{ok}/失敗{ng})",
                     font=FONT_MONO, fg=FG_DIM, bg=BG_DARK, anchor="w"
            ).pack(side="left", padx=(6, 0))


class GeneralDialog:
    """全般設定ダイアログ（並列取得数など）"""

    def __init__(self, parent, cfg: GeneralConfig, callback=None):
        self.cfg = cfg
        self.callback = callback

        self.win = tk.Toplevel(parent)
        self.win.title("全般設定")
        self.win.configure(bg=BG_DARK)
        self.win.transient(parent)
        self.win.grab_set()

        # 縦スクロール可能なコンテナ (項目増加に対応)
        scroll_wrap = _ScrollableFrame(self.win)
        scroll_wrap.pack(fill="both", expand=True)
        frame = tk.Frame(scroll_wrap.inner, bg=BG_DARK, padx=18, pady=14)
        frame.pack(fill="both", expand=True)

        # row 番号を自動採番するカウンタ
        _row_counter = [0]
        def next_row():
            r = _row_counter[0]
            _row_counter[0] += 1
            return r

        # セクション見出し + 仕切り線を挿入するヘルパー
        def section_header(title: str, first: bool = False):
            # 上側の仕切り線 (最初のセクションは不要)
            if not first:
                sep_top = tk.Frame(frame, bg="#2a3542", height=1)
                sep_top.grid(row=next_row(), column=0, columnspan=3,
                              sticky="ew", pady=(18, 0))
            # セクション見出し (強調色)
            tk.Label(
                frame, text=title,
                font=FONT_HDR, fg=FG_CYAN, bg=BG_DARK
            ).grid(row=next_row(), column=0, columnspan=3,
                    sticky="w", pady=(6, 4))

        # セクション内のサブ項目間に使う控えめな区切り線
        def sub_separator():
            sep = tk.Frame(frame, bg="#1e2833", height=1)
            sep.grid(row=next_row(), column=0, columnspan=3,
                      sticky="ew", padx=(20, 20), pady=(10, 0))

        # タイトル
        tk.Label(frame, text="⚡ 全般設定",
                 font=FONT_TITLE, fg=FG_CYAN, bg=BG_DARK
        ).grid(row=next_row(), column=0, columnspan=3,
                sticky="w", pady=(0, 10))

        # ══════════ 並列実行 ══════════
        section_header("▶ 並列実行", first=True)

        # 並列取得数
        r = next_row()
        tk.Label(frame, text="同時接続数:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e", padx=(0, 8), pady=8)

        self.workers_var = tk.StringVar(value=str(cfg.parallel_workers))
        ent = tk.Entry(frame, textvariable=self.workers_var,
                        width=6, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                        insertbackground=FG_CYAN, relief="flat", bd=2, justify="center")
        ent.grid(row=r, column=1, sticky="w", pady=8)
        tk.Label(frame, text="台 (1〜20)", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).grid(
                    row=r, column=2, sticky="w", padx=(4, 0), pady=8)

        # プリセット
        preset_frame = tk.Frame(frame, bg=BG_DARK)
        preset_frame.grid(row=next_row(), column=1, columnspan=2,
                           sticky="w", pady=(0, 8))
        pbtn = {"font": FONT_SMALL, "bg": BG_INPUT, "fg": FG_DIM,
                "relief": "flat", "bd": 0, "padx": 8, "pady": 2, "cursor": "hand2"}
        for label, val in [("順次(1)", "1"), ("3並列", "3"), ("5並列", "5"),
                             ("10並列", "10"), ("20並列", "20")]:
            tk.Button(preset_frame, text=label,
                      command=lambda v=val: self.workers_var.set(v),
                      **pbtn).pack(side="left", padx=(0, 4))

        # 説明
        tk.Label(frame,
                 text="※ 複数の機器に同時接続してカウンターを取得します。\n"
                      "   機器側の同時セッション上限にご注意ください（目安: 3〜5）。\n"
                      "   1に設定すると従来の順次実行（トラブル切り分け用）になります。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left", anchor="w"
        ).grid(row=next_row(), column=0, columnspan=3,
                sticky="w", pady=(4, 0))

        # --- リトライ設定 ---
        r = next_row()
        tk.Label(frame, text="リトライ回数:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e", padx=(0, 8), pady=8)
        self.retry_count_var = tk.StringVar(
            value=str(getattr(cfg, 'retry_count', 1)))
        tk.Entry(frame, textvariable=self.retry_count_var,
                  width=4, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                  insertbackground=FG_CYAN, relief="flat", bd=2,
                  justify="center").grid(row=r, column=1, sticky="w", pady=8)
        tk.Label(frame, text="回 (0〜3)", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).grid(
                    row=r, column=2, sticky="w", padx=(4, 0), pady=8)

        r = next_row()
        tk.Label(frame, text="リトライ間隔:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e", padx=(0, 8), pady=4)
        self.retry_interval_var = tk.StringVar(
            value=str(getattr(cfg, 'retry_interval', 5)))
        tk.Entry(frame, textvariable=self.retry_interval_var,
                  width=4, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                  insertbackground=FG_CYAN, relief="flat", bd=2,
                  justify="center").grid(row=r, column=1, sticky="w", pady=4)
        tk.Label(frame, text="秒 (1〜60)", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).grid(
                    row=r, column=2, sticky="w", padx=(4, 0), pady=4)

        tk.Label(frame,
                 text="※ タイムアウト・接続断のみリトライします（認証失敗は除く）。\n"
                      "   0に設定するとリトライなし。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left", anchor="w"
        ).grid(row=next_row(), column=0, columnspan=3, sticky="w", pady=(2, 0))

        # ══════════ アップデート ══════════
        section_header("🆕 アップデート")

        r = next_row()
        tk.Label(frame, text="自動確認間隔:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e", padx=(0, 8), pady=8)
        self.update_interval_var = tk.StringVar(
            value=str(getattr(cfg, "update_check_interval", 6)))
        tk.Entry(frame, textvariable=self.update_interval_var,
                  width=4, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                  insertbackground=FG_CYAN, relief="flat", bd=2,
                  justify="center").grid(row=r, column=1, sticky="w", pady=8)
        tk.Label(frame, text="時間 (0=無効)", font=FONT_MONO,
                 fg=FG_DIM, bg=BG_DARK).grid(
                    row=r, column=2, sticky="w", padx=(4, 0), pady=8)

        tk.Label(frame,
                 text="※ GitHub Releases を確認します。0 に設定すると自動確認しません。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left", anchor="w"
        ).grid(row=next_row(), column=0, columnspan=3, sticky="w", pady=(2, 0))

        # ══════════ ネットワーク ══════════
        section_header("🌐 ネットワーク")

        # --- デフォルト送信元IP ---
        r = next_row()
        tk.Label(frame, text="送信元IP:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e",
                    padx=(0, 8), pady=(4, 4))
        src_frame = tk.Frame(frame, bg=BG_DARK)
        src_frame.grid(row=r, column=1, columnspan=2,
                        sticky="w", pady=(4, 4))

        self.source_ip_var = tk.StringVar(value=getattr(cfg, 'source_ip', '') or '')
        self.source_ip_entry = tk.Entry(
            src_frame, textvariable=self.source_ip_var, width=20,
            font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
            insertbackground=FG_CYAN, relief="flat", bd=2)
        self.source_ip_entry.pack(side="left")

        tk.Button(src_frame, text="🔍 検出", command=self._detect_source_ip,
                  font=FONT_SMALL, bg=BG_INPUT, fg=FG_CYAN,
                  relief="flat", bd=0, padx=8, pady=1, cursor="hand2"
        ).pack(side="left", padx=(6, 0))

        tk.Label(frame,
                 text="※ 複数NIC環境で Telnet/SSH の送信元IPを指定（空=OS自動選択）。\n"
                      "   機器別設定が空欄の機器はこの値が使われます。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left", anchor="w"
        ).grid(row=next_row(), column=0, columnspan=3,
                sticky="w", pady=(2, 0))

        # --- Ping 先行チェック ---
        sub_separator()
        r = next_row()
        tk.Label(frame, text="Ping事前確認:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e",
                    padx=(0, 8), pady=(14, 4))
        ping_frame = tk.Frame(frame, bg=BG_DARK)
        ping_frame.grid(row=r, column=1, columnspan=2, sticky="w",
                         pady=(14, 4))

        self.ping_before_var = tk.BooleanVar(
            value=getattr(cfg, 'ping_before_collect', False))
        tk.Checkbutton(
            ping_frame, text="取得前に Ping で疎通確認する",
            variable=self.ping_before_var,
            font=FONT_MONO, fg=FG_TEXT, bg=BG_DARK,
            selectcolor=BG_INPUT, activebackground=BG_DARK
        ).pack(side="left")

        # タイムアウト
        ping_to_frame = tk.Frame(frame, bg=BG_DARK)
        ping_to_frame.grid(row=next_row(), column=1, columnspan=2,
                            sticky="w", pady=(2, 0))
        tk.Label(ping_to_frame, text="タイムアウト:", font=FONT_SMALL,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left")
        self.ping_timeout_var = tk.StringVar(
            value=str(getattr(cfg, 'ping_timeout', 2)))
        tk.Entry(ping_to_frame, textvariable=self.ping_timeout_var,
                 width=4, font=FONT_MONO, bg=BG_INPUT, fg=FG_CYAN,
                 insertbackground=FG_CYAN, relief="flat", bd=2,
                 justify="center").pack(side="left", padx=(4, 0))
        tk.Label(ping_to_frame, text="秒 (1〜10)",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK).pack(side="left", padx=(4, 0))

        tk.Label(frame,
                 text="※ 応答なしの機器は即スキップし、Telnet/SSH のタイムアウト待ちを回避します。",
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left", anchor="w"
        ).grid(row=next_row(), column=0, columnspan=3,
                sticky="w", pady=(2, 0))

        # ══════════ 通知 ══════════
        section_header("🔔 通知")

        # --- デスクトップ通知 ---
        r = next_row()
        tk.Label(frame, text="デスクトップ通知:", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).grid(
                    row=r, column=0, sticky="e",
                    padx=(0, 8), pady=(4, 4))
        notif_frame = tk.Frame(frame, bg=BG_DARK)
        notif_frame.grid(row=r, column=1, columnspan=2, sticky="w",
                          pady=(4, 4))
        self.notify_var = tk.BooleanVar(
            value=getattr(cfg, 'notify_on_complete', False))
        tk.Checkbutton(
            notif_frame, text="🔔 自動実行完了時に通知を表示する",
            variable=self.notify_var,
            font=FONT_MONO, fg=FG_TEXT, bg=BG_DARK,
            selectcolor=BG_INPUT, activebackground=BG_DARK
        ).pack(side="left")

        notif_note = ("※ Windows 標準のバルーン通知を使用します (PowerShell経由)。"
                      if _sys.platform.startswith('win')
                      else "※ Windows環境でのみ有効です。")
        tk.Label(frame, text=notif_note,
                 font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK, justify="left", anchor="w"
        ).grid(row=next_row(), column=0, columnspan=3,
                sticky="w", pady=(2, 0))

        btn_frame = tk.Frame(self.win, bg=BG_DARK, padx=18)
        btn_frame.pack(side="bottom", fill="x", pady=(0, 14))

        btn_opts = {"font": FONT_MONO, "relief": "flat", "bd": 0,
                    "padx": 16, "pady": 6, "cursor": "hand2"}

        tk.Button(btn_frame, text="キャンセル", command=self.win.destroy,
                  bg=BG_INPUT, fg=FG_DIM, activebackground="#2a2a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        tk.Button(btn_frame, text="💾 保存", command=self._save,
                  bg=BG_INPUT, fg=FG_GREEN, activebackground="#1a3a2a",
                  **btn_opts).pack(side="right", padx=(4, 0))

        self.win.update_idletasks()
        # 内部コンテンツの実寸 (scroll_wrap の inner) を元にウィンドウ幅/高を計算
        try:
            inner_w = scroll_wrap.inner.winfo_reqwidth()
            inner_h = scroll_wrap.inner.winfo_reqheight()
            btn_h = btn_frame.winfo_reqheight()
            # 幅: inner の実寸 + スクロールバー(約20px) + ウィンドウ枠余白(約16px)
            desired_w = inner_w + 36
            # 高さ: inner + ボタン行 + ボタン行の外pady(下14) + ウィンドウ枠装飾(上下計約40)
            desired_h = inner_h + btn_h + 14 + 40
        except Exception:
            desired_w = self.win.winfo_reqwidth()
            desired_h = self.win.winfo_reqheight()

        # 幅の下限は 600 (ラジオ4択+ラベルが横並びで収まる目安)
        w = max(600, desired_w)
        # 画面サイズに収まるようクランプ
        # Windows のタスクバー等を考慮し、高さは screen の 80% に絞る
        try:
            screen_w = self.win.winfo_screenwidth()
            screen_h = self.win.winfo_screenheight()
            max_w = int(screen_w * 0.95)
            max_h = int(screen_h * 0.80)
            w = min(w, max_w)
            h = min(desired_h, max_h)
        except Exception:
            h = desired_h
        # 最低高さは 400 (ボタンが見えないと困る)
        h = max(400, h)
        # 画面の中央付近に配置 (上端に貼り付かないように)
        try:
            screen_w = self.win.winfo_screenwidth()
            screen_h = self.win.winfo_screenheight()
            x = max(0, (screen_w - w) // 2)
            y = max(0, (screen_h - h) // 2 - 30)  # やや上寄せ (タスクバー考慮)
            self.win.geometry(f"{w}x{h}+{x}+{y}")
        except Exception:
            self.win.geometry(f"{w}x{h}")
        # 縦横ともリサイズ可に (内容が切れる場合にユーザーが広げられるように)
        self.win.resizable(True, True)
        # 最小サイズも設定
        self.win.minsize(520, 360)

    def _detect_source_ip(self):
        """自機のローカルIPを検出してポップアップメニューで選択"""
        ips = _get_local_ipv4_addresses()
        if not ips:
            messagebox.showinfo("検出結果",
                "ローカルIPアドレスを自動検出できませんでした。\n"
                "手動でIPアドレスを入力してください。",
                parent=self.win)
            return
        menu = tk.Menu(self.win, tearoff=0, bg=BG_INPUT, fg=FG_TEXT,
                       activebackground="#1a3a5a")
        menu.add_command(label="(空欄 — OS自動選択)",
                         command=lambda: self.source_ip_var.set(""))
        menu.add_separator()
        for ip in ips:
            menu.add_command(label=ip, command=lambda v=ip: self.source_ip_var.set(v))
        x = self.source_ip_entry.winfo_rootx()
        y = self.source_ip_entry.winfo_rooty() + self.source_ip_entry.winfo_height()
        try:
            menu.tk_popup(x, y)
        finally:
            menu.grab_release()

    def _save(self):
        try:
            try:
                n = int(self.workers_var.get().strip())
            except ValueError:
                messagebox.showwarning("入力エラー",
                    "同時接続数は 1〜20 の整数で指定してください",
                    parent=self.win)
                return
            if n < 1 or n > 20:
                messagebox.showwarning("入力エラー",
                    "同時接続数は 1〜20 の範囲で指定してください",
                    parent=self.win)
                return
            src_ip = self.source_ip_var.get().strip()
            if src_ip and not _validate_source_ip(src_ip):
                messagebox.showwarning("入力エラー",
                    f"送信元IPの形式が不正です: {src_ip}\n"
                    "IPv4 または IPv6 形式で入力してください（空欄可）",
                    parent=self.win)
                return
            # Ping タイムアウトのバリデーション
            try:
                ping_to = int(self.ping_timeout_var.get().strip())
            except ValueError:
                ping_to = 2
            if ping_to < 1 or ping_to > 10:
                messagebox.showwarning("入力エラー",
                    "Pingタイムアウトは 1〜10 秒の範囲で指定してください",
                    parent=self.win)
                return
            cfg = GeneralConfig(
                parallel_workers=n,
                source_ip=src_ip,
                ping_before_collect=self.ping_before_var.get(),
                ping_timeout=ping_to,
                notify_on_complete=self.notify_var.get(),
                config_backup_mode=getattr(self.cfg, 'config_backup_mode', 'off'),
                log_retrieve_mode=getattr(self.cfg, 'log_retrieve_mode', 'off'),
                tech_retrieve_mode=getattr(self.cfg, 'tech_retrieve_mode', 'off'),
                info_retrieve_mode=getattr(self.cfg, 'info_retrieve_mode', 'off'),
                route_retrieve_mode=getattr(self.cfg, 'route_retrieve_mode', 'off'),
                fdb_retrieve_mode=getattr(self.cfg, 'fdb_retrieve_mode', 'off'),
                retry_count=max(0, min(3, int(self.retry_count_var.get().strip() or "1"))),
                retry_interval=max(1, min(60, int(self.retry_interval_var.get().strip() or "5"))),
                update_check_interval=max(0, min(168, int(self.update_interval_var.get().strip() or "6"))),
            )
            if self.callback:
                self.callback(cfg)
            self.win.destroy()
        except Exception as e:
            # 静かな失敗を防ぐ: エラーダイアログで明示
            import traceback
            tb = traceback.format_exc()
            try:
                messagebox.showerror(
                    "設定保存エラー",
                    f"設定の保存中にエラーが発生しました:\n\n"
                    f"{type(e).__name__}: {e}\n\n"
                    f"詳細:\n{tb}",
                    parent=self.win)
            except Exception:
                print(f"[GeneralDialog._save] 例外: {e}")
                print(tb)


# ============================================================
# エントリーポイント
# ============================================================
# ============================================================
# 設定・ログ 差分ビューア
# ============================================================
# ============================================================
# 設定・ログ 差分ビューア (DiffViewerDialog)
# ============================================================
class DiffViewerDialog:
    """コンフィグ / ログの2ファイル差分をサイドバイサイド表示するダイアログ。
    AとBで異なる機器も比較可能。同機種/異機種は自動判定。
    """

    TABS = [
        ("config", "⚙ コンフィグ差分", CONFIGS_DIR),
        ("log",    "📋 ログ差分",       LOGS_DIR / "log"),
    ]

    def __init__(self, parent):
        self.win = tk.Toplevel(parent)
        self.win.title("差分ビューア")
        self.win.configure(bg=BG_DARK)
        self.win.geometry("1100x720")
        self.win.minsize(800, 500)

        self._current_tab = "config"
        self._diff_mode   = tk.StringVar(value="same")
        self._dev_paths_a = {}
        self._dev_paths_b = {}

        self._build_ui()
        self._switch_tab("config")

    # ──────────────────────────────────────────
    # UI構築
    # ──────────────────────────────────────────
    def _build_ui(self):
        win = self.win

        # ── タブ行 ──
        tab_bar = tk.Frame(win, bg=BG_PANEL)
        tab_bar.pack(fill="x")
        self._tab_btns = {}
        for key, label, _ in self.TABS:
            b = tk.Button(tab_bar, text=label, font=FONT_MONO,
                          relief="flat", bd=0, padx=16, pady=6, cursor="hand2",
                          command=lambda k=key: self._switch_tab(k))
            b.pack(side="left")
            self._tab_btns[key] = b

        # ── メイン領域 ──
        main = tk.Frame(win, bg=BG_DARK)
        main.pack(fill="both", expand=True, padx=8, pady=8)

        # 左ペイン（選択UI）─ A/Bを縦PanedWindowで分割
        left = tk.Frame(main, bg=BG_PANEL, width=280)
        left.pack(side="left", fill="y", padx=(0, 6))
        left.pack_propagate(False)

        # ボタン行を先にside="bottom"でpackして常に表示
        btn_frame = tk.Frame(left, bg=BG_PANEL)
        btn_frame.pack(side="bottom", fill="x", padx=4, pady=4)
        tk.Button(btn_frame, text="🔍 差分を表示",
                  font=FONT_MONO, bg="#00809F", fg="white",
                  relief="flat", bd=0, padx=8, pady=5, cursor="hand2",
                  activebackground="#006070",
                  command=self._show_diff).pack(fill="x", pady=(0, 4))
        row = tk.Frame(btn_frame, bg=BG_PANEL)
        row.pack(fill="x")
        tk.Button(row, text="📄 Aの内容", font=FONT_SMALL,
                  bg=BG_INPUT, fg="#66cccc", relief="flat", bd=0,
                  padx=4, pady=3, cursor="hand2",
                  command=lambda: self._show_file("A")).pack(
                      side="left", expand=True, fill="x", padx=(0, 2))
        tk.Button(row, text="📄 Bの内容", font=FONT_SMALL,
                  bg=BG_INPUT, fg="#66cc66", relief="flat", bd=0,
                  padx=4, pady=3, cursor="hand2",
                  command=lambda: self._show_file("B")).pack(
                      side="left", expand=True, fill="x")

        vpane = tk.PanedWindow(left, orient="vertical", bg="#333333",
                               sashwidth=5, sashrelief="flat", handlesize=0)
        vpane.pack(fill="both", expand=True)

        # A側 / B側 選択エリア
        for side, fg_col, attr_dev, attr_file, attr_lbl, attr_paths in [
            ("A", "#66cccc", "_dev_a_lb",  "_file_a_lb",  "_sel_a_lbl", "_dev_paths_a"),
            ("B", "#66cc66", "_dev_b_lb",  "_file_b_lb",  "_sel_b_lbl", "_dev_paths_b"),
        ]:
            frame = tk.Frame(vpane, bg=BG_PANEL)
            vpane.add(frame, stretch="always")

            inner = tk.Frame(frame, bg=BG_PANEL)
            inner.pack(fill="both", expand=True, padx=4, pady=4)

            tk.Label(inner, text=f"◀ {side}" if side == "A" else f"▶ {side}",
                     font=FONT_MONO, fg=fg_col, bg=BG_PANEL).pack(anchor="w")

            sel_lbl = tk.Label(inner, text="（未選択）", font=FONT_SMALL,
                               fg=FG_DIM, bg=BG_INPUT, anchor="w", padx=4)
            sel_lbl.pack(fill="x", pady=(0, 4))
            setattr(self, attr_lbl, sel_lbl)

            tk.Label(inner, text="機器:", font=FONT_SMALL,
                     fg=FG_DIM, bg=BG_PANEL).pack(anchor="w")
            # 機器検索ボックス
            search_var = tk.StringVar()
            search_entry = tk.Entry(inner, textvariable=search_var,
                                    font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                                    insertbackground=FG_CYAN, relief="flat", bd=2)
            search_entry.insert(0, "🔍 機器を検索...")
            search_entry.config(fg=FG_DIM)
            search_entry.pack(fill="x", pady=(0, 2))
            setattr(self, f"_search_var_{side}", search_var)

            # 機器リスト（固定高さ4行）
            dev_frame = tk.Frame(inner, bg=BG_DARK)
            dev_frame.pack(fill="x", pady=(0, 4))
            dev_lb = tk.Listbox(dev_frame, font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                                selectbackground=fg_col, selectforeground="black",
                                relief="flat", bd=0, activestyle="none",
                                exportselection=False, height=4)
            dev_sb = ttk.Scrollbar(dev_frame, orient="vertical",
                                   command=dev_lb.yview)
            dev_lb.config(yscrollcommand=dev_sb.set)
            dev_sb.pack(side="right", fill="y")
            dev_lb.pack(side="left", fill="both", expand=True)
            setattr(self, attr_dev, dev_lb)

            # ファイルリスト（残りスペースをすべて使う）
            tk.Label(inner, text="ファイル:", font=FONT_SMALL,
                     fg=FG_DIM, bg=BG_PANEL).pack(anchor="w")
            file_frame = tk.Frame(inner, bg=BG_DARK)
            file_frame.pack(fill="both", expand=True)
            file_lb = tk.Listbox(file_frame, font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                                 selectbackground=fg_col, selectforeground="black",
                                 relief="flat", bd=0, activestyle="none",
                                 exportselection=False)
            file_sb = ttk.Scrollbar(file_frame, orient="vertical",
                                    command=file_lb.yview)
            file_lb.config(yscrollcommand=file_sb.set)
            file_sb.pack(side="right", fill="y")
            file_lb.pack(side="left", fill="both", expand=True)
            setattr(self, attr_file, file_lb)

            # イベント
            _newest = (side == "B")
            _dev_lb, _file_lb, _sel_lbl, _paths_attr = (
                dev_lb, file_lb, sel_lbl, attr_paths)
            dev_lb.bind("<<ListboxSelect>>",
                lambda e, d=_dev_lb, f=_file_lb, s=_sel_lbl, p=_paths_attr, n=_newest:
                    self._on_dev_select(d, p, f, s, n))
            file_lb.bind("<<ListboxSelect>>",
                lambda e, f=_file_lb, s=_sel_lbl, p=_paths_attr:
                    self._on_file_select(f, s, p))

            # 検索フィルタ
            def _on_search(sv=search_var, dl=_dev_lb, pa=_paths_attr):
                self._filter_dev_list(sv.get(), dl, pa)
            def _on_focus_in(e, ent=search_entry):
                if ent.get() == "🔍 機器を検索...":
                    ent.delete(0, "end")
                    ent.config(fg=FG_TEXT)
            def _on_focus_out(e, ent=search_entry, sv=search_var):
                if not ent.get():
                    ent.insert(0, "🔍 機器を検索...")
                    ent.config(fg=FG_DIM)
            search_var.trace_add("write", lambda *a, cb=_on_search: cb())
            search_entry.bind("<FocusIn>",  _on_focus_in)
            search_entry.bind("<FocusOut>", _on_focus_out)

        # 右ペイン（差分表示エリア）
        right = tk.Frame(main, bg=BG_DARK)
        right.pack(side="left", fill="both", expand=True)

        # 比較モード行（ラベル + ナビゲーション + ファイル情報）
        mode_row = tk.Frame(right, bg=BG_DARK)
        mode_row.pack(fill="x", pady=(0, 2))
        tk.Label(mode_row, text="比較モード:", font=FONT_SMALL,
                 fg=FG_DIM, bg=BG_DARK).pack(side="left")
        self._mode_lbl = tk.Label(mode_row, text="（機器選択後に自動判定）",
                                   font=FONT_SMALL, fg=FG_DIM, bg=BG_DARK)
        self._mode_lbl.pack(side="left", padx=(4, 0))
        # ナビゲーションを右側に配置
        self._diff_header = tk.Label(mode_row, text="", font=FONT_SMALL,
                                      fg=FG_DIM, bg=BG_DARK, anchor="e")
        self._diff_header.pack(side="right", padx=(8, 0))
        tk.Button(mode_row, text="次の差異 ▶", font=FONT_SMALL,
                  bg=BG_INPUT, fg=FG_TEXT, relief="flat", bd=0,
                  padx=6, pady=2, cursor="hand2",
                  command=self._goto_next_diff).pack(side="right")
        self._diff_pos_lbl = tk.Label(mode_row, text="", font=FONT_SMALL,
                                       fg=FG_DIM, bg=BG_DARK, width=6, anchor="center")
        self._diff_pos_lbl.pack(side="right")
        tk.Button(mode_row, text="◀ 前の差異", font=FONT_SMALL,
                  bg=BG_INPUT, fg=FG_TEXT, relief="flat", bd=0,
                  padx=6, pady=2, cursor="hand2",
                  command=self._goto_prev_diff).pack(side="right", padx=(8, 0))

        # 凡例
        legend_row = tk.Frame(right, bg=BG_DARK)
        legend_row.pack(fill="x", pady=(0, 4))
        self._legend_same_lbls  = []
        self._legend_other_lbls = []
        for bg, fg, txt, group in [
            ("#1a4a1a","#88ff88","  追加  ","same"),
            ("#4a1a1a","#ff8888","  削除  ","same"),
            ("#3a3a00","#cccc44","  変更  ","same"),
            ("#4a2800","#ffaa44","  差異  ","other"),
            (BG_INPUT, FG_DIM,  "  同一  ", "both"),
        ]:
            lbl = tk.Label(legend_row, text=txt, font=FONT_SMALL,
                           fg=fg, bg=bg, padx=6, pady=2)
            lbl.pack(side="left", padx=(0, 4))
            if group == "same":
                self._legend_same_lbls.append(lbl)
            elif group == "other":
                self._legend_other_lbls.append(lbl)

        # ファイル名バーとサイドバイサイド表示
        # ── ファイル名バー ──
        fname_bar = tk.Frame(right, bg=BG_PANEL)
        fname_bar.pack(fill="x")
        self._lbl_fname_a = tk.Label(fname_bar, text="◀ A", font=FONT_SMALL,
                                      fg="#66cccc", bg=BG_PANEL, anchor="w", padx=6)
        self._lbl_fname_a.pack(side="left", fill="x", expand=True)
        self._lbl_fname_b = tk.Label(fname_bar, text="▶ B", font=FONT_SMALL,
                                      fg="#66cc66", bg=BG_PANEL, anchor="w", padx=6)
        self._lbl_fname_b.pack(side="left", fill="x", expand=True)
        # カスタムバー幅分のスペーサー
        tk.Frame(fname_bar, bg=BG_PANEL, width=22).pack(side="right")

        # ── テキストエリア（grid でスクロールバーを確実に表示） ──
        txt_area = tk.Frame(right, bg=BG_DARK)
        txt_area.pack(fill="both", expand=True)
        txt_area.grid_rowconfigure(0, weight=1)
        txt_area.grid_columnconfigure(0, weight=1)   # A側
        txt_area.grid_columnconfigure(1, minsize=4)  # 仕切り線
        txt_area.grid_columnconfigure(2, weight=1)   # B側
        txt_area.grid_columnconfigure(3, minsize=20) # カスタムスクロールバー

        txt_cfg = dict(font=("Courier New", 9), bg=BG_DARK, fg=FG_TEXT,
                       relief="flat", bd=0, wrap="none",
                       selectbackground="#264f78", selectforeground="white")

        # A側フレーム
        fa = tk.Frame(txt_area, bg=BG_DARK)
        fa.grid(row=0, column=0, sticky="nsew")
        fa.grid_rowconfigure(0, weight=1)
        fa.grid_columnconfigure(0, weight=1)
        self._text_a = tk.Text(fa, **txt_cfg)
        hbar_a = tk.Scrollbar(fa, orient="horizontal", bg="#555566",
                               troughcolor=BG_INPUT, width=12)
        self._text_a.grid(row=0, column=0, sticky="nsew")
        hbar_a.grid(row=1, column=0, sticky="ew")
        self._text_a.config(xscrollcommand=hbar_a.set)
        hbar_a.config(command=self._text_a.xview)

        # 仕切り線
        tk.Frame(txt_area, bg="#444444", width=4).grid(
            row=0, column=1, sticky="ns")

        # B側フレーム
        fb = tk.Frame(txt_area, bg=BG_DARK)
        fb.grid(row=0, column=2, sticky="nsew")
        fb.grid_rowconfigure(0, weight=1)
        fb.grid_columnconfigure(0, weight=1)
        self._text_b = tk.Text(fb, **txt_cfg)
        hbar_b = tk.Scrollbar(fb, orient="horizontal", bg="#555566",
                               troughcolor=BG_INPUT, width=12)
        self._text_b.grid(row=0, column=0, sticky="nsew")
        hbar_b.grid(row=1, column=0, sticky="ew")
        self._text_b.config(xscrollcommand=hbar_b.set)
        hbar_b.config(command=self._text_b.xview)

        # カスタムスクロールバー（差分マーカー内蔵）← txt_area の列3に配置
        self._custom_vbar = tk.Canvas(txt_area, width=20, bg=BG_INPUT,
                                       highlightthickness=1,
                                       highlightbackground="#555566",
                                       cursor="hand2")
        self._custom_vbar.grid(row=0, column=3, sticky="ns")
        self._vbar_thumb = None   # 現在のサムの座標 (y0, y1)
        self._vbar_view  = (0.0, 1.0)  # (first, last)
        self._diff_map_blocks = []

        # マウスイベント
        def _vbar_click(e):
            h = self._custom_vbar.winfo_height()
            if h == 0:
                return
            ratio = e.y / h
            for t in (self._text_a, self._text_b):
                t.yview_moveto(ratio)
            # クリック位置に最も近い差異ブロックにインデックスを合わせる
            blocks = getattr(self, "_diff_map_blocks", [])
            if blocks:
                best_idx, best_dist = 0, float("inf")
                for i, (rs, re, _) in enumerate(blocks):
                    dist = abs((rs + re) / 2 - ratio)
                    if dist < best_dist:
                        best_dist, best_idx = dist, i
                self._diff_nav_idx = best_idx
                self._diff_pos_lbl.config(
                    text=f"{best_idx+1}/{len(blocks)}")
        def _vbar_drag(e):
            _vbar_click(e)
        self._custom_vbar.bind("<Button-1>",        _vbar_click)
        self._custom_vbar.bind("<B1-Motion>",       _vbar_drag)
        self._custom_vbar.bind("<Configure>",
            lambda e: self._redraw_vbar())
        self._text_a.config(yscrollcommand=self._on_yscroll)
        self._text_b.config(yscrollcommand=self._on_yscroll)

        # grid の列幅を txt_area に反映（A:B = 1:1）
        txt_area.grid_columnconfigure(0, weight=1)
        txt_area.grid_columnconfigure(2, weight=1)

        # タグ設定（selectbackground で選択時も色がわかる）
        SEL_BG = "#4466aa"  # 選択時の背景（青寄り）
        for t in (self._text_a, self._text_b):
            t.tag_configure("add",   background="#1a4a1a", foreground="#88ff88",
                            selectbackground=SEL_BG)
            t.tag_configure("del",   background="#4a1a1a", foreground="#ff8888",
                            selectbackground=SEL_BG)
            t.tag_configure("chg",   background="#3a3a00", foreground="#cccc44",
                            selectbackground=SEL_BG)
            t.tag_configure("diff",  background="#4a2800", foreground="#ffaa44",
                            selectbackground=SEL_BG)
            t.tag_configure("equal", foreground="#aaaaaa",
                            selectbackground=SEL_BG)
            t.tag_configure("lnum",  foreground="#668899",
                            background="#1a1a2a")

        # 編集ブロック（Ctrl系は通過させてコピーを許可）
        def _block(e):
            if e.state & 0x4:
                return
            return "break"
        self._text_a.bind("<Key>", _block)
        self._text_b.bind("<Key>", _block)

        # ドラッグ＆ドロップ対応（tkinterdnd2 が必要）
        self._setup_dnd()

        # マウスホイールで両テキストを同期スクロール
        def _wheel(e):
            delta = -1 if e.delta > 0 else 1
            for t in (self._text_a, self._text_b):
                t.yview_scroll(delta, "units")
            return "break"
        for t in (self._text_a, self._text_b):
            t.bind("<MouseWheel>", _wheel)

        # 右クリックメニュー
        def _show_menu(e):
            menu = tk.Menu(self.win, tearoff=0,
                           bg=BG_INPUT, fg=FG_TEXT,
                           activebackground="#00809F",
                           activeforeground="white",
                           font=FONT_SMALL)
            w = e.widget
            def _copy():
                try:
                    sel = w.get(tk.SEL_FIRST, tk.SEL_LAST)
                    # 行番号プレフィックス "    1│ " を除去
                    import re as _re
                    cleaned = _re.sub(r'^\s*\d+│\s?', '', sel, flags=_re.MULTILINE)
                    self.win.clipboard_clear()
                    self.win.clipboard_append(cleaned)
                except tk.TclError:
                    pass
            def _select_all():
                w.tag_add(tk.SEL, "1.0", "end")
            menu.add_command(label="コピー (Ctrl+C)",     command=_copy)
            menu.add_command(label="すべて選択 (Ctrl+A)", command=_select_all)
            try:
                menu.tk_popup(e.x_root, e.y_root)
            finally:
                menu.grab_release()

        # Ctrl+C も行番号除去でコピー
        def _ctrl_copy(e):
            w = e.widget
            try:
                sel = w.get(tk.SEL_FIRST, tk.SEL_LAST)
                import re as _re
                cleaned = _re.sub(r'^\s*\d+│\s?', '', sel, flags=_re.MULTILINE)
                self.win.clipboard_clear()
                self.win.clipboard_append(cleaned)
            except tk.TclError:
                pass
            return "break"

        for t in (self._text_a, self._text_b):
            t.bind("<Button-3>",  _show_menu)
            t.bind("<Control-c>", _ctrl_copy)
            t.bind("<Control-C>", _ctrl_copy)

    # ──────────────────────────────────────────
    # タブ切り替え
    # ──────────────────────────────────────────
    def _switch_tab(self, key: str):
        self._current_tab = key
        for k, b in self._tab_btns.items():
            b.config(bg="#00809F" if k == key else BG_INPUT,
                     fg="white" if k == key else FG_DIM)
        if key == "log":
            # ログ差分は常に「差異のみ」モード・凡例も更新
            self._diff_mode.set("other")
            self._mode_lbl.config(text="差異のみ（ログ比較）", fg=FG_YELLOW)
            for lbl in self._legend_same_lbls:
                lbl.pack_forget()
            for lbl in self._legend_other_lbls:
                lbl.pack(side="left", padx=(0, 4))
        else:
            self._mode_lbl.config(text="（機器選択後に自動判定）", fg=FG_DIM)
            # コンフィグタブに戻ったら凡例を同機種表示に戻す
            for lbl in self._legend_same_lbls:
                lbl.pack(side="left", padx=(0, 4))
            for lbl in self._legend_other_lbls:
                lbl.pack_forget()
        self._load_device_lists()
        self._clear_diff()

    # ──────────────────────────────────────────
    # 機器リスト読み込み
    # ──────────────────────────────────────────
    def _base_dir(self) -> Path:
        for k, _, d in self.TABS:
            if k == self._current_tab:
                return d
        return CONFIGS_DIR

    def _filter_dev_list(self, query: str, dev_lb, paths_attr: str):
        """検索クエリで機器リストを絞り込む"""
        q = query.strip().lower()
        if q in ("", "🔍 機器を検索..."):
            q = ""
        paths = getattr(self, paths_attr)
        base = self._base_dir()
        entries = []
        if base.exists():
            for gd in sorted(base.iterdir()):
                if not gd.is_dir():
                    continue
                for dd in sorted(gd.iterdir()):
                    if dd.is_dir() and any(dd.glob("*.txt")):
                        entries.append((f"{gd.name} / {dd.name}", dd))

        dev_lb.delete(0, "end")
        paths.clear()
        i = 0
        for label, path in entries:
            if q and q not in label.lower():
                continue
            dev_lb.insert("end", label)
            paths[i] = path
            i += 1

    def _load_device_lists(self):
        base = self._base_dir()
        entries = []
        if base.exists():
            for gd in sorted(base.iterdir()):
                if not gd.is_dir():
                    continue
                for dd in sorted(gd.iterdir()):
                    if dd.is_dir() and any(dd.glob("*.txt")):
                        entries.append((f"{gd.name} / {dd.name}", dd))

        for lb, paths in [(self._dev_a_lb, self._dev_paths_a),
                           (self._dev_b_lb, self._dev_paths_b)]:
            lb.delete(0, "end")
            paths.clear()
            for i, (label, path) in enumerate(entries):
                lb.insert("end", label)
                paths[i] = path

    def _on_dev_select(self, dev_lb, paths_attr, file_lb, sel_lbl, newest: bool):
        sel = dev_lb.curselection()
        if not sel:
            return
        paths = getattr(self, paths_attr)
        dev_dir = paths.get(sel[0])
        if not dev_dir:
            return
        files = sorted(dev_dir.glob("*.txt"), reverse=True)
        file_lb.delete(0, "end")
        for f in files:
            file_lb.insert("end", f.name)
        if files:
            idx = 0 if newest else (1 if len(files) >= 2 else 0)
            file_lb.selection_set(idx)
            file_lb.see(idx)
            sel_lbl.config(text=files[idx].name, fg=FG_TEXT)
        # リストから選択したらドロップパスをクリア
        if paths_attr == "_dev_paths_a":
            self._dropped_path_a = None
        else:
            self._dropped_path_b = None
        if self._current_tab == "config":
            self._auto_detect_mode()

    def _on_file_select(self, file_lb, sel_lbl, paths_attr):
        sel = file_lb.curselection()
        if sel:
            sel_lbl.config(text=file_lb.get(sel[0]), fg=FG_TEXT)
        # ファイルリストから選択したらドロップパスをクリア
        if paths_attr == "_dev_paths_a":
            self._dropped_path_a = None
        else:
            self._dropped_path_b = None

    # ──────────────────────────────────────────
    # 同機種 / 異機種 自動判定
    # ──────────────────────────────────────────
    def _auto_detect_mode(self):
        sel_a = self._dev_a_lb.curselection()
        sel_b = self._dev_b_lb.curselection()
        if not sel_a or not sel_b:
            return
        pa = self._dev_paths_a.get(sel_a[0])
        pb = self._dev_paths_b.get(sel_b[0])
        if not pa or not pb:
            return
        # 機器名を表示用に整形（フォルダ名から device_name 部分を取り出す）
        name_a = self._dev_a_lb.get(sel_a[0])  # "グループ / フォルダ名"
        name_b = self._dev_b_lb.get(sel_b[0])
        short_a = name_a.split(" / ")[-1]  # フォルダ名部分
        short_b = name_b.split(" / ")[-1]
        if pa == pb:
            self._diff_mode.set("same")
            self._mode_lbl.config(
                text=f"同一機器（{short_a}）  追加=緑 / 削除=赤 / 変更=黄",
                fg=FG_CYAN)
            for lbl in self._legend_same_lbls:
                lbl.pack(side="left", padx=(0, 4))
            for lbl in self._legend_other_lbls:
                lbl.pack_forget()
        else:
            self._diff_mode.set("other")
            self._mode_lbl.config(
                text=f"別機器  A:{short_a}  ／  B:{short_b}  差異=橙",
                fg=FG_YELLOW)
            for lbl in self._legend_same_lbls:
                lbl.pack_forget()
            for lbl in self._legend_other_lbls:
                lbl.pack(side="left", padx=(0, 4))

    # ──────────────────────────────────────────
    # スクロール同期
    # ──────────────────────────────────────────
    def _redraw_vbar(self):
        """カスタムスクロールバーを再描画（差分マーカー＋透明サム）"""
        c = self._custom_vbar
        c.delete("all")
        h = c.winfo_height()
        w = c.winfo_width()
        if h == 0 or w == 0:
            return

        # 差分マーカーを先に描画（サムが上に重なる）
        tag_colors = {"add": "#88ff88", "del": "#ff8888",
                      "chg": "#cccc44", "diff": "#ffaa44"}
        for rs, re, tag in self._diff_map_blocks:
            color = tag_colors.get(tag)
            if not color:
                continue
            y0 = int(rs * h)
            y1 = max(y0 + 3, int(re * h))
            c.create_rectangle(2, y0, w-2, y1, fill=color, outline="")

        # サムをstippleで半透明描画（位置がわかり、マーカーも透ける）
        first, last = self._vbar_view
        ty0 = int(first * h)
        ty1 = max(ty0 + 10, int(last * h))
        c.create_rectangle(1, ty0, w-1, ty1,
                            fill="#8888bb", outline="#aaaadd",
                            stipple="gray50", width=1)

    def _setup_dnd(self):
        """tkinterdnd2 が利用可能な場合にDnDを設定する"""
        try:
            from tkinterdnd2 import DND_FILES
        except ImportError:
            # tkinterdnd2 未インストール時はスキップ
            return

        def _drop_a(e):
            self._load_dropped_file(e.data, "A")
        def _drop_b(e):
            self._load_dropped_file(e.data, "B")

        for widget in (self._text_a, self._lbl_fname_a):
            try:
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", _drop_a)
            except Exception:
                pass

        for widget in (self._text_b, self._lbl_fname_b):
            try:
                widget.drop_target_register(DND_FILES)
                widget.dnd_bind("<<Drop>>", _drop_b)
            except Exception:
                pass

    # ──────────────────────────────────────────
    # 差異ナビゲーション
    # ──────────────────────────────────────────
    def _goto_next_diff(self):
        """次の差異ブロックへジャンプ"""
        self._goto_diff(direction=1)

    def _goto_prev_diff(self):
        """前の差異ブロックへジャンプ"""
        self._goto_diff(direction=-1)

    def _goto_diff(self, direction: int):
        blocks = getattr(self, "_diff_map_blocks", [])
        if not blocks:
            return
        cur_idx = getattr(self, "_diff_nav_idx", -1)
        cur_idx = (cur_idx + direction) % len(blocks)
        self._diff_nav_idx = cur_idx

        rs, re, _ = blocks[cur_idx]
        for t in (self._text_a, self._text_b):
            t.yview_moveto(rs)
        self._vbar_view = (rs, min(rs + (re - rs + 0.05), 1.0))
        self._redraw_vbar()

        total = len(blocks)
        self._diff_pos_lbl.config(text=f"{cur_idx+1}/{total}")

    # ──────────────────────────────────────────
    # ファイル読み込み（文字コード自動検出）
    # ──────────────────────────────────────────
    @staticmethod
    def _read_file_auto(path: Path) -> str:
        """文字コードを自動検出してファイルを読み込む。
        BOM → chardet → UTF-8 → CP932 の順で試行。
        """
        raw = path.read_bytes()

        # BOM チェック
        for bom, enc in [(b'\xef\xbb\xbf', 'utf-8-sig'),
                          (b'\xff\xfe', 'utf-16-le'),
                          (b'\xfe\xff', 'utf-16-be')]:
            if raw.startswith(bom):
                return raw.decode(enc, errors="replace")

        # chardet で推定
        try:
            import chardet
            det = chardet.detect(raw)
            enc = det.get("encoding") or "utf-8"
            confidence = det.get("confidence", 0)
            if confidence > 0.7 and enc:
                return raw.decode(enc, errors="replace")
        except ImportError:
            pass

        # UTF-8 → CP932（Shift-JIS）の順で試行
        for enc in ("utf-8", "cp932", "euc-jp", "latin-1"):
            try:
                return raw.decode(enc)
            except (UnicodeDecodeError, LookupError):
                continue

        return raw.decode("utf-8", errors="replace")

    def _load_dropped_file(self, data: str, side: str):
        """ドロップされたファイルを読み込んで該当側だけ更新する"""
        path_str = data.strip().strip("{}")
        path = Path(path_str)
        if not path.exists() or not path.is_file():
            return

        try:
            content = self._read_file_auto(path)
        except Exception as e:
            messagebox.showerror("読込エラー", str(e), parent=self.win)
            return

        lines = content.splitlines()
        target  = self._text_a  if side == "A" else self._text_b
        lbl     = self._lbl_fname_a if side == "A" else self._lbl_fname_b
        sel_lbl = self._sel_a_lbl   if side == "A" else self._sel_b_lbl
        prefix  = "◀ A" if side == "A" else "▶ B"

        lbl.config(text=f"{prefix}: {path.name}")
        sel_lbl.config(text=path.name, fg=FG_TEXT)

        # 該当側だけクリアして書き込む
        target.delete("1.0", "end")
        for i, line in enumerate(lines, 1):
            target.insert("end", f"{i:5d}│", "lnum")
            target.insert("end", line + "\n")
        target.see("1.0")

        # ドロップパスを保持（差分表示で使えるよう）
        if side == "A":
            self._dropped_path_a = path
        else:
            self._dropped_path_b = path

        # ドロップ時は常に「差異のみ」モードに自動切替
        self._diff_mode.set("other")
        self._mode_lbl.config(text="差異のみ（ドロップファイル比較）", fg=FG_YELLOW)
        for lbl in self._legend_same_lbls:
            lbl.pack_forget()
        for lbl in self._legend_other_lbls:
            lbl.pack(side="left", padx=(0, 4))

        # 両側ともファイルが入っていたら自動で差分表示
        pa = getattr(self, "_dropped_path_a", None)
        pb = getattr(self, "_dropped_path_b", None)
        if pa and pb:
            self._show_diff()
        else:
            self._diff_header.config(
                text=f"📄 {side}: {path.name}　　{len(lines)} 行  "
                     f"─ もう一方もドロップしてください")

    def _draw_diffmap(self, total_lines: int, blocks: list):
        """差分マップデータを更新して再描画"""
        self._diff_map_blocks = []
        if total_lines == 0:
            self._redraw_vbar()
            return
        tag_colors = {"add": "#88ff88", "del": "#ff8888",
                      "chg": "#cccc44", "diff": "#ffaa44"}
        for ls, le, tag in blocks:
            if tag not in tag_colors:
                continue
            rs = (ls - 1) / total_lines
            re = le       / total_lines
            self._diff_map_blocks.append((rs, re, tag))
        self._redraw_vbar()

    def _on_yscroll(self, first, last):
        """テキストウィジェットのスクロール位置変更 → 両方を同期＋バー更新"""
        first, last = float(first), float(last)
        self._vbar_view = (first, last)
        for t in (self._text_a, self._text_b):
            t.yview_moveto(first)
        self._redraw_vbar()

    def _on_vscroll(self, *args):
        for t in (self._text_a, self._text_b):
            t.yview(*args)

    # ──────────────────────────────────────────
    # ファイル選択ヘルパー
    # ──────────────────────────────────────────
    def _get_file(self, side: str):
        """選択中またはドロップされたファイルの (Path, name) を返す"""
        # ドロップされたファイルを優先
        dropped = getattr(self, f"_dropped_path_{side.lower()}", None)
        if dropped and dropped.exists():
            return dropped, dropped.name

        if side == "A":
            dev_lb, paths, file_lb = (self._dev_a_lb, self._dev_paths_a, self._file_a_lb)
        else:
            dev_lb, paths, file_lb = (self._dev_b_lb, self._dev_paths_b, self._file_b_lb)
        sd = dev_lb.curselection()
        sf = file_lb.curselection()
        if not sd or not sf:
            return None, None
        dev_dir = paths.get(sd[0])
        fname   = file_lb.get(sf[0])
        return (dev_dir / fname if dev_dir else None), fname

    # ──────────────────────────────────────────
    # 差分表示
    # ──────────────────────────────────────────
    def _show_diff(self):
        import difflib
        # 差分表示直前に自動判定を再実行
        if self._current_tab == "config":
            self._auto_detect_mode()

        pa, na = self._get_file("A")
        pb, nb = self._get_file("B")
        if not pa or not pb:
            messagebox.showwarning("選択不足",
                "A・B両方の機器とファイルを選択してください", parent=self.win)
            return
        try:
            la = self._read_file_auto(pa).splitlines()
            lb = self._read_file_auto(pb).splitlines()
        except Exception as e:
            messagebox.showerror("読込エラー", str(e), parent=self.win)
            return

        self._lbl_fname_a.config(text=f"◀ A: {na}")
        self._lbl_fname_b.config(text=f"▶ B: {nb}")

        opcodes = difflib.SequenceMatcher(None, la, lb, autojunk=False).get_opcodes()
        mode = self._diff_mode.get()
        add_n = sum(b2-b1 for t,_,_,b1,b2 in opcodes if t in ("insert","replace"))
        del_n = sum(a2-a1 for t,a1,a2,_,_ in opcodes if t in ("delete","replace"))
        chg_word = "差異" if mode == "other" else "変更"
        self._diff_header.config(
            text=f"A:{len(la)}行  B:{len(lb)}行  {chg_word}:+{add_n}/-{del_n}")

        for t in (self._text_a, self._text_b):
            t.delete("1.0", "end")

        def ins(w, text, tag, n):
            w.insert("end", f"{n:5d}│", "lnum")
            w.insert("end", text + "\n", tag)
        def blank(w):
            w.insert("end", "      │\n", "lnum")

        map_blocks = []   # 差分マップ用 [(line_start, line_end, tag)]
        cur_line = 1      # 表示上の行番号（空白行込み）

        for tag, a1, a2, b1, b2 in opcodes:
            if tag == "equal":
                n = a2 - a1
                for i, (ra, rb) in enumerate(zip(la[a1:a2], lb[b1:b2])):
                    ins(self._text_a, ra, "equal", a1+i+1)
                    ins(self._text_b, rb, "equal", b1+i+1)
                cur_line += n
            elif tag == "replace":
                t_tag = "diff" if mode == "other" else "chg"
                n = max(a2-a1, b2-b1)
                map_blocks.append((cur_line, cur_line + n - 1, t_tag))
                for i in range(n):
                    ra = la[a1+i] if a1+i < a2 else None
                    rb = lb[b1+i] if b1+i < b2 else None
                    ins(self._text_a, ra, t_tag, a1+i+1) if ra is not None else blank(self._text_a)
                    ins(self._text_b, rb, t_tag, b1+i+1) if rb is not None else blank(self._text_b)
                cur_line += n
            elif tag == "delete":
                t_tag = "diff" if mode == "other" else "del"
                n = a2 - a1
                map_blocks.append((cur_line, cur_line + n - 1, t_tag))
                for i, r in enumerate(la[a1:a2]):
                    ins(self._text_a, r, t_tag, a1+i+1)
                    blank(self._text_b)
                cur_line += n
            elif tag == "insert":
                t_tag = "diff" if mode == "other" else "add"
                n = b2 - b1
                map_blocks.append((cur_line, cur_line + n - 1, t_tag))
                for i, r in enumerate(lb[b1:b2]):
                    blank(self._text_a)
                    ins(self._text_b, r, t_tag, b1+i+1)
                cur_line += n

        total_display_lines = cur_line - 1
        for t in (self._text_a, self._text_b):
            t.see("1.0")

        # ナビゲーションリセット
        self._diff_nav_idx = -1
        diff_block_count = len(map_blocks)
        self._diff_pos_lbl.config(
            text=f"0/{diff_block_count}" if diff_block_count else "")

        # 差分マップを描画（少し遅延させてウィジェットサイズが確定してから）
        self.win.after(50, lambda: self._draw_diffmap(
            total_display_lines, map_blocks))

    # ──────────────────────────────────────────
    # ファイル内容表示
    # ──────────────────────────────────────────
    def _show_file(self, side: str):
        path, name = self._get_file(side)
        if not path:
            messagebox.showwarning("選択不足",
                f"ファイル{side}を選択してください", parent=self.win)
            return
        try:
            lines = self._read_file_auto(path).splitlines()
        except Exception as e:
            messagebox.showerror("読込エラー", str(e), parent=self.win)
            return
        target = self._text_a if side == "A" else self._text_b
        other  = self._text_b if side == "A" else self._text_a
        self._diff_header.config(text=f"📄 {side}: {name}  {len(lines)}行")
        for t in (self._text_a, self._text_b):
            t.delete("1.0", "end")
        for i, line in enumerate(lines, 1):
            target.insert("end", f"{i:5d}│", "lnum")
            target.insert("end", line + "\n")
        other.insert("end", "（表示なし）\n", "lnum")
        target.see("1.0")

    # ──────────────────────────────────────────
    # クリア
    # ──────────────────────────────────────────
    def _clear_diff(self):
        self._diff_header.config(text="")
        self._lbl_fname_a.config(text="◀ A")
        self._lbl_fname_b.config(text="▶ B")
        for t in (self._text_a, self._text_b):
            t.delete("1.0", "end")
        for lb in (self._file_a_lb, self._file_b_lb):
            lb.delete(0, "end")
        for lbl in (self._sel_a_lbl, self._sel_b_lbl):
            lbl.config(text="（未選択）", fg=FG_DIM)
        self._dropped_path_a = None
        self._dropped_path_b = None
        # タブに応じてモードと凡例を初期化
        if self._current_tab == "log":
            self._diff_mode.set("other")
            self._mode_lbl.config(text="差異のみ（ログ比較）", fg=FG_YELLOW)
            for lbl in self._legend_same_lbls:
                lbl.pack_forget()
            for lbl in self._legend_other_lbls:
                lbl.pack(side="left", padx=(0, 4))
        else:
            self._diff_mode.set("same")
            self._mode_lbl.config(text="（機器選択後に自動判定）", fg=FG_DIM)
            for lbl in self._legend_same_lbls:
                lbl.pack(side="left", padx=(0, 4))
            for lbl in self._legend_other_lbls:
                lbl.pack_forget()


# ============================================================
# 自動アップデート (GitHub Releases)
# ============================================================
class AutoUpdater:
    """GitHub Releases API を使って新バージョンを確認・ダウンロードする。

    使い方:
        updater = AutoUpdater(root, toolbar_frame)
        updater.check_async()  # バックグラウンドで確認
    """

    API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"

    def __init__(self, root: tk.Tk, toolbar: tk.Frame):
        self._root    = root
        self._toolbar = toolbar
        self._btn     = None   # 「新バージョンあり」ボタン

    # ── バックグラウンド確認 ──────────────────────────
    def check_async(self):
        threading.Thread(target=self._check, daemon=True).start()

    def _check(self):
        try:
            import urllib.request, json
            req = urllib.request.Request(
                self.API_URL,
                headers={"User-Agent": f"net-counter/{VERSION}",
                         "Accept": "application/vnd.github+json"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read())

            latest_tag  = data.get("tag_name", "").lstrip("v")
            self._release_data = data

            # スキップ済みバージョンは通知しない
            skip = self._load_skip_version()
            if latest_tag == skip:
                return

            if self._is_newer(latest_tag):
                self._root.after(0, lambda: self._show_update_button(latest_tag))
        except Exception:
            pass

    @staticmethod
    def _skip_file() -> Path:
        return CONFIG_DIR / "skip_version.txt"

    @staticmethod
    def _load_skip_version() -> str:
        try:
            return AutoUpdater._skip_file().read_text().strip()
        except Exception:
            return ""

    @staticmethod
    def _save_skip_version(ver: str):
        try:
            CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            AutoUpdater._skip_file().write_text(ver)
        except Exception:
            pass  # ネットワーク不可・レート制限等は無視

    @staticmethod
    def _is_newer(remote: str) -> bool:
        """バージョン文字列を比較して remote > local なら True"""
        def to_tuple(v):
            try:
                return tuple(int(x) for x in v.split("."))
            except Exception:
                return (0,)
        return to_tuple(remote) > to_tuple(VERSION)

    # ── ツールバーに通知ボタンを追加 ─────────────────
    def _show_update_button(self, latest: str):
        if self._btn:
            # すでにボタンがある場合はテキストだけ更新
            self._btn.config(text=f"⬆ v{latest} へアップデート",
                             command=lambda: self._show_update_dialog(latest))
            return
        self._btn = tk.Button(
            self._toolbar,
            text=f"⬆ v{latest} へアップデート",
            font=FONT_SMALL, bg="#cc6600", fg="white",
            relief="flat", bd=0, padx=10, pady=4,
            cursor="hand2", activebackground="#aa4400",
            command=lambda: self._show_update_dialog(latest))
        self._btn.pack(side="left", padx=(8, 0))

    # ── アップデートダイアログ ─────────────────────────
    def _show_update_dialog(self, latest: str):
        data = getattr(self, "_release_data", {})
        notes = data.get("body", "（リリースノートなし）") or "（リリースノートなし）"
        is_exe = getattr(_sys, "frozen", False)

        win = tk.Toplevel(self._root)
        win.title(f"アップデート v{VERSION} → v{latest}")
        win.configure(bg=BG_DARK)
        win.geometry("520x420")
        win.resizable(True, True)

        tk.Label(win, text=f"🆕  v{latest} が利用可能です",
                 font=FONT_HDR, fg=FG_CYAN, bg=BG_DARK).pack(pady=(16, 4))

        # exe版の場合は注意メッセージを表示
        if is_exe:
            tk.Label(win,
                     text="※ exe版をご利用中です。GitHubのリリースページから\n"
                          "   最新ZIPをダウンロードして上書き展開してください。",
                     font=FONT_SMALL, fg=FG_YELLOW, bg=BG_DARK).pack(pady=(0, 8))

        tk.Label(win, text="リリースノート:", font=FONT_SMALL,
                 fg=FG_DIM, bg=BG_DARK).pack(anchor="w", padx=16)
        txt = tk.Text(win, font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                      relief="flat", bd=0, wrap="word", height=12)
        txt.pack(fill="both", expand=True, padx=16, pady=(2, 12))
        txt.insert("1.0", notes)
        txt.config(state="disabled")

        btn_row = tk.Frame(win, bg=BG_DARK)
        btn_row.pack(fill="x", padx=16, pady=(0, 16))

        if is_exe:
            # exe版: リリースページを開くだけ
            tk.Button(btn_row, text="🌐 GitHubリリースページを開く",
                      font=FONT_MONO, bg="#00809F", fg="white",
                      relief="flat", bd=0, padx=12, pady=6, cursor="hand2",
                      activebackground="#006070",
                      command=lambda: [
                          webbrowser.open(data.get("html_url",
                              f"https://github.com/{GITHUB_REPO}/releases")),
                          win.destroy()
                      ]).pack(side="left")
        else:
            # py版: 自動ダウンロード
            tk.Button(btn_row, text="⬆ ダウンロードして更新",
                      font=FONT_MONO, bg="#00809F", fg="white",
                      relief="flat", bd=0, padx=12, pady=6, cursor="hand2",
                      activebackground="#006070",
                      command=lambda: self._do_update(win, data)).pack(side="left")
            tk.Button(btn_row, text="GitHubで確認",
                      font=FONT_SMALL, bg=BG_INPUT, fg=FG_TEXT,
                      relief="flat", bd=0, padx=8, pady=6, cursor="hand2",
                      command=lambda: webbrowser.open(
                          data.get("html_url",
                              f"https://github.com/{GITHUB_REPO}/releases")
                      )).pack(side="left", padx=(8, 0))

        tk.Button(btn_row, text="後で", font=FONT_SMALL,
                  bg=BG_INPUT, fg=FG_DIM,
                  relief="flat", bd=0, padx=8, pady=6, cursor="hand2",
                  command=win.destroy).pack(side="right")
        tk.Button(btn_row, text="このバージョンをスキップ", font=FONT_SMALL,
                  bg=BG_INPUT, fg=FG_DIM,
                  relief="flat", bd=0, padx=8, pady=6, cursor="hand2",
                  command=lambda: [self._save_skip_version(latest),
                                   win.destroy(),
                                   self._btn and self._btn.destroy()
                                   ]).pack(side="right", padx=(0, 4))

    # ── ダウンロード＆置換 ─────────────────────────────
    def _do_update(self, win: tk.Toplevel, data: dict):
        """net_counter.py アセットを探してダウンロード→置換→再起動"""
        # アセット一覧から net_counter.py を探す
        assets = data.get("assets", [])
        py_url = next(
            (a["browser_download_url"] for a in assets
             if a["name"] == "net_counter.py"),
            None)

        if not py_url:
            # .py アセットがなければ GitHub のリリースページを開く
            messagebox.showinfo(
                "アップデート",
                "net_counter.py アセットが見つかりませんでした。\n"
                "GitHubのリリースページから手動でダウンロードしてください。",
                parent=win)
            webbrowser.open(data.get("html_url",
                            f"https://github.com/{GITHUB_REPO}/releases"))
            return

        win.destroy()

        # プログレスダイアログ
        prog_win = tk.Toplevel(self._root)
        prog_win.title("ダウンロード中...")
        prog_win.configure(bg=BG_DARK)
        prog_win.transient(self._root)
        prog_win.geometry("360x100")
        prog_win.resizable(False, False)
        tk.Label(prog_win, text="ダウンロード中...", font=FONT_MONO,
                 fg=FG_TEXT, bg=BG_DARK).pack(pady=(20, 4))
        prog = ttk.Progressbar(prog_win, mode="indeterminate")
        prog.pack(fill="x", padx=24)
        prog.start()

        def _download():
            try:
                import urllib.request, shutil, sys
                current = Path(__file__).resolve()
                backup  = current.with_suffix(".py.bak")

                # ダウンロード
                tmp = current.with_suffix(".py.tmp")
                urllib.request.urlretrieve(py_url, tmp)

                # バックアップ → 置換
                shutil.copy2(current, backup)
                shutil.move(str(tmp), str(current))

                self._root.after(0, lambda: _done(backup))
            except Exception as e:
                self._root.after(0, lambda: _error(str(e)))

        def _done(backup: Path):
            prog_win.destroy()
            ans = messagebox.askyesno(
                "更新完了",
                f"net_counter.py を更新しました。\n"
                f"バックアップ: {backup.name}\n\n"
                "今すぐ再起動しますか？",
                parent=self._root)
            if ans:
                import subprocess, sys
                _release_single_instance()  # 再起動先がMutexを取得できるように解放
                subprocess.Popen([sys.executable, str(Path(__file__).resolve())])
                self._root.destroy()

        def _error(msg: str):
            prog_win.destroy()
            messagebox.showerror("更新失敗", f"ダウンロードエラー:\n{msg}",
                                  parent=self._root)

        threading.Thread(target=_download, daemon=True).start()


def main():
    # 高DPIでぼやけないようにDPI対応にする（root生成より前に呼ぶ必要がある）
    _enable_dpi_awareness()
    # タスクバーが本アプリのアイコンを使うようにする
    _set_app_user_model_id()

    # 二重起動防止（既に起動中なら既存ウィンドウを前面に出して終了）
    if not _acquire_single_instance():
        _focus_existing_window()
        try:
            _r = tk.Tk()
            _r.withdraw()
            messagebox.showinfo(APP_TITLE, "既に起動しています。")
            _r.destroy()
        except Exception:
            pass
        return

    # tkinterdnd2 が使える場合は DnD 対応の Tk を使う
    try:
        from tkinterdnd2 import TkinterDnD
        root = TkinterDnD.Tk()
    except Exception:
        root = tk.Tk()

    # 全ダイアログ(Toplevel)のタイトルバーを自動ダーク化するフックを設置
    _install_dark_titlebar_hook()

    # 起動直後のタイトルバー白対策:
    # 構築中はウィンドウを隠し、ダーク適用後に表示することで初回描画から黒くする
    try:
        root.withdraw()
    except Exception:
        pass

    # アイコン設定（exe同梱 _internal / exe直下 / スクリプト同階層 の .ico を探索）
    ico = _find_app_icon()
    try:
        if ico:
            root.iconbitmap(str(ico))
    except Exception:
        pass
    # タスクバー用に高解像アイコンも設定（高DPIでもぼやけないように）
    try:
        if ico:
            from PIL import Image as _PImg, ImageTk as _PImgTk
            _im = _PImg.open(str(ico))
            try:
                _im = _im.convert("RGBA")
            except Exception:
                pass
            _photo = _PImgTk.PhotoImage(_im)
            root.iconphoto(True, _photo)
            root._icon_photo_ref = _photo  # GC防止のため参照を保持
    except Exception:
        pass

    # 起動引数 --tray / --minimized: 最初からタスクトレイに格納して起動
    #（pystray が無い/トレイ生成失敗時は通常表示にフォールバックし、見失いを防止）
    _start_in_tray = any(
        a.lower() in ("--tray", "--minimized", "/tray", "/min")
        for a in _sys.argv[1:]
    )

    app = NetCounterApp(root)

    if _start_in_tray and HAS_PYSTRAY and getattr(app, "_tray_icon", None):
        # トレイ常駐起動: ウィンドウは表示せず withdraw のまま mainloop へ
        try:
            _dark_titlebar(root)
        except Exception:
            pass
    else:
        # 通常表示（ダークタイトルバーを確実に適用してから表示）
        try:
            _dark_titlebar(root)
            root.deiconify()
            # withdraw中に設定したズーム状態を表示後に確実に再適用
            if getattr(app, "_want_zoomed", False):
                try:
                    root.state("zoomed")
                except Exception:
                    pass
            root.after(0, lambda: _dark_titlebar(root))   # 表示直後にも再適用
        except Exception:
            try:
                root.deiconify()
            except Exception:
                pass

    root.mainloop()


if __name__ == "__main__":
    main()
