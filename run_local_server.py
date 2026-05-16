from __future__ import annotations

import sys
import traceback
from pathlib import Path


LOG_PATH = Path(__file__).with_name("server8000.out")


def _console(message: str) -> None:
    stream = getattr(sys, "__stdout__", None)
    if stream is None:
        return
    try:
        print(message, file=stream, flush=True)
    except Exception:
        pass


def main() -> None:
    _console("正在启动达人营销管理台：http://127.0.0.1:8000/")
    _console("保持此 PowerShell 窗口打开；按 Ctrl+C 停止。运行日志写入 server8000.out。")
    with LOG_PATH.open("a", encoding="utf-8") as log:
        sys.stdout = log
        sys.stderr = log
        try:
            from ui_app import run_server

            run_server(host="127.0.0.1", port=8000)
        except Exception:
            traceback.print_exc()
            _console("启动失败，详情请查看 server8000.out。")
            raise
        finally:
            _console("服务器已停止。")


if __name__ == "__main__":
    main()
