"""CLI 入口。退出码：0 完整分析，1 降级分析，2 错误或无崩溃记录"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from analyzer.formatter import format_debug_info, format_report, setup_console_encoding
from analyzer.report_loader import ZipOpenError
from pipeline import Pipeline, PipelineResult

_DEFAULT_REPORTS_DIR = os.path.join(os.environ.get("APPDATA", ""), "Ableton", "Live Reports")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="live-crash-analyzer",
        description="在本地分析 Ableton Live 崩溃报告，识别崩溃记录和可能的触发者。",
    )
    parser.add_argument("zip_path", nargs="?", default=None,
                        help="Crash Report ZIP 路径（省略时交互选择）")
    parser.add_argument("--cdb", metavar="PATH", default=None,
                        help="指定 cdb.exe 的完整路径")
    parser.add_argument("--no-cdb", action="store_true",
                        help="跳过转储分析，使用可用的 Live 日志和 WER")
    parser.add_argument("--symbols", action="store_true",
                        help="从微软公共服务器下载系统符号（默认不联网）")
    parser.add_argument("--debug", action="store_true",
                        help="显示诊断细节，保留临时文件")
    parser.add_argument("-o", "--output", metavar="FILE", default=None,
                        help="保存报告（UTF-8 BOM）")
    parser.add_argument("--config", metavar="PATH", default=None,
                        help="配置文件路径（默认 %APPDATA%\\live-crash-analyzer\\config.ini）")
    return parser


def choose_zip_interactive() -> Path:
    print("请选择 Ableton Live Crash Report ZIP：")
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        initialdir = _DEFAULT_REPORTS_DIR if os.path.isdir(_DEFAULT_REPORTS_DIR) else "."
        path = filedialog.askopenfilename(
            title="请选择 Ableton Live Crash Report ZIP",
            initialdir=initialdir,
            filetypes=[("Crash Report", "*.zip"), ("所有文件", "*.*")],
        )
        root.destroy()
        if path:
            return Path(path)
    except Exception:
        pass
    raw = input("拖入 ZIP 或输入完整路径，按回车确认：").strip()
    return Path(raw.strip('"'))


def main(argv=None) -> int:
    setup_console_encoding()
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    zip_path = Path(args.zip_path) if args.zip_path else choose_zip_interactive()
    if not zip_path.exists():
        print(f"错误：找不到文件：{zip_path}")
        return 2
    if not zip_path.is_file():
        print(f"错误：不是文件：{zip_path}")
        return 2
    if args.output:
        output_path = Path(args.output)
        try:
            if output_path.exists() and zip_path.samefile(output_path):
                print("错误：输出文件不能覆盖输入 ZIP。")
                return 2
        except OSError as e:
            print(f"错误：无法检查输出路径 {output_path}：{e}")
            return 2

    config_path = Path(args.config) if args.config else None
    cdb_path = Path(args.cdb) if args.cdb else None

    pipeline = Pipeline(
        zip_path=zip_path,
        cdb_path=cdb_path,
        no_cdb=args.no_cdb,
        symbols=args.symbols,
        debug=args.debug,
        config_path=config_path,
    )

    try:
        result: PipelineResult = pipeline.run()
    except ZipOpenError as e:
        print(f"错误：{e}")
        return 2
    except Exception as e:
        print(f"错误：分析失败：{e}")
        if args.debug:
            raise
        return 2

    if not result.records:
        print(format_report([], str(zip_path)))
        print("请检查 ZIP 内是否包含转储、Live 日志或 WER。")
        return 2

    stats = {
        "dump_analyzed": sum(1 for r in result.records if r.evidence.cdb_ok),
        "dump_partial": sum(1 for r in result.records if r.evidence.cdb_partial),
    }
    for r in result.records:
        ev = r.evidence
        if not (ev.cdb_ok or ev.cdb_partial):
            has_wer = ev.faulting_from_wer or ev.exception_code is not None
            key = "wer" if has_wer else "log_only" if ev.log_run else "no_evidence"
            stats[key] = stats.get(key, 0) + 1
    report = format_report(result.records, str(zip_path),
                           stats=stats, global_warnings=result.global_warnings)

    print(report)

    if args.debug:
        print(format_debug_info(pipeline.debug))

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8-sig") as f:
                f.write(report + "\n")
            print(f"\n报告已保存：{args.output}")
        except OSError as e:
            print(f"警告：无法写入输出文件 {args.output}：{e}")

    return 1 if result.degraded else 0


if __name__ == "__main__":
    sys.exit(main())
