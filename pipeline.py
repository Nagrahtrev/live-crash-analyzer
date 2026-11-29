"""读取 ZIP，逐条收集崩溃证据并诊断"""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.crash_detector import detect_crashes
from analyzer.debugger import CdbRunner, discover_cdb
from analyzer.diagnosis import diagnose
from analyzer.dump_analyzer import merge_module_info, parse_cdb_log
from analyzer.log_parser import parse_log
from analyzer.models import CATEGORY_WINDOWS_SYSTEM, CrashRecord
from analyzer.module_analyzer import classify_module, classify_module_info
from analyzer.plugin_detector import build_plugin_index
from analyzer.report_loader import ReportZip, ZipOpenError


@dataclass
class PipelineResult:
    records: List[CrashRecord] = field(default_factory=list)
    global_warnings: List[str] = field(default_factory=list)
    degraded: bool = False
    debug: Dict = field(default_factory=dict)


class Pipeline:

    def __init__(self, zip_path: Path, cdb_path: Optional[Path] = None,
                 no_cdb: bool = False, symbols: bool = False,
                 debug: bool = False, config_path: Optional[Path] = None):
        self.zip_path = Path(zip_path)
        self.cdb_path = cdb_path
        self.no_cdb = no_cdb
        self.symbols = symbols
        self.debug_enabled = debug
        self.config_path = config_path
        self.temp_dir: Optional[Path] = None
        self.debug: Dict = {"steps": [], "records": []}

    def run(self) -> PipelineResult:
        result = PipelineResult()
        result.debug = self.debug
        self.debug["temp_dir"] = None

        try:
            rz = ReportZip(self.zip_path)
            rz.open()
        except ZipOpenError as e:
            raise e

        self.temp_dir = Path(tempfile.mkdtemp(prefix="live_crash_analyzer_"))
        self.debug["temp_dir"] = str(self.temp_dir)
        self.debug["steps"].append(f"打开 ZIP：{self.zip_path}")

        try:
            # 扫描器日志只用于插件索引，不用于关联崩溃会话
            log_runs, scanner_runs = [], []
            for entry in rz.layout.log_entries + rz.layout.plugin_scan_db_entries:
                try:
                    text, enc = rz.read_text(entry)
                    runs = parse_log(text)
                    (log_runs if entry in rz.layout.log_entries else scanner_runs).extend(runs)
                    self.debug["steps"].append(f"解析 {entry}：{len(runs)} 次运行（编码 {enc}）")
                except Exception as e:
                    result.global_warnings.append(f"已跳过 {entry}：{e}")
            plugin_index = build_plugin_index(log_runs + scanner_runs)
            self.debug["steps"].append(f"插件索引：{len(plugin_index)} 个插件")

            records = detect_crashes(rz, log_runs)
            self.debug["steps"].append(f"识别到 {len(records)} 次崩溃")
            if not records:
                result.records = []
                return result

            runner = None
            if any(r.dump_name for r in records) and not self.no_cdb:
                if self.cdb_path and not self.cdb_path.is_file():
                    result.global_warnings.append(
                        f"--cdb 路径不可用：{self.cdb_path}；改用自动查找。")
                cdb = discover_cdb(cli_arg=str(self.cdb_path) if self.cdb_path else None,
                                   config_path=self.config_path)
                if cdb is None:
                    result.global_warnings.append(
                        "未找到 cdb.exe，跳过转储分析。可安装 Microsoft Store 版 WinDbg，"
                        "或用 --cdb 指定路径。")
                    result.degraded = True
                else:
                    runner = CdbRunner(cdb, symbols=self.symbols, workdir=self.temp_dir)
                    self.debug["cdb_path"] = str(cdb)
                    self.debug["steps"].append(f"使用 cdb：{cdb}")
            elif self.no_cdb:
                result.global_warnings.append("--no-cdb：已跳过转储分析。")

            for record in records:
                record_dbg = {"id": record.crash_id}
                self.debug["records"].append(record_dbg)
                try:
                    self._analyze_record(record, rz, runner, plugin_index, result, record_dbg)
                except Exception as e:
                    record.errors.append(f"分析失败：{e}")
                    result.degraded = True
        finally:
            rz.close()
            if not self.debug_enabled and self.temp_dir is not None:
                try:
                    import shutil
                    shutil.rmtree(self.temp_dir, ignore_errors=True)
                except Exception:
                    pass

        result.records = records
        return result

    def _analyze_record(self, record: CrashRecord, rz: ReportZip,
                        runner: Optional[CdbRunner], plugin_index: Dict,
                        result: PipelineResult, record_dbg: Dict) -> None:
        evidence = record.evidence

        if record.dump_name and runner is not None:
            try:
                record.dump_extracted_path = rz.extract_safe(record.dump_name, self.temp_dir)
                self.debug["steps"].append(f"Crash #{record.crash_id}：提取 {record.dump_name}")
            except (ZipOpenError, OSError) as e:
                record.errors.append(f"转储解压失败：{e}")
                result.degraded = True
            if record.dump_extracted_path is not None:
                parsed = self._run_cdb(record, runner, record_dbg)
                if parsed is not None:
                    if parsed.exception_code is not None:
                        evidence.exception_code = parsed.exception_code
                    evidence.exception_name = parsed.exception_name
                    evidence.exception_address = parsed.exception_address
                    evidence.exception_symbol = parsed.exception_symbol
                    evidence.access_type = parsed.access_type
                    evidence.access_address = parsed.access_address
                    if parsed.faulting_module:
                        evidence.faulting_module = parsed.faulting_module
                        evidence.faulting_from_wer = False
                    evidence.image_name = parsed.image_name
                    evidence.process_name = parsed.process_name
                    evidence.thread_id = parsed.thread_id
                    evidence.stack_frames = parsed.stack_frames
                    for info in parsed.modules.values():
                        classify_module_info(info)
                    evidence.modules = parsed.modules
        if not evidence.cdb_ok:
            result.degraded = True

        diagnosis = diagnose(evidence, plugin_index=plugin_index)
        record.diagnosis = diagnosis

        record_dbg.update({
            "dump_name": record.dump_name,
            "crash_time": record.crash_time.strftime("%Y-%m-%d %H:%M:%S") if record.crash_time else None,
            "timestamp_source": record.timestamp_source,
            "exception_code": hex(evidence.exception_code) if evidence.exception_code is not None else None,
            "exception_symbol": evidence.exception_symbol,
            "access_type": evidence.access_type,
            "faulting_module": evidence.faulting_module,
            "process_name": evidence.process_name,
            "thread_id": hex(evidence.thread_id) if evidence.thread_id is not None else None,
            "live_version": evidence.live_version,
            "stack_frames": [f"{f.module}!{f.symbol}+{hex(f.offset) if f.offset else 0}" for f in evidence.stack_frames],
            "log_context": [f"{e.format}:{e.verb}:{e.name}" for e in evidence.log_context],
            "scoring": diagnosis.scoring,
            "rule_key": diagnosis.rule_key,
        })

    def _run_cdb(self, record: CrashRecord, runner: CdbRunner, record_dbg: Dict):
        dump_path = record.dump_extracted_path
        pass1 = runner.analyze(dump_path)
        record_dbg["cdb_log_path"] = str(pass1.log_path) if pass1.log_path else None
        record.errors.extend(pass1.warnings)
        if not pass1.timed_out and pass1.returncode != 0:
            return None

        parsed = parse_cdb_log(pass1.log_text)
        record.errors.extend(parsed.warnings)
        if parsed.exception_code is None and not parsed.faulting_module and not parsed.stack_frames:
            record.errors.append("cdb 输出无可用崩溃证据。")
            return None
        evidence = record.evidence
        evidence.cdb_partial = (pass1.timed_out or parsed.no_exception_record or
                                parsed.exception_code is None or
                                not (parsed.faulting_module or parsed.stack_frames))
        if evidence.cdb_partial:
            record.errors.append("仅使用部分转储证据。")
            return parsed

        names = []
        if parsed.faulting_module:
            names.append(parsed.faulting_module)
        seen = {name.lower() for name in names}
        for frame in parsed.stack_frames:
            if frame.module.lower() in seen:
                continue
            kind = None
            info = parsed.modules.get(frame.module.lower())
            if info is not None:
                classify_module_info(info)
                kind = info.category
            if kind is None:
                kind = classify_module(frame.module)
            if kind != CATEGORY_WINDOWS_SYSTEM:
                names.append(frame.module)
                seen.add(frame.module.lower())
            if len(names) >= 3:
                break
        if names:
            pass2 = runner.get_module_info(dump_path, names)
            record_dbg["cdb_module_log_path"] = str(pass2.log_path) if pass2.log_path else None
            record.errors.extend(f"模块详情：{w}" for w in pass2.warnings)
            has_modules = (pass2.returncode == 0 or pass2.timed_out) and \
                merge_module_info(pass2.log_text, parsed.modules)
            if pass2.timed_out or not has_modules:
                record.errors.append("异常分析可用，模块详情不完整。")
                evidence.cdb_partial = True
                return parsed
        evidence.cdb_ok = True
        return parsed
