"""用 LCA_REAL_ZIP 指定真实报告；cdb 可用时验证转储分析"""
from __future__ import annotations

import os
import unittest
from pathlib import Path

from pipeline import Pipeline

REAL_ZIP = os.environ.get("LCA_REAL_ZIP", "")


@unittest.skipUnless(REAL_ZIP and Path(REAL_ZIP).exists(),
                     "未设置 LCA_REAL_ZIP 环境变量（指向真实 Crash Report ZIP）")
class TestRealIntegration(unittest.TestCase):

    def test_full_pipeline_on_real_zip(self):
        pipeline = Pipeline(Path(REAL_ZIP))
        result = pipeline.run()
        self.assertGreater(len(result.records), 0, "真实 ZIP 至少要识别出一次崩溃")
        for record in result.records:
            self.assertIsNotNone(record.diagnosis, "每条记录都必须有诊断结论")
            self.assertTrue(record.diagnosis.culprit, "诊断必须给出最可能对象")
            self.assertIn(record.diagnosis.category, (
                "Access Violation", "Heap Corruption", "Stack Overflow",
                "Illegal Instruction", "Stack Buffer Overrun", "C++ Exception",
                "Module Load Failure", "Out of Memory", "Plugin Initialization Failure",
                "Audio Driver Failure", "Graphics Driver Failure", "Other"))
        analyzed = [r for r in result.records if r.evidence.cdb_ok]
        if analyzed:
            first = analyzed[0]
            self.assertIsNotNone(first.evidence.exception_code)


if __name__ == "__main__":
    unittest.main()
