```bat
python main.py
python main.py "报告.zip" [参数]
```

<br>

运行 `analyze_latest.bat` 分析最新 Crash Report，或直接拖入 ZIP。

<br>

| 参数 | 作用 |
| --- | --- |
| `--debug` | 调试信息，保留临时文件 |
| `--no-cdb` | 仅分析日志及 WER |
| `--symbols` | 下载微软符号 |
| `--cdb PATH` | 指定 cdb |
| `--config PATH` | 指定配置文件 |
| `-o out.txt` | 保存报告 |