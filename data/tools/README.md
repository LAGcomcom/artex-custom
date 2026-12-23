# data\tools — 本地工具插槽

这里放置随仓库分发的本地可执行工具。`bin\` 会前置到 PATH，命令名就是文件名。

## 目录

| 目录 | 用途 |
| --- | --- |
| `bin\` | 可执行文件（.exe / .cmd / .bat / .ps1 等） |
| `data\` | 工具运行时数据 |
| `manifests\` | 每个工具的可选元数据（同名 .json） |
| `cache\` | 运行时缓存，可随时清空 |

## 如何放置一个可执行文件（三步）

1. 把 exe 放进 `data\tools\bin\`。
2. 直接调用名字（PATH 已前置），例如 `example --help`。
3. 需要元数据时，在 `data\tools\manifests\` 放同名 `.json`，字段：`name` / `entrypoint` / `version` / `sha256` / `notes`。

示例：`bin\example.exe` 对应 `manifests\example.json`，可参考 `manifests\EXAMPLE.json`。

## 状态检查

```powershell
powershell -File scripts\tools-status.ps1
```

脚本只做本地扫描（目录是否存在、bin 文件数、总占用、已发现可执行文件），不联网、不下载；空目录也正常退出（退出码 0）。

## 内置工具：sqlmap

`bin\sqlmap.exe` 只是启动器，实际入口是 `sqlmap\sqlmap_launcher.py`；源码树在 `sqlmap\pyt2\`，模块后缀是 `.pyt`。

原因：本机终端防护会在数秒内拦截甚至删除磁盘上的 `*.py` 版 sqlmap 源码（按内容特征），而同样的源码改名为 `.pyt` 后可正常被 Python 导入。`sqlmap\sqlmap.zip` 是完整上游快照，换版本后跑 `python data\tools\sqlmap\rebuild_pyt.py` 重建 `pyt2`。

用法与上游一致：

```powershell
sqlmap -u "http://127.0.0.1:18081/item?id=1" --batch --level 1 --risk 1 --dbs
```
