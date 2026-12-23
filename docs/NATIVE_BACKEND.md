# Native 后端

设置 `ARTEX_RUNNER_BACKEND=native` 后，runner 以主机进程执行任务。主机需预装任务所需的命令、解释器、扫描器和技能文件。HTTP API 与其他后端共用。

## 平台隔离

| 平台 | 进程回收 | 文件访问 | 网络访问 |
| --- | --- | --- | --- |
| Windows | 每条 Exec 一个 Job Object，启用 `KILL_ON_JOB_CLOSE`。 | 默认保护工作区及状态目录的 DACL。任务以 runner 服务账户执行，可访问该账户有权访问的其他主机文件。 | 可选代理环境变量，宿主负责强制隔离。 |
| Linux | 每条 Exec 一个进程组。 | 内核和包装器可用时，`artex-exec-wrap` 为任务和后代应用 Landlock。否则按进程级执行。 | 本版 Landlock 策略处理文件路径，网络访问仍由宿主管理。 |

Windows 须设置 `ARTEX_NATIVE_ALLOW_UNISOLATED=1`，建议使用专用低权限本地用户运行 runner。Linux 建议使用非 root 专用账户，可显式设置与该账户一致的 `ARTEX_NATIVE_UID` 和 `ARTEX_NATIVE_GID`。以 root 启动并切换身份时，应预先配置工作区祖先目录的遍历权限。工作区根与状态根应由同一个 runner 实例独占。

## 环境变量

后端选择使用 `ARTEX_RUNNER_BACKEND=native`。服务监听地址和认证继续使用 `ARTEX_RUNNER_ADDR` 与 `ARTEX_RUNNER_TOKEN`。

| 变量 | 默认值 | 平台与用途 |
| --- | --- | --- |
| `ARTEX_NATIVE_WORKSPACE_ROOT` | `ARTEX_WORKSPACE_ROOT`，再回退至 Windows 启动目录下的 `data\tasks` 或 Linux `/app/data/tasks` | 两平台。任务目录根。Linux 启用 Landlock 时须另设可授权的目录，例如 `/srv/artex/tasks`。 |
| `ARTEX_NATIVE_STATE_ROOT` | `<WorkspaceRoot>/.native-state` | 两平台。进程恢复记录根。 |
| `ARTEX_NATIVE_PROXY_URL` | 空 | 两平台。附加给任务的 HTTP(S) 代理 URL。 |
| `ARTEX_NATIVE_STRICT_NETWORK` | `false` | 两平台。拒绝带 scope、deny 或 Capture 的请求。 |
| `ARTEX_NATIVE_ALLOW_UNISOLATED` | `false` | 两平台。显式接受进程级执行。 |
| `ARTEX_NATIVE_UID` | runner 的 UID | Linux。必须与 GID 成对设置。root runner 必须显式指定任务凭据。 |
| `ARTEX_NATIVE_GID` | runner 的 GID | Linux。必须与 UID 成对设置。 |
| `ARTEX_NATIVE_ACL` | `on` | Windows。`on` 设置受保护 DACL，`off` 接受主机现有权限。 |
| `ARTEX_NATIVE_MAX_EXECS` | `64` | 两平台。后端实例同时运行的命令数，`0` 不限。 |
| `ARTEX_NATIVE_MAX_EXECS_PER_TASK` | `16` | 两平台。每个任务同时运行的命令数，`0` 不限。 |
| `ARTEX_NATIVE_JOB_MEMORY_MB` | `2048` | Windows。每进程内存上限，单位 MiB，`0` 关闭。 |
| `ARTEX_NATIVE_JOB_TOTAL_MEMORY_MB` | `0` | Windows。每 Job 总内存上限，单位 MiB，`0` 关闭。 |
| `ARTEX_NATIVE_JOB_PROCS` | `64` | Windows。每 Job 活动进程数上限，`0` 关闭。 |
| `ARTEX_NATIVE_JOB_CPU_SEC` | `0` | Windows。每 Job 用户态 CPU 时间上限，单位秒，`0` 关闭。 |
| `ARTEX_NATIVE_JOB_PROCESS_CPU_SEC` | `0` | Windows。每进程用户态 CPU 时间上限，单位秒，`0` 关闭。 |
| `ARTEX_NATIVE_JOB_UI_LIMITS` | 空 | Windows。可选逗号列表 `clipboard,desktop,globalatoms,handles,systemparameters,display,exitwindows`。 |
| `ARTEX_NATIVE_JOB_CPU_RATE` | `0` | Windows。硬 CPU 速率上限，`10000` 表示 100%，`0` 关闭。 |
| `ARTEX_NATIVE_PATH_MAP` | 未设置 | 两平台。`ALIAS=REAL` 条目，Windows 以 `;` 分隔，Linux 以 `:` 分隔。 |
| `ARTEX_NATIVE_BASH_PATH` | 自动探测 | Windows。指定真实 Git Bash 的 `bash.exe`；默认跳过 `System32\bash.exe` 的 WSL 启动器。 |
| `ARTEX_NATIVE_STATE_MAX_AGE` | `168h` | 两平台。启动时状态 GC 的年龄阈值，接受 Go duration，`0` 关闭。 |
| `ARTEX_NATIVE_LANDLOCK` | `enforce` | Linux。`off` 停用，`enforce` 按包装器规则允许降级，`required` 需要可用的 Landlock 和包装器。 |
| `ARTEX_NATIVE_EXEC_WRAP` | runner 同目录的 `artex-exec-wrap`，再查 `PATH` | Linux。显式指定包装器可执行文件路径。 |
| `ARTEX_NATIVE_READ_PATHS` | 空 | Linux。额外只读目录绝对路径列表，使用 `:` 分隔。启用 Landlock 时也为路径映射目标添加只读授权。 |

布尔值接受 `1/true/yes/on` 与 `0/false/no/off`。目录根会转为绝对路径，文件与文件系统根目录会被拒绝。代理 URL 须有主机部分。Job 限额只作用于 Windows，每项独立启用，非零 CPU 速率须在 `1` 到 `10000` 之间。`NativeConfigFromEnv` 填入表中的数值默认值，直接构造 Go 配置时数值 `0` 表示禁用对应限额或 GC。

## 与 Docker 后端的行为对照

| 能力 | Native Windows 与 Linux | Docker |
| --- | --- | --- |
| 超时 | 只回收该条命令的进程树，返回 `exit_code=124` 和 `timed_out=true`。请求 context 取消会回收该任务的命令。 | 每条 Exec 由容器内包装器计时。 |
| Kill / Delete | Kill 终止活动命令，保留任务目录。没有活动命令时返回未找到。Delete 停止命令后删除任务目录，保留状态根。 | 管理任务容器及其生命周期。 |
| 输出 | stdout 与 stderr 各保留 1 MiB，超出时返回 `truncated=true`。 | 经 Docker 流解码后执行相同输出上限。 |
| 工作目录 | `/workspace` 映射到 `<WorkspaceRoot>/<taskID>`。子目录在任务根内解析和创建，越界路径会被拒绝。 | 从工作区挂载访问容器内 `/workspace`。 |
| 环境 | 平台基础环境与通过校验的请求变量。工作目录、家目录和临时目录由 runner 设置。 | 容器工作环境与通过校验的请求变量。 |
| 文件隔离 | Windows 保护目录 DACL。Linux 在包装器成功时应用 Landlock 文件策略。 | 容器文件系统、挂载和容器隔离。 |
| 网络 | `HTTP_PROXY` 等变量供工具主动使用。严格模式拒绝带策略的请求。 | 可配置任务出站代理与网络策略。 |
| 流量捕获 | 不支持。非严格模式下收到 Capture 会记录警告。 | 配置捕获代理后可用。 |
| 能力探测 | 按任务的命令解析规则查找（Linux 固定任务 PATH，Windows 继承 runner 的 PATH）并用 `os.Stat` 检查路径，探测固定清单，两分钟缓存。 | 探测实际 worker 镜像。 |
| 技能路径 | 主机预装，可配置 `ARTEX_NATIVE_PATH_MAP`。 | 由镜像或运维挂载提供。 |

并发槽位为启动申请预留，并在回收后可再次使用。超限走现有请求错误响应 HTTP `400`。Windows Job 的 CPU、内存、进程数和 UI 限额由操作系统落实。Windows 触发限额后的原始退出状态会原样返回。`137` 用于 runner 主动终止 Job，墙钟超时仍使用 `124`。部分嵌套 Job 环境可能拒绝带 UI 限制的 Job，部署浏览器等需要桌面或剪贴板的工具时应先测试。

## 工作目录、ACL 和恢复

Windows 默认在工作区根、状态根、任务根、`home`、`tmp` 及请求的工作子目录应用受保护的显式 DACL。

~~~text
D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
~~~

`OW` 是 OWNER RIGHTS（SID `S-1-3-4`），权限作用于实际目录所有者。`SY` 与 `BA` 分别对应 SYSTEM 与内置 Administrators。服务账户应创建或拥有这些目录。已有目录的所有者若是另一账户，应先核对服务账户是否具备必要权限。`OI` 与 `CI` 让新建文件和子目录继承这些条目。已有内容应另外用 `icacls` 检查，尤其是此前已有独立显式 ACE 的条目。`ARTEX_NATIVE_ACL=off` 关闭 runner 主动设置 DACL 的行为，已有 ACL 由文件系统保留。FAT、exFAT 或部分网络盘不支持所需 ACL，启用 ACL 时目录保护失败会报错。

`os.Root` 检查工作目录的创建与解析。`Cmd.Dir` 接收解析后的路径字符串，从检查到启动之间仍存在其他进程改名的窗口。任务启动后的文件系统操作遵循所在平台的访问控制。Windows Job 在任务开始执行前完成归组，runner 在创建挂起进程后、归组前崩溃时可能留下尚未登记的挂起进程。

进程状态先写临时文件，再同步文件并重命名。Linux 还同步状态目录，Windows 文件接口不支持这种目录同步。启动时 Recover 校验 PID 及进程身份后回收能确认归属的残留进程。随后 GC 仅删除超过年龄阈值且所有进程身份均已不存在的状态文件，保留较新的记录、无法确认的记录和任务目录。Windows 通过同一进程句柄核对创建时间，Linux 核对 boot ID 与进程启动刻度。Linux 6.9 以上可对核实身份的进程组使用 pidfd 信号，较旧内核可能只能清理组长。主动离开进程组的后代可能存活。

## 能力探测与路径映射

`GET /v1/capabilities` 在探测完成后返回 `known=true`、`image_id="native-host"`，并标明共享清单里的每个命令和路径是否存在。命令详情为查找到的路径或 `not-found`。路径先做映射再检查，其中 `/workspace` 检查工作区根。探测只做查找和 stat，命中表示命令或路径可被探测，程序能否实际运行仍取决于权限、依赖和运行环境。加 `?refresh=1` 可绕过两分钟缓存。

路径别名必须是唯一、规范的绝对 POSIX 拼写，目标必须是存在的绝对主机目录。比如 Windows 可设 `ARTEX_NATIVE_PATH_MAP=/app/skills=D:\artex\skills;/opt/wordlists=D:\artex\wordlists`。配置在启动时读取。每个 argv 元素和请求环境变量的值单独匹配，重叠时选最长别名，仅替换完整边界上的前缀。Windows 接受别名后接斜杠或反斜杠。基础环境、命令字符串中间的路径、脚本内容和文件内容维持原样。通过 cmd 读取文件时，应将命令和路径放在不同的 argv 元素中。

## Windows 本机冒烟

在 PowerShell 中启动 runner。以下 token 仅用于本机临时验收。

~~~powershell
$env:ARTEX_RUNNER_BACKEND = 'native'
$env:ARTEX_NATIVE_ALLOW_UNISOLATED = '1'
$env:ARTEX_NATIVE_ACL = 'on'
$env:ARTEX_RUNNER_TOKEN = '0123456789abcdef0123456789abcdef'
$env:ARTEX_RUNNER_ADDR = '127.0.0.1:18080'
$env:ARTEX_NATIVE_WORKSPACE_ROOT = "$env:TEMP\artex-native-smoke\tasks"
$env:ARTEX_NATIVE_PATH_MAP = "/app/skills=$PWD\docs"
go run ./cmd/artex-runner
~~~

在另外一个 PowerShell 窗口运行以下步骤。先用 `icacls` 检查目录，再调用 Delete。

~~~powershell
$headers = @{ Authorization = 'Bearer 0123456789abcdef0123456789abcdef' }
$hostURL = 'http://127.0.0.1:18080'
$tokenHeader = 'Authorization: Bearer 0123456789abcdef0123456789abcdef'
Invoke-RestMethod -Headers $headers "$hostURL/v1/health"
Invoke-RestMethod -Headers $headers "$hostURL/v1/capabilities"
$execURL = "$hostURL/v1/tasks/smoke1/exec"
$echo = @{ argv = @('cmd', '/c', 'echo', 'hello'); timeout_ms = 5000 } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Headers $headers -ContentType 'application/json' -Body $echo $execURL
icacls "$env:TEMP\artex-native-smoke\tasks\smoke1"
$read = @{ argv = @('cmd', '/c', 'type', '/app/skills\NATIVE_BACKEND.md'); timeout_ms = 5000 } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Headers $headers -ContentType 'application/json' -Body $read $execURL
curl.exe -sS -i -X DELETE -H $tokenHeader "$hostURL/v1/tasks/smoke1"
~~~

预期健康响应 `ok=true`，能力响应 `known=true`，echo 命令退出码为 `0`、stdout 含 `hello`，路径映射命令返回本文件内容。`icacls` 的条目应有继承传播标记 `(OI)(CI)`，没有表示条目来自父目录的 `(I)`。Delete 保持当前 HTTP `200` 和 `{"deleted":true}` 响应。验收结束后停止临时 runner。

## Linux 主机人验

轨道 L 的本机门禁为 amd64 交叉构建与 Linux 目标的 `go vet`。真实 Linux Landlock 运行时、文件拒绝、读取技能和回收测试在 Linux 主机执行。建议选择支持 Landlock 的内核，用专用非 root 测试账户预先准备可写的 `/srv/artex/native-check`。避免在已有任务或真实凭据目录上操作。

1. 在 Linux 上构建 runner 和实际包装器，并运行 Native 相关测试。

   ~~~sh
   check=/srv/artex/native-check
   mkdir -p "$check/bin" "$check/tasks" "$check/skills"
   go build -o "$check/bin/artex-runner" ./cmd/artex-runner
   go build -o "$check/bin/artex-exec-wrap" ./cmd/artex-exec-wrap
   go test ./sandbox -run 'Native|Capability' -count=1
   printf 'mapped\n' > "$check/skills/probe.txt"
   printf 'landlock-check-marker\n' > "$check/blocked.txt"
   test -r "$check/blocked.txt"
   ~~~

2. 用 `required` 启动真实 runner。用一组单独的回环地址和临时认证值。此处状态根显式指定为工作区根的同级目录。

   ~~~sh
   ARTEX_RUNNER_BACKEND=native \
   ARTEX_RUNNER_ADDR=127.0.0.1:18080 \
   ARTEX_RUNNER_TOKEN=0123456789abcdef0123456789abcdef \
   ARTEX_NATIVE_WORKSPACE_ROOT="$check/tasks" \
   ARTEX_NATIVE_STATE_ROOT="$check/state" \
   ARTEX_NATIVE_UID="$(id -u)" ARTEX_NATIVE_GID="$(id -g)" \
   ARTEX_NATIVE_LANDLOCK=required \
   ARTEX_NATIVE_EXEC_WRAP="$check/bin/artex-exec-wrap" \
   ARTEX_NATIVE_PATH_MAP="/app/skills=$check/skills" \
   "$check/bin/artex-runner"
   ~~~

3. 在另一终端检查启动日志有 `isolation=landlock`、`mode=required`、`abi>=1` 对应的实际值和包装器路径。请求 `/v1/health` 确认 `landlock_mode="required"` 与 `landlock_abi` 为正数。依次验证任务目录读写成功、目录外的本账户可读测试标记被拒绝、映射文件读取成功、映射文件写入被拒绝。

   ~~~sh
   h='Authorization: Bearer 0123456789abcdef0123456789abcdef'
   url='http://127.0.0.1:18080'
   curl -sS -H "$h" "$url/v1/health"
   post() { curl -sS -H "$h" -H 'Content-Type: application/json' --data "$1" "$url/v1/tasks/linux-check/exec"; }
   post '{"argv":["sh","-c","printf task > own.txt; cat own.txt"]}'
   post '{"argv":["cat","/srv/artex/native-check/blocked.txt"]}'
   post '{"argv":["cat","/app/skills/probe.txt"]}'
   post '{"argv":["tee","/app/skills/probe.txt"]}'
   ~~~

   预期第 1、3 条 `exit_code=0`，stdout 分别含 `task` 与 `mapped`。第 2、4 条预期非零退出状态及访问拒绝信息。用专门的测试标记可排除 Unix 普通权限本身造成的拒绝。检查 `ARTEX_NATIVE_EXEC_WRAP` 指向实际包装器后，可在停止临时 runner 后用缺失的包装器路径重试一次，确认 `required` 拒绝启动。

4. 验证进程组回收与退出状态。以上一终端的 `post` 函数启动两个同任务命令。第一个响应应含 `exit_code=124` 和 `timed_out=true`，第二个应正常输出 `sibling`。再用 Kill 终止新的活动命令并保留目录，然后用 Delete 清理该任务目录。

   ~~~sh
   post '{"argv":["sleep","5"],"timeout_ms":1000}' &
   short=$!
   post '{"argv":["sh","-c","sleep 2; echo sibling"],"timeout_ms":4000}' &
   sibling=$!
   wait "$short" "$sibling"
   post '{"argv":["sh","-c","echo ready > kill-ready; sleep 30"],"timeout_ms":30000}' &
   active=$!
   for attempt in 1 2 3 4 5; do
     [ -f /srv/artex/native-check/tasks/linux-check/kill-ready ] && break
     sleep 1
   done
   if [ -f /srv/artex/native-check/tasks/linux-check/kill-ready ]; then
     curl -sS -X POST -H "$h" "$url/v1/tasks/linux-check/kill"
   fi
   wait "$active"
   test -d /srv/artex/native-check/tasks/linux-check
   curl -sS -X DELETE -H "$h" "$url/v1/tasks/linux-check"
   test ! -e /srv/artex/native-check/tasks/linux-check
   ~~~

   验收结束后停止临时 runner，并核对没有残留任务进程。

包装器使用 `exec` 原地替换自身，目标命令保持相同 PID、进程组和继承的文件描述符。发生 `enforce` 降级时检查启动日志和命令 stderr。`required` 下内核或包装器不可用会阻止启动，运行中策略不能安装时可能返回 `126`。额外授权必须是已存在的绝对目录，且包装器拒绝 `/app`、`/data`、`/keys`、`/root`、`/proc`、`/sys`、`/dev` 下的附加授权。工作区根应避开这些位置，`/app/skills` 可继续作为映射别名。额外只读目录没有新增执行权限，需执行的主机工具应位于基础策略可执行路径。基础策略放行共享的 `/tmp`，也保留其既有 `/workspace` 与 `/home/exec` 授权。应将私有状态放在这些共享写入树之外。

## 验证状态

Windows 原生命令和回环冒烟的执行结果随本轮交付列出。Linux 运行时需完成上节的主机验证。探测到 ABI 和启动配置反映可用能力，真实文件访问结果以 `required` 下的主机验证为准。

## 切回 Docker

停止接收新任务并清理活动命令，按需备份任务目录。准备 Docker socket、worker 镜像、代理和挂载配置，将 `ARTEX_RUNNER_BACKEND` 改为 `docker` 或移除该变量后重启 runner。需要复用 Native 工作区时先核对文件所有者、访问权限和挂载路径。
