# 技能包清单与事务化安装（skills.lock.json）

本文说明 ARTEX 在 Go 侧如何管理技能包：用 `skills.lock.json` 固定技能目录的字节内容，用事务化提交完成安装/覆盖。设计上借鉴了 gpt6-Astra 的 lockfile 与原子安装思路，仅吸收其"清单锁定 + 可回滚提交"的结构，代码与实现均为 ARTEX 自有。

相关实现：`internal/skillpack/skillpack.go`、`cmd/artex-skills/main.go`、`server/skills_manifest.go`、`server/server_mgmt.go`。

## 1. 为什么用 skills.lock.json

技能是会被执行的输入（提示词、脚本、参考资料），必须能回答两个问题：**当时装的是哪些文件**、**字节是否被改过**。清单提供的是包管理器式的最小契约：

- **每文件 SHA-256**：清单记录技能目录下每个普通文件的相对路径、SHA-256 和大小（`files[].path/sha256/size`）。校验按文件内容而不是修改时间，复制、解压、换行转换都能被发现。
- **确定性排序**：生成时技能按 `name` 升序、文件按相对路径（统一正斜杠）升序排列，写入采用临时文件 + rename 的原子替换。同一棵树重复生成得到逐字节相同的清单；比较前会先归一化，条目顺序不同不算 drift。
- **双向 drift**：`verify` 同时对比"清单有、磁盘没有"和"磁盘有、清单没有"，不会只查一半。问题类型包括：
  - `missing_skill` / `extra_skill`：技能目录缺失或清单外的技能目录；
  - `missing_file` / `extra_file`：文件缺失或清单外文件；
  - `hash_mismatch`：路径存在但 SHA-256 或大小不符（detail 同时给出期望值与实际值）；
  - `invalid_entry` / `duplicate_name` / `build_error`：清单自身非法或扫描失败。
- **只读校验**：`verify` 只读磁盘、不改技能目录；重新生成清单必须显式执行 `manifest`。

清单结构（schema 1）：

```json
{
  "schema": 1,
  "version": "artex-skills/1",
  "skills": [
    {
      "name": "web-recon",
      "source": "optional",
      "version": "optional",
      "commit": "optional",
      "license": "optional",
      "files": [
        { "path": "SKILL.md", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "size": 0 },
        { "path": "scripts/probe.sh", "sha256": "…", "size": 1234 }
      ]
    }
  ]
}
```

生成规则：只扫描根目录的直接子目录，且该目录必须含 `SKILL.md`；跳过隐藏目录；拒绝符号链接和非普通文件（链接内容无法被可移植地哈希）。

## 2. CLI 使用方式

入口：

```bash
go run ./cmd/artex-skills help
```

### 2.1 生成清单

```bash
go run ./cmd/artex-skills manifest -root skills
# 默认写到 skills/skills.lock.json；也可指定：
go run ./cmd/artex-skills manifest -root skills -out /tmp/skills.lock.json

# 只校验现有清单，不写文件（drift 时退出码 1）
go run ./cmd/artex-skills manifest -root skills -check
```

### 2.2 校验

```bash
go run ./cmd/artex-skills verify -root skills
# 指定清单位置：
go run ./cmd/artex-skills verify -root skills -manifest /tmp/skills.lock.json
```

无 drift 时输出：

```json
{ "ok": true, "checked_skills": 3, "checked_files": 42 }
```

有 drift 时退出码为 1，`issues` 示例：

```json
{
  "ok": false,
  "checked_skills": 3,
  "checked_files": 41,
  "issues": [
    { "kind": "missing_file", "skill": "web-recon", "path": "scripts/probe.sh", "detail": "file is missing" },
    { "kind": "extra_file", "skill": "web-recon", "path": "notes.txt", "detail": "file is not in the manifest" },
    { "kind": "hash_mismatch", "skill": "web-recon", "path": "SKILL.md", "detail": "expected sha256=… size=1234, got sha256=… size=1235" }
  ]
}
```

### 2.3 安装（事务化）

```bash
# 安装新技能：-from 指向准备好的技能目录
go run ./cmd/artex-skills install -root skills -name web-recon -from /tmp/staged/web-recon

# 覆盖已有技能：旧目录先备份，失败回滚
go run ./cmd/artex-skills install -root skills -name web-recon -from /tmp/staged/web-recon -overwrite

# 安装前按清单条目校验暂存目录（只校验 -name 对应的那一条）
go run ./cmd/artex-skills install -root skills -name web-recon -from /tmp/staged/web-recon \
  -manifest /tmp/pack/skills.lock.json
```

行为要点：

- `-from` 是 **move** 而不是 copy，暂存目录应位于与 skills 根同一文件系统，否则 rename 会失败；
- 目标已存在且未给 `-overwrite` 时返回 `skill already exists`；
- `-overwrite` 时先把旧目录 rename 到同级 `.<name>.backup-*`，新目录 rename 失败则把备份 rename 回去；成功后删除备份，删除失败以 warning 返回（不掩盖主结果）；
- `-manifest` 只校验暂存目录与指定清单中的同名条目，适合"整包清单 + 单技能安装"。

## 3. 服务端接口

两个只读接口（需要登录态）：

```bash
curl -s -H "Authorization: Bearer $ARTEX_TOKEN" \
  http://127.0.0.1:8787/api/skills/manifest

curl -s -X POST -H "Authorization: Bearer $ARTEX_TOKEN" \
  http://127.0.0.1:8787/api/skills/verify
```

- `GET /api/skills/manifest`：返回 `{"manifest": …, "source": "lock"}`；如果还没有 `skills.lock.json`，返回根据当前技能树即时生成的清单，`source` 为 `"generated"`，方便面板预览，但不会写盘。
- `POST /api/skills/verify`：按 `<skill_dir>/skills.lock.json` 做只读校验并返回 `Report`；清单不存在时返回 404，提示先用 CLI 生成。校验失败不会修改任何技能目录。

### 上传 zip 的提交前校验

```bash
# 新装
curl -s -X POST -H "Authorization: Bearer $ARTEX_TOKEN" \
  -F "file=@skill-pack.zip" \
  http://127.0.0.1:8787/api/skills/upload

# 覆盖已有技能
curl -s -X POST -H "Authorization: Bearer $ARTEX_TOKEN" \
  -F "file=@skill-pack.zip" \
  "http://127.0.0.1:8787/api/skills/upload?overwrite=true"
```

服务端流程（`POST /api/skills/upload`）：

1. zip 内必须能找到 `SKILL.md`；取最浅的那个，其所在目录即技能根。
2. 如果 zip **根目录**带 `skills.lock.json`（不是技能子目录里的），先解析清单，并查找本次安装的同名技能；清单里没有该技能 → 400 拒绝，不会"静默安装未校验的字节"。
3. 解压到 skills 根下的 `.upload-*` 临时目录，做路径/大小/条目数限制（防 zip bomb、路径穿越）。
4. 清单存在时，在 commit 前调用 `skillpack.VerifySkill` 对比暂存目录与该清单条目；任何缺失/多余/哈希不符 → 400，临时目录被清理，**失败不落地**，旧版本不受影响。
5. `skillpack.Commit` 将暂存目录 rename 到目标位置；`overwrite=true` 时先把旧目录备份到同级 `.<name>.backup-*`，rename 失败自动回滚旧目录；成功后删除备份，备份清理失败作为 `warnings` 返回。

## 4. 边界：清单不负责什么

- **不负责下载**：清单和 `install` 都不访问网络，不解析远端源、不拉取 git/tarball。技能包由操作者自行准备并通过本地目录或上传提供。
- **不执行技能内容**：`manifest`/`verify` 只做目录扫描与哈希，不解析 `SKILL.md` 的指令，不运行脚本。技能内容始终是数据。
- **不替代授权/目标门禁**：安装技能不会授予任何权限，也不会批准任何目标、命令或网络访问。ARTEX 的安全边界仍在 **sandbox / target gate / egress**，这三者不因技能包清单而放宽。
- **只证明"与记录一致"，不证明"可信"**：如果清单和技能字节来自同一个不可信压缩包，哈希匹配只能说明二者一致，不能说明内容安全。清单是完整性工具，不是签名或信任根。

## 5. 与 flowengine trace/replay 的关系

两者解决的是不同层面的可复现性，不要混为一谈：

| 机制 | 固定的对象 | 不负责 |
| --- | --- | --- |
| `skills.lock.json` + `verify` | **输入技能字节**：文件集合、相对路径、每文件 SHA-256/大小 | 执行顺序、运行时输入、步骤结果 |
| flowengine `Trace` / `Replay`（`internal/flowengine/replay.go`） | **执行步骤**：flow 定义、input 变量、按序记录的 `StepResult`、状态 | 技能目录的字节内容 |

- 清单保证"跑之前，技能输入与记录一致"；trace/replay 保证"跑的时候，步骤序列可重放"。
- 正确用法是串联：先用 `verify` 锁定技能输入，再执行 flow 并记录 trace；不要用清单去证明执行结果，也不要用 trace 去证明技能文件没被替换。
- 反例：技能文件被改动但 flow 的 trace 仍能 replay（步骤相同、输入的脚本内容不同）；或者清单校验通过但本次运行换了 flow 或 input。两者必须各自校验。

推荐的操作顺序：

```bash
# 1) 打包/安装前校验技能输入
go run ./cmd/artex-skills verify -root skills

# 2) 执行 flow，产出 trace（chain_run 现在会自动写入 task/run 的 traces/）
# 3) 归档 trace 与 skills.lock.json 到同一份证据目录
```
