# Flowengine trace 与确定性回放

本文说明 `internal/flowengine` 的 trace/replay 能力。它是 Go 侧的确定性回放，不依赖模型，也不重新执行原始进程、浏览器或 artifact 生成器。

## 1. 记录一次 run

```go
recorder := flowengine.NewTraceRecorder()
engine := flowengine.New(registry, flowengine.NewMemoryStore())
engine.Observer = recorder.Record

state, err := engine.Run(ctx, flow, map[string]string{"target": "TARGET"})
if err != nil {
    // 失败也可以保存 trace；state.Status 会标明 failed/cancelled。
}
trace := recorder.Trace(flow, input, state.Status)
if err := flowengine.WriteTrace("runs/demo.trace.json", trace); err != nil {
    return err
}
```

trace 是自包含的：包含 flow 定义、input、按执行顺序排列的 `StepResult`（含每次 retry/on_failure 的实际结果）和最终状态。

## 2. 回放

```go
trace, err := flowengine.ReadTrace("runs/demo.trace.json")
if err != nil {
    return err
}
replayed, err := flowengine.Replay(ctx, trace, flowengine.NewMemoryStore())
if err != nil {
    return err
}
if replayed.Status != "succeeded" {
    return fmt.Errorf("replay status = %s", replayed.Status)
}
```

`Replay` 用一个 `ReplayExecutor` 替换 registry 里的真实 executor：

- process 步骤不会启动子进程；
- artifact 步骤不会写文件；
- browser 步骤不会启动浏览器；
- 但断言、变量提取、retry、on_failure、`Next` 跳转仍走正常 `Engine` 逻辑。

因此回放适合做 CI 回归、复现计划分支、校验改动前后的步骤结果是否一致，不适合拿来做真实工具执行。

## 3. 生产接线：chain_run

`chain_run` 每次真正发出 probe 后，会把本次执行的步骤写成 flowengine trace，放在当前 worker 的 run 目录 `traces/` 下，并在返回值中给出 `trace.id`。

`chain_replay` 工具只接受这个 id，按下面的路径解析并调用 `flowengine.ReadTrace` / `flowengine.Replay`：

```text
<workBase>/tasks/<taskID>/traces/<trace-id>.trace.json
<worker-run-dir>/traces/<trace-id>.trace.json
```

它不会启动进程、浏览器或 artifact generator，也不会重新发请求；它只重放已记录的 StepResult，重新计算 flowengine 的断言、变量提取和流程状态。chain 自己的 Judge/Extract 不在回放中重新判定，trace 记录的是 chain_run 当时已经判定的结果。trace 是任务数据，按任务数据归档，不放进公开仓库。

## 4. 边界

- trace 不是证据链：它记录步骤结果，不等于 HTTP 流量、漏洞证据或 finding 的请求/响应快照。
- trace 不包含技能目录字节：技能输入可复现性由 `skills.lock.json` 负责（见 `docs/SKILL_PACKS.md`）。
- trace 可能包含 target、路径、命令输出；归档时按任务数据对待，不要把它放进公开仓库。
- 回放成功只代表“按记录的执行序列可重放”，不代表目标当前仍然存在或仍然脆弱。
