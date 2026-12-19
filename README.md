# nexuswork-plugin-sentry

[NexusWork](https://github.com/NexusCube-Technology/nexuswork-registry) 官方开源 **Sentry 线上异常与告警协同插件**（Apache-2.0 协议，基于 `nexuswork-plugin-sdk-go` Protocol v1.1 构建）。

## 核心特性

- **SaaS + 自建双兼容**：一套镜像同时支持 **Sentry Cloud (`https://sentry.io`)** 与企业内网 **Self-Hosted Sentry**。
- **降噪自动转单 + 合并去重 + 回归唤醒**：仅命中环境、最低级别与影响用户数阈值的生产异常自动转入 NexusWork 原生实体（1 Issue = 1 卡片，量级档位 `syncHash` 防写放大）；`fatal` 崩溃豁免直通；已修复异常在新版本 `regressed` 时自动推送回归告警唤醒。
- **抽屉内脱敏堆栈与 AI 根因诊断**：在实体抽屉「外部联动」展示累计事件/影响用户/发版版本指标卡、脱敏 Top 堆栈帧与 Breadcrumbs；AI 认领缺陷时通过 5 层 Prompt 自动获得脱敏堆栈上下文。
- **3 条不死锁工作流门禁**：`sentry.no_new_fatal_issues`、`sentry.linked_issues_resolved`（放行 `resolvedInNextRelease` 避免死锁）、`sentry.error_rate_below_threshold`。
- **分权 MCP 工具与硬红线**：开放 3 只读工具（`search_issues` / `get_issue_latest_event` / `get_release_health`）+ 1 受控写工具（`resolve_issue_in_next_release`），**代码级永久禁止 AI 静默忽略线上故障**。

## 容器运行

```bash
podman run -d --name nexuswork-plugin-sentry -p 8080:8080 \
  ghcr.io/nexuscube-technology/nexuswork-plugin-sentry:1.0.0
```
