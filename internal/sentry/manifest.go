package sentry

import sdk "github.com/NexusCube-Technology/nexuswork-plugin-sdk-go"

const (
	PluginKey     = "sentry_monitoring"
	PluginVersion = "1.0.0"

	ResourceTypeIssue = "sentry_issue"
	SourceTypeIssue   = "$sentry_issue"

	GuardNoNewFatalIssues       = "sentry.no_new_fatal_issues"
	GuardLinkedIssuesResolved   = "sentry.linked_issues_resolved"
	GuardErrorRateBelowThresh   = "sentry.error_rate_below_threshold"

	ActionRefreshSync          = "refresh_sync"
	ActionResolveInNextRelease = "resolve_in_next_release"
	ActionResolveNow           = "resolve_now"
	ActionIgnoreIssue          = "ignore_issue"
	ActionTriggerSyncNow       = "trigger_sync_now"

	JobIssueSync = "sentry_issue_sync"
)

// Manifest 返回生产级 Sentry 线上异常与告警协同插件清单（Protocol v1.1）
func Manifest() sdk.Manifest {
	return sdk.Manifest{
		Key:           PluginKey,
		DisplayName:   "Sentry 线上异常与告警协同",
		Category:      "monitoring",
		CategoryLabel: "监控与告警",
		Description:   "同时兼容 Sentry Cloud (sentry.io) 与企业自建 Self-Hosted Sentry。提供降噪自动转单（1 Issue = 1 卡片，回归自动唤醒）、抽屉内脱敏堆栈与 Breadcrumbs 诊断、3 条不死锁放量门禁、AI 上下文自动堆栈注入与分权 MCP 工具。",
		Author:        "NexusCube Technology",
		Version:       PluginVersion,
		HomepageURL:   "https://github.com/NexusCube-Technology/nexuswork-plugin-sentry",
		Tags:          []string{"sentry", "monitoring", "error-tracking", "apm", "guard", "mcp", "official"},
		Runtime: &sdk.RuntimeSpec{
			Type:        "container",
			Image:       "ghcr.io/nexuscube-technology/nexuswork-plugin-sentry:" + PluginVersion,
			Port:        8080,
			HealthPath:  "/health",
			CPULimit:    "200m",
			MemoryLimit: "256Mi",
		},
		// 严格遵循零侧栏噪音原则：所有异常融入标准实体看板、实体抽屉「外部联动」与流转门禁弹窗
		Traits: []string{
			"entity_panel",
			"action",
			"guard",
			"prompt_context",
			"mcp_tool",
			"webhook",
			"scheduled_job",
		},
		ConfigSchema: []sdk.ConfigFieldSpec{
			{
				Key:          "sentryBaseUrl",
				Label:        "Sentry 服务地址",
				Type:         "url",
				Required:     true,
				DefaultValue: "https://sentry.io",
				Placeholder:  "https://sentry.io 或 https://sentry.internal.company.com",
				HelpText:     "SaaS 用户保持默认 https://sentry.io，自建 Self-Hosted 填写企业内网根地址",
			},
			{
				Key:         "orgSlug",
				Label:       "Organization Slug（组织标识）",
				Type:        "text",
				Required:    true,
				Placeholder: "如 acme-pay（Sentry URL 中的组织短名）",
				HelpText:    "位于 Sentry 控制台地址 /organizations/<orgSlug>/ 中",
			},
			{
				Key:         "authToken",
				Label:       "Auth Token (Bearer)",
				Type:        "password",
				Required:    true,
				Secret:      true,
				Placeholder: "sntrys_... 或企业自建 Sentry User/Internal Integration Token",
				HelpText:    "AES-256-GCM 加密存储；只读需 project:read, event:read, org:read，标记解决另需 event:write",
			},
			{
				Key:          "autoSyncEnabled",
				Label:        "开启线上异常自动转单",
				Type:         "boolean",
				DefaultValue: "false",
				HelpText:     "默认关闭（仅在实体抽屉「外部联动」按需搜索绑定）；开启后命中下方降噪门槛自动生成标准实体卡片（同一 Issue 永远合并去重）",
			},
			{
				Key:         "projectSlugs",
				Label:       "监控的 Sentry 项目 Slug",
				Type:        "text",
				Placeholder: "payment-api,checkout-web（逗号分隔，留空覆盖组织下全部项目）",
				HelpText:    "限定巡检、转单与发布门禁覆盖的 Sentry 项目范围",
			},
			{
				Key:          "syncEnvironments",
				Label:        "监控环境过滤",
				Type:         "text",
				DefaultValue: "production,prod",
				Placeholder:  "production,prod（逗号分隔，留空不限环境）",
				HelpText:     "过滤 dev/staging 偶发抖动，避免噪声污染看板",
			},
			{
				Key:          "minLevel",
				Label:        "自动转单最低异常级别",
				Type:         "select",
				DefaultValue: "error",
				Options: []sdk.ConfigFieldOption{
					{Value: "fatal", Label: "仅 Fatal（最严格，仅致命崩溃转单）"},
					{Value: "error", Label: "Error 及以上（推荐）"},
					{Value: "warning", Label: "Warning 及以上"},
				},
			},
			{
				Key:          "minAffectedUsers",
				Label:        "最低影响用户数阈值（Fatal 豁免）",
				Type:         "text",
				DefaultValue: "1",
				Placeholder:  "1（填 5 表示至少影响 5 位用户才自动建单）",
				HelpText:     "过滤偶发单用户抖动；fatal 级别崩溃不受此阈值限制自动直通",
			},
			{
				Key:      "entityMapping",
				Label:    "实体类型与字段映射",
				Type:     "entity_mapping",
				HelpText: "先保存并点「测试」拉取 Sentry 动态元数据，再将 Sentry Issue 映射到当前空间任意实体（如缺陷/故障单）",
			},
			{
				Key:          "guardMaxUnresolvedEvents",
				Label:        "放量门禁未解决高频事件上限",
				Type:         "text",
				Advanced:     true,
				DefaultValue: "1000",
				Placeholder:  "1000",
				HelpText:     "用于 sentry.error_rate_below_threshold 门禁，近窗口内未解决报错累计事件数达到该值则拦截放量",
			},
			{
				Key:          "guardStatsPeriod",
				Label:        "放量门禁巡检时间窗口",
				Type:         "select",
				Advanced:     true,
				DefaultValue: "1h",
				Options: []sdk.ConfigFieldOption{
					{Value: "1h", Label: "最近 1 小时（灰度放量推荐）"},
					{Value: "24h", Label: "最近 24 小时"},
					{Value: "14d", Label: "最近 14 天"},
				},
			},
			{
				Key:          "allowAgentResolve",
				Label:        "允许 AI 通过 MCP 标记「下一版本解决」",
				Type:         "boolean",
				Advanced:     true,
				DefaultValue: "false",
				HelpText:     "默认关闭；开启后 AI 修复代码提交后仅可标记 resolvedInNextRelease，代码级永久禁止 AI 静默忽略（ignore）线上故障",
			},
			{
				Key:      "webhookSecret",
				Label:    "Sentry Webhook Client Secret",
				Type:     "password",
				Secret:   true,
				Advanced: true,
				HelpText: "可选：用于校验 Sentry Internal Integration 推送的 Sentry-Hook-Signature (HMAC-SHA256)",
			},
			{
				Key:      "signingSecret",
				Label:    "NexusWork 宿主双向 HMAC 签名密钥",
				Type:     "password",
				Secret:   true,
				Advanced: true,
				HelpText: "建议生产环境配置，与 NexusWork 宿主通信启用防重放签名校验",
			},
		},
		GuardChecks: []sdk.GuardCheckSpec{
			{
				CapabilityKey: GuardNoNewFatalIssues,
				DisplayName:   "Sentry 无新增未解决 Fatal 崩溃",
				Description:   "实时检查监控项目在生产环境近窗口内是否存在未解决的 Fatal 级致命崩溃，适合挂载在灰度放量或全量上线流转边。",
			},
			{
				CapabilityKey: GuardLinkedIssuesResolved,
				DisplayName:   "Sentry 关联异常已解决或排入下一版本",
				Description:   "校验关联 Sentry Issue 均已处于 resolved 或 resolvedInNextRelease 状态（放行下一版本解决，避免发布死锁）。",
			},
			{
				CapabilityKey: GuardErrorRateBelowThresh,
				DisplayName:   "Sentry 未解决高频异常未超阈值",
				Description:   "校验监控项目近窗口内未解决异常累计事件数低于设定上限，防止带着高频线上报错继续放量。",
			},
		},
		Actions: []sdk.ActionSpec{
			{
				ActionKey:   ActionRefreshSync,
				DisplayName: "刷新 Sentry 异常状态",
				Description: "实时拉取关联 Sentry Issue 最新事件数、影响用户数与解决状态。",
			},
			{
				ActionKey:   ActionResolveInNextRelease,
				DisplayName: "标记「下一版本解决」",
				Description: "将关联 Sentry Issue 标记为 resolvedInNextRelease（待下个版本发版验证关闭，适合修复合入后执行）。",
				Params: []sdk.ActionParamSpec{
					{Key: "issueId", Label: "目标 Sentry Issue ID（留空取首个关联异常）", Type: "text"},
				},
			},
			{
				ActionKey:   ActionResolveNow,
				DisplayName: "立即标记已解决",
				Description: "人工确认该线上异常已修复并直接置为 resolved。",
				Danger:      true,
				Params: []sdk.ActionParamSpec{
					{Key: "issueId", Label: "目标 Sentry Issue ID（留空取首个关联异常）", Type: "text"},
				},
			},
			{
				ActionKey:   ActionIgnoreIssue,
				DisplayName: "人工忽略该异常",
				Description: "高危操作：人工确认忽略此 Sentry 异常（永久禁止 AI 越权调用）。",
				Danger:      true,
				Params: []sdk.ActionParamSpec{
					{Key: "issueId", Label: "目标 Sentry Issue ID（留空取首个关联异常）", Type: "text"},
				},
			},
			{
				ActionKey:   ActionTriggerSyncNow,
				DisplayName: "立即按降噪规则同步一次",
				Description: "无需等待定时巡检周期，立即拉取命中降噪阈值的 Sentry 未解决异常并同步至工作空间看板。",
			},
		},
		MCPTools: []sdk.MCPToolSpec{
			{
				Name:        "search_issues",
				Description: "按 Sentry 查询语法（如 is:unresolved level:error）与项目/环境筛选线上异常（只读）。",
				ReadOnly:    true,
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"query":       map[string]any{"type": "string", "description": "Sentry 搜索语法，默认 is:unresolved"},
						"environment": map[string]any{"type": "string", "description": "环境过滤，如 production"},
						"limit":       map[string]any{"type": "integer", "description": "返回数量上限（默认 15，最大 30）"},
					},
				},
			},
			{
				Name:        "get_issue_latest_event",
				Description: "读取指定 Sentry Issue 最新一次真实崩溃事件的脱敏堆栈帧（精确到文件/行号/函数）、Breadcrumbs 轨迹与请求摘要（只读）。",
				ReadOnly:    true,
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"issueId"},
					"properties": map[string]any{
						"issueId": map[string]any{"type": "string", "description": "Sentry Issue 数字 ID"},
					},
				},
			},
			{
				Name:        "get_release_health",
				Description: "查询组织最近发版 Release 列表及关联异常概况（只读），辅助评估新版本稳定性。",
				ReadOnly:    true,
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"limit": map[string]any{"type": "integer", "description": "返回最近 Release 数量（默认 5，最大 15）"},
					},
				},
			},
			{
				Name:                "resolve_issue_in_next_release",
				Description:         "在完成缺陷修复后将 Sentry Issue 标记为「下一版本解决 (resolvedInNextRelease)」（需实例开启 allowAgentResolve；永久禁止 AI 静默 ignore 忽略故障）。",
				EntityScoped:        true,
				Danger:              true,
				AllowAgentConfigKey: "allowAgentResolve",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"issueId"},
					"properties": map[string]any{
						"issueId": map[string]any{"type": "string", "description": "Sentry Issue 数字 ID"},
					},
				},
			},
		},
		ScheduledJobs: []sdk.ScheduledJobSpec{
			{
				JobKey:          JobIssueSync,
				DisplayName:     "Sentry 线上异常降噪兜底巡检",
				Description:     "每 10 分钟拉取命中降噪阈值的未解决异常，按动态映射规则幂等同步至原生实体。",
				IntervalSeconds: 600,
			},
		},
		SupportsWebhook:   true,
		SupportsMultiInst: true,
	}
}
