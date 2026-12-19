package sentry

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	sdk "github.com/NexusCube-Technology/nexuswork-plugin-sdk-go"
)

// RegisterHandlers 注册 Sentry 插件全部 7 大切面处理器
func RegisterHandlers(srv *sdk.Server) {
	srv.OnHealth = HandleHealth
	srv.OnResources = HandleResources
	srv.OnPanel = HandlePanel
	srv.OnAction = HandleAction
	srv.OnGuard = HandleGuard
	srv.OnPromptContext = HandlePromptContext
	srv.OnMCPTool = HandleMCPTool
	srv.OnScheduledJob = HandleScheduledJob
	srv.OnWebhook = HandleWebhook
}

// HandleHealth 校验 Sentry 组织认证并返回双边动态映射元数据（SyncSchema）
func HandleHealth(ctx context.Context, req sdk.HealthRequest) (*sdk.HealthResponse, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.HealthResponse{OK: false, Message: err.Error()}, nil
	}
	org, err := client.VerifyOrg(ctx)
	if err != nil {
		return &sdk.HealthResponse{OK: false, Message: fmt.Sprintf("Sentry 认证或组织校验失败：%v", err)}, nil
	}
	schema := DiscoverSyncSchema(ctx, client, req.Config)
	msg := fmt.Sprintf("Sentry 连通正常（组织：%s，已发现 %d 个项目）",
		firstNonEmpty(org.Name, org.Slug),
		len(schema.Projects),
	)
	return &sdk.HealthResponse{
		OK:         true,
		PluginKey:  PluginKey,
		Version:    PluginVersion,
		Message:    msg,
		SyncSchema: schema,
		Meta: map[string]any{
			"orgSlug":      org.Slug,
			"projectCount": len(schema.Projects),
		},
	}, nil
}

// HandleResources 在实体详情抽屉「外部联动」搜索 Sentry 异常供按需手动绑定
func HandleResources(ctx context.Context, req sdk.ResourcesRequest) (*sdk.ResourcesResponse, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(req.Query)
	if q == "" {
		q = "is:unresolved"
	} else if !strings.Contains(q, ":") {
		q = "is:unresolved " + q
	}
	projIDs := ResolveProjectIDs(ctx, client, req.Config)
	envs := parseCSVList(req.Config.Get("syncEnvironments"))
	issues, err := client.ListIssues(ctx, q, projIDs, envs, "14d", 20)
	if err != nil {
		return nil, err
	}
	items := make([]sdk.ResourceSearchItem, 0, len(issues))
	for _, it := range issues {
		items = append(items, sdk.ResourceSearchItem{
			ExternalID: it.ID,
			Title:      fmt.Sprintf("%s · %s", firstNonEmpty(it.ShortID, it.ID), sdk.TruncateRunes(it.Title, 90)),
			Subtitle:   fmt.Sprintf("%s | %s | 事件 %d · 用户 %d", it.Project.Slug, it.Level, it.EventCountInt(), it.UserCount),
			URL:        client.IssueURL(it),
			Meta: map[string]any{
				"shortId": it.ShortID,
				"level":   it.Level,
				"status":  it.EffectiveStatus(),
			},
		})
	}
	return &sdk.ResourcesResponse{Items: items}, nil
}

// HandlePanel 构建实体抽屉「外部联动」内的 L2 Sentry 异常诊断卡片
func HandlePanel(ctx context.Context, req sdk.PanelRequest) (*sdk.PanelCard, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.PanelCard{Headline: "Sentry 线上异常", Warning: err.Error(), Items: []sdk.PanelItem{}}, nil
	}

	links := collectSentryLinks(req.Entity)
	card := &sdk.PanelCard{
		Headline:                "Sentry 线上异常诊断",
		CanBindResource:         true,
		BindResourceType:        ResourceTypeIssue,
		BindResourceCardinality: "multiple",
		BindResourceHint:        "搜索并绑定一个或多个 Sentry 线上异常，实时查看脱敏堆栈与 Breadcrumbs",
		BoundResources:          links,
		Items:                   []sdk.PanelItem{},
	}
	if len(links) > 0 {
		lk := links[0]
		card.BoundResource = &lk
	} else {
		card.Subtitle = "尚未绑定 Sentry 异常，可搜索绑定或立即按降噪规则同步一次"
		card.Actions = []sdk.PanelAction{
			{
				ActionKey:   ActionTriggerSyncNow,
				Label:       "立即按降噪规则同步一次",
				Description: "立即拉取命中降噪阈值的 Sentry 未解决异常并写入当前空间看板",
				Tone:        "default",
			},
		}
		return card, nil
	}

	totalEvents, totalUsers := 0, 0
	var regressedTitles []string
	var primaryFrames []string
	var primaryBreadcrumbs []string
	var primaryRelease string
	var primaryLevel string

	for idx, lk := range links {
		issue, gErr := client.GetIssue(ctx, lk.ExternalID)
		if gErr != nil {
			card.Items = append(card.Items, sdk.PanelItem{
				Key:         lk.ExternalID,
				Kind:        "link",
				Title:       firstNonEmpty(lk.Title, lk.ExternalID),
				Subtitle:    "拉取失败：" + gErr.Error(),
				URL:         lk.URL,
				StatusBadge: &sdk.PanelBadge{Label: "同步异常", Tone: "warning"},
			})
			continue
		}

		totalEvents += issue.EventCountInt()
		totalUsers += issue.UserCount
		effStatus := issue.EffectiveStatus()
		if issue.IsRegressed() && effStatus == "unresolved" {
			regressedTitles = append(regressedTitles, fmt.Sprintf("- **%s** %s（项目：%s）", issue.ShortID, issue.Title, issue.Project.Slug))
		}

		meta := []string{
			"级别: " + issue.Level,
			fmt.Sprintf("事件: %d", issue.EventCountInt()),
			fmt.Sprintf("用户: %d", issue.UserCount),
		}
		if issue.Project.Slug != "" {
			meta = append(meta, "项目: "+issue.Project.Slug)
		}
		card.Items = append(card.Items, sdk.PanelItem{
			Key:         issue.ID,
			Kind:        "link",
			Title:       fmt.Sprintf("%s · %s", firstNonEmpty(issue.ShortID, issue.ID), sdk.MaskSensitiveText(issue.Title)),
			Subtitle:    sdk.MaskSensitiveText(issue.Culprit),
			URL:         client.IssueURL(*issue),
			StatusBadge: statusBadgeForSentry(*issue),
			Meta:        meta,
		})

		if idx == 0 {
			primaryLevel = issue.Level
			if evt, eErr := client.GetLatestEvent(ctx, issue.ID); eErr == nil && evt != nil {
				primaryFrames = evt.Frames
				primaryBreadcrumbs = evt.Breadcrumbs
				primaryRelease = evt.Release
			}
		}
	}

	// L2 声明式指标卡
	card.Blocks = append(card.Blocks, sdk.PanelUIBlock{
		Type: "metrics",
		Metrics: []sdk.PanelMetricItem{
			{Label: "累计事件数", Value: strconv.Itoa(totalEvents), Tone: ternary(totalEvents >= 1000, "danger", "info")},
			{Label: "影响用户数", Value: strconv.Itoa(totalUsers), Tone: ternary(totalUsers >= 50, "danger", "warning")},
			{Label: "最高级别", Value: firstNonEmpty(strings.ToUpper(primaryLevel), "-"), Tone: ternary(primaryLevel == "fatal", "danger", "default")},
			{Label: "发版版本", Value: firstNonEmpty(primaryRelease, "-"), Tone: "default"},
		},
	})
	if len(regressedTitles) > 0 {
		card.Blocks = append(card.Blocks, sdk.PanelUIBlock{
			Type:     "callout",
			Title:    "检测到线上回归告警（Regression）",
			Tone:     "danger",
			Markdown: strings.Join(regressedTitles, "\n"),
		})
	}
	if len(primaryFrames) > 0 {
		card.Blocks = append(card.Blocks, sdk.PanelUIBlock{
			Type:     "markdown",
			Title:    "脱敏异常堆栈（Top Frames）",
			Markdown: "```\n" + strings.Join(primaryFrames, "\n") + "\n```",
		})
	}
	if len(primaryBreadcrumbs) > 0 {
		card.Blocks = append(card.Blocks, sdk.PanelUIBlock{
			Type:     "markdown",
			Title:    "事发前操作轨迹（Breadcrumbs）",
			Markdown: "- " + strings.Join(primaryBreadcrumbs, "\n- "),
		})
	}

	firstID := links[0].ExternalID
	card.Subtitle = fmt.Sprintf("已关联 %d 条 Sentry 异常 · 主异常 #%s", len(links), firstID)
	card.Actions = []sdk.PanelAction{
		{
			ActionKey:     ActionResolveInNextRelease,
			Label:         "标记「下一版本解决」",
			Description:   "修复代码合入后标记为 resolvedInNextRelease，放行不死锁发布门禁",
			Tone:          "primary",
			DefaultParams: map[string]string{"issueId": firstID},
		},
		{
			ActionKey:   ActionRefreshSync,
			Label:       "刷新同步",
			Tone:        "default",
		},
		{
			ActionKey:     ActionIgnoreIssue,
			Label:         "人工忽略",
			Tone:          "danger",
			ConfirmText:   "确认人工忽略该 Sentry 线上异常？忽略后将不再触发未解决门禁拦截。",
			DefaultParams: map[string]string{"issueId": firstID},
		},
	}
	return card, nil
}

// HandleAction 处理人工快捷动作与立即降噪同步
func HandleAction(ctx context.Context, req sdk.ActionRequest) (*sdk.ActionResult, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return nil, err
	}
	resolveID := func() string {
		if id := strings.TrimSpace(req.Params["issueId"]); id != "" {
			return id
		}
		links := collectSentryLinks(req.Entity)
		if len(links) > 0 {
			return links[0].ExternalID
		}
		return ""
	}

	switch req.ActionKey {
	case ActionRefreshSync:
		links := collectSentryLinks(req.Entity)
		if len(links) == 0 {
			return &sdk.ActionResult{OK: false, Message: "当前实体尚未绑定 Sentry 异常"}, nil
		}
		upserts := make([]sdk.ExternalLinkUpsert, 0, len(links))
		attrUpdates := map[string]string{}
		for i, lk := range links {
			issue, gErr := client.GetIssue(ctx, lk.ExternalID)
			if gErr != nil {
				return nil, gErr
			}
			upserts = append(upserts, sdk.ExternalLinkUpsert{
				ResourceType: ResourceTypeIssue,
				ExternalID:   issue.ID,
				Title:        fmt.Sprintf("%s · %s", firstNonEmpty(issue.ShortID, issue.ID), issue.Title),
				URL:          client.IssueURL(*issue),
				Status:       issue.EffectiveStatus(),
				Meta: map[string]any{
					"level":     issue.Level,
					"events":    issue.EventCountInt(),
					"userCount": issue.UserCount,
					"regressed": issue.IsRegressed(),
				},
			})
			if i == 0 {
				attrUpdates["Sentry 状态"] = issue.EffectiveStatus()
				attrUpdates["影响用户"] = strconv.Itoa(issue.UserCount)
			}
		}
		return &sdk.ActionResult{
			OK:               true,
			Message:          fmt.Sprintf("已刷新 %d 条关联 Sentry 异常状态", len(upserts)),
			AttributeUpdates: attrUpdates,
			UpsertLinks:      upserts,
		}, nil

	case ActionResolveInNextRelease:
		id := resolveID()
		if id == "" {
			return nil, fmt.Errorf("缺少目标 Sentry issueId")
		}
		issue, uErr := client.UpdateIssueStatus(ctx, id, map[string]any{
			"status":        "resolved",
			"statusDetails": map[string]any{"inNextRelease": true},
		})
		if uErr != nil {
			return nil, uErr
		}
		return &sdk.ActionResult{
			OK:               true,
			Message:          fmt.Sprintf("已将 Sentry 异常 %s 标记为「下一版本解决」", firstNonEmpty(issue.ShortID, id)),
			ExternalURL:      client.IssueURL(*issue),
			AttributeUpdates: map[string]string{"Sentry 状态": "resolvedInNextRelease"},
			UpsertLinks: []sdk.ExternalLinkUpsert{
				{
					ResourceType: ResourceTypeIssue,
					ExternalID:   id,
					Title:        firstNonEmpty(issue.ShortID, id),
					URL:          client.IssueURL(*issue),
					Status:       "resolvedInNextRelease",
				},
			},
		}, nil

	case ActionResolveNow:
		id := resolveID()
		if id == "" {
			return nil, fmt.Errorf("缺少目标 Sentry issueId")
		}
		issue, uErr := client.UpdateIssueStatus(ctx, id, map[string]any{"status": "resolved"})
		if uErr != nil {
			return nil, uErr
		}
		return &sdk.ActionResult{
			OK:               true,
			Message:          fmt.Sprintf("已将 Sentry 异常 %s 标记为「已解决」", firstNonEmpty(issue.ShortID, id)),
			ExternalURL:      client.IssueURL(*issue),
			AttributeUpdates: map[string]string{"Sentry 状态": "resolved"},
			UpsertLinks: []sdk.ExternalLinkUpsert{
				{ResourceType: ResourceTypeIssue, ExternalID: id, Title: firstNonEmpty(issue.ShortID, id), URL: client.IssueURL(*issue), Status: "resolved"},
			},
		}, nil

	case ActionIgnoreIssue:
		id := resolveID()
		if id == "" {
			return nil, fmt.Errorf("缺少目标 Sentry issueId")
		}
		issue, uErr := client.UpdateIssueStatus(ctx, id, map[string]any{"status": "ignored"})
		if uErr != nil {
			return nil, uErr
		}
		return &sdk.ActionResult{
			OK:               true,
			Message:          fmt.Sprintf("已人工忽略 Sentry 异常 %s", firstNonEmpty(issue.ShortID, id)),
			ExternalURL:      client.IssueURL(*issue),
			AttributeUpdates: map[string]string{"Sentry 状态": "ignored"},
			UpsertLinks: []sdk.ExternalLinkUpsert{
				{ResourceType: ResourceTypeIssue, ExternalID: id, Title: firstNonEmpty(issue.ShortID, id), URL: client.IssueURL(*issue), Status: "ignored"},
			},
		}, nil

	case ActionTriggerSyncNow:
		plan, sErr := BuildIncrementalSyncPlan(ctx, client, req.Config)
		if sErr != nil {
			return nil, sErr
		}
		return &sdk.ActionResult{
			OK:            true,
			Message:       fmt.Sprintf("降噪同步完成：命中 %d 条高优线上异常，过滤低优噪声 %d 条", len(plan.Upserts), plan.FilteredCount),
			EntityUpserts: plan.Upserts,
		}, nil

	default:
		return nil, fmt.Errorf("不支持的 Sentry 插件动作：%s", req.ActionKey)
	}
}

// HandleGuard 实现 3 条不死锁发布与缺陷验收门禁
func HandleGuard(ctx context.Context, req sdk.GuardRequest) (*sdk.GuardCheckResult, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.GuardCheckResult{Passed: false, Message: err.Error()}, nil
	}

	projIDs := ResolveProjectIDs(ctx, client, req.Config)
	envs := parseCSVList(req.Config.Get("syncEnvironments"))
	period := firstNonEmpty(req.Params["statsPeriod"], req.Config.Get("guardStatsPeriod"), "1h")

	switch req.CapabilityKey {
	case GuardNoNewFatalIssues:
		issues, lErr := client.ListIssues(ctx, "is:unresolved level:fatal", projIDs, envs, period, 10)
		if lErr != nil {
			return &sdk.GuardCheckResult{Passed: false, Message: "查询 Sentry Fatal 崩溃失败：" + lErr.Error()}, nil
		}
		if len(issues) > 0 {
			names := make([]string, 0, len(issues))
			for _, it := range issues {
				names = append(names, fmt.Sprintf("%s(%s)", firstNonEmpty(it.ShortID, it.ID), sdk.TruncateRunes(it.Title, 40)))
			}
			return &sdk.GuardCheckResult{
				Passed:  false,
				Message: fmt.Sprintf("近 %s 存在 %d 条未解决 Fatal 致命崩溃：%s", period, len(issues), strings.Join(names, "；")),
			}, nil
		}
		return &sdk.GuardCheckResult{Passed: true, Message: fmt.Sprintf("近 %s 监控环境无未解决 Fatal 级致命崩溃", period)}, nil

	case GuardLinkedIssuesResolved:
		links := collectSentryLinks(req.Entity)
		if len(links) == 0 {
			return &sdk.GuardCheckResult{Passed: true, Message: "当前实体未绑定 Sentry 异常，默认放行"}, nil
		}
		var unresolved []string
		for _, lk := range links {
			issue, gErr := client.GetIssue(ctx, lk.ExternalID)
			if gErr != nil {
				return &sdk.GuardCheckResult{Passed: false, Message: fmt.Sprintf("查询 Sentry 异常 %s 失败：%v", lk.ExternalID, gErr)}, nil
			}
			st := issue.EffectiveStatus()
			// 同时放行 resolved、resolvedInNextRelease 与人工 ignored，彻底避免发布死锁
			if st == "unresolved" {
				unresolved = append(unresolved, fmt.Sprintf("%s(事件 %d)", firstNonEmpty(issue.ShortID, issue.ID), issue.EventCountInt()))
			}
		}
		if len(unresolved) > 0 {
			return &sdk.GuardCheckResult{
				Passed:  false,
				Message: fmt.Sprintf("尚有 %d 条关联 Sentry 异常未解决：%s（修复后可标记「下一版本解决」放行）", len(unresolved), strings.Join(unresolved, "、")),
			}, nil
		}
		return &sdk.GuardCheckResult{Passed: true, Message: fmt.Sprintf("全部 %d 条关联 Sentry 异常均已解决或排入下一版本", len(links))}, nil

	case GuardErrorRateBelowThresh:
		maxEvents := 1000
		if raw := firstNonEmpty(req.Params["maxEvents"], req.Config.Get("guardMaxUnresolvedEvents")); raw != "" {
			if n, convErr := strconv.Atoi(raw); convErr == nil && n > 0 {
				maxEvents = n
			}
		}
		issues, lErr := client.ListIssues(ctx, "is:unresolved", projIDs, envs, period, 25)
		if lErr != nil {
			return &sdk.GuardCheckResult{Passed: false, Message: "查询 Sentry 异常事件量失败：" + lErr.Error()}, nil
		}
		total := 0
		for _, it := range issues {
			total += it.EventCountInt()
		}
		if total >= maxEvents {
			return &sdk.GuardCheckResult{
				Passed:  false,
				Message: fmt.Sprintf("近 %s 未解决异常累计事件 %d 次，已达放量拦截阈值 %d", period, total, maxEvents),
			}, nil
		}
		return &sdk.GuardCheckResult{Passed: true, Message: fmt.Sprintf("近 %s 未解决异常累计事件 %d 次（低于阈值 %d）", period, total, maxEvents)}, nil

	default:
		return &sdk.GuardCheckResult{Passed: false, Message: "不支持的 Sentry 门禁：" + req.CapabilityKey}, nil
	}
}

// HandlePromptContext 为 AI 认领缺陷自动注入脱敏后的 Top 堆栈帧、Breadcrumbs 与关键 Tags
func HandlePromptContext(ctx context.Context, req sdk.PromptContextRequest) (*sdk.PromptContextResponse, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.PromptContextResponse{Snippets: []sdk.PromptContextSnippet{}}, nil
	}
	links := collectSentryLinks(req.Entity)
	if len(links) == 0 {
		return &sdk.PromptContextResponse{Snippets: []sdk.PromptContextSnippet{}}, nil
	}

	var sb strings.Builder
	for _, lk := range links {
		issue, gErr := client.GetIssue(ctx, lk.ExternalID)
		if gErr != nil {
			continue
		}
		evt, _ := client.GetLatestEvent(ctx, issue.ID)
		sb.WriteString(fmt.Sprintf("### Sentry %s · %s (%s)\n", firstNonEmpty(issue.ShortID, issue.ID), strings.ToUpper(issue.Level), issue.EffectiveStatus()))
		sb.WriteString(fmt.Sprintf("- 标题：%s\n- 崩溃入口：%s\n- 影响面：%d 位用户 / %d 次事件 | 项目：%s\n",
			sdk.MaskSensitiveText(issue.Title), sdk.MaskSensitiveText(firstNonEmpty(issue.Culprit, "-")),
			issue.UserCount, issue.EventCountInt(), firstNonEmpty(issue.Project.Slug, "-")))
		if evt != nil {
			if evt.Environment != "" || evt.Release != "" || evt.RequestURL != "" {
				sb.WriteString(fmt.Sprintf("- 环境：%s | Release：%s | 请求：%s\n",
					firstNonEmpty(evt.Environment, "-"), firstNonEmpty(evt.Release, "-"), firstNonEmpty(evt.RequestURL, "-")))
			}
			if len(evt.Frames) > 0 {
				sb.WriteString("\n**脱敏 Top 堆栈帧**：\n```\n" + strings.Join(evt.Frames, "\n") + "\n```\n")
			}
			if len(evt.Breadcrumbs) > 0 {
				sb.WriteString("\n**事发前 Breadcrumbs**：\n- " + strings.Join(evt.Breadcrumbs, "\n- ") + "\n")
			}
		}
		sb.WriteString("\n")
	}

	content := strings.TrimSpace(sb.String())
	if content == "" {
		return &sdk.PromptContextResponse{Snippets: []sdk.PromptContextSnippet{}}, nil
	}
	return &sdk.PromptContextResponse{
		Snippets: []sdk.PromptContextSnippet{
			{
				Title:    "Sentry 实时异常堆栈与轨迹（已脱敏）",
				Content:  content,
				Priority: 85,
			},
		},
	}, nil
}

// HandleMCPTool 实现 4 个分权 MCP 工具（永久禁止 AI 静默忽略线上故障）
func HandleMCPTool(ctx context.Context, req sdk.MCPToolRequest) (*sdk.MCPToolResult, error) {
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.MCPToolResult{OK: false, IsError: true, Error: err.Error()}, nil
	}
	strArg := func(k string) string {
		if req.Args == nil {
			return ""
		}
		s, _ := req.Args[k].(string)
		return strings.TrimSpace(s)
	}

	switch req.ToolName {
	case "search_issues":
		query := firstNonEmpty(strArg("query"), "is:unresolved")
		limit := 15
		if rawLim, ok := req.Args["limit"].(float64); ok && rawLim > 0 && rawLim <= 30 {
			limit = int(rawLim)
		}
		var envs []string
		if e := strArg("environment"); e != "" {
			envs = []string{e}
		} else {
			envs = parseCSVList(req.Config.Get("syncEnvironments"))
		}
		issues, lErr := client.ListIssues(ctx, query, ResolveProjectIDs(ctx, client, req.Config), envs, "14d", limit)
		if lErr != nil {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: lErr.Error()}, nil
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("共检索到 %d 条 Sentry 异常：\n", len(issues)))
		for _, it := range issues {
			sb.WriteString(fmt.Sprintf("- **#%s (%s)** [%s | %s | 事件 %d · 用户 %d] %s (%s)\n",
				it.ID, it.ShortID, it.Level, it.EffectiveStatus(), it.EventCountInt(), it.UserCount, sdk.MaskSensitiveText(it.Title), client.IssueURL(it)))
		}
		return &sdk.MCPToolResult{OK: true, Text: sb.String()}, nil

	case "get_issue_latest_event":
		id := strArg("issueId")
		if id == "" {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: "缺少必填参数 issueId"}, nil
		}
		issue, gErr := client.GetIssue(ctx, id)
		if gErr != nil {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: gErr.Error()}, nil
		}
		evt, eErr := client.GetLatestEvent(ctx, id)
		if eErr != nil {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: eErr.Error()}, nil
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# %s · %s\n- 级别：%s | 状态：%s | 事件：%d | 用户：%d\n- 环境：%s | Release：%s | 请求：%s\n",
			firstNonEmpty(issue.ShortID, issue.ID), sdk.MaskSensitiveText(issue.Title),
			issue.Level, issue.EffectiveStatus(), issue.EventCountInt(), issue.UserCount,
			firstNonEmpty(evt.Environment, "-"), firstNonEmpty(evt.Release, "-"), firstNonEmpty(evt.RequestURL, "-")))
		if len(evt.Frames) > 0 {
			sb.WriteString("\n## 脱敏堆栈帧\n```\n" + strings.Join(evt.Frames, "\n") + "\n```\n")
		}
		if len(evt.Breadcrumbs) > 0 {
			sb.WriteString("\n## Breadcrumbs\n- " + strings.Join(evt.Breadcrumbs, "\n- ") + "\n")
		}
		return &sdk.MCPToolResult{OK: true, Text: sb.String()}, nil

	case "get_release_health":
		limit := 5
		if rawLim, ok := req.Args["limit"].(float64); ok && rawLim > 0 && rawLim <= 15 {
			limit = int(rawLim)
		}
		releases, rErr := client.ListReleases(ctx, limit)
		if rErr != nil {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: rErr.Error()}, nil
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("最近 %d 个发版 Release 健康概况：\n", len(releases)))
		for _, r := range releases {
			sb.WriteString(fmt.Sprintf("- **%s**（创建时间：%s | 新增异常组：%d）\n", r.Version, shortTime(r.DateCreated), r.NewGroups))
		}
		return &sdk.MCPToolResult{OK: true, Text: sb.String()}, nil

	case "resolve_issue_in_next_release":
		if !req.Config.GetBool("allowAgentResolve") {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: "当前插件实例未开启 allowAgentResolve，已拒绝 AI 变更 Sentry 状态"}, nil
		}
		id := strArg("issueId")
		if id == "" {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: "缺少必填参数 issueId"}, nil
		}
		// 安全硬红线：仅允许 AI 标记为 resolvedInNextRelease，绝不允许传 ignore 掩盖故障
		issue, uErr := client.UpdateIssueStatus(ctx, id, map[string]any{
			"status":        "resolved",
			"statusDetails": map[string]any{"inNextRelease": true},
		})
		if uErr != nil {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: uErr.Error()}, nil
		}
		return &sdk.MCPToolResult{OK: true, Text: fmt.Sprintf("已将 Sentry 异常 %s 标记为「下一版本解决 (resolvedInNextRelease)」。", firstNonEmpty(issue.ShortID, id))}, nil

	default:
		// 显式捕获任何尝试让 AI 忽略异常的非法工具名
		if strings.Contains(strings.ToLower(req.ToolName), "ignore") {
			return &sdk.MCPToolResult{OK: false, IsError: true, Error: "安全硬红线拦截：永久禁止 AI 智能体静默忽略线上 Sentry 故障，请交由人工确认"}, nil
		}
		return &sdk.MCPToolResult{OK: false, IsError: true, Error: "未知 MCP 工具：" + req.ToolName}, nil
	}
}

// HandleScheduledJob 执行 10 分钟兜底降噪巡检同步
func HandleScheduledJob(ctx context.Context, req sdk.ScheduledJobRequest) (*sdk.ScheduledJobResult, error) {
	if !req.Config.GetBool("autoSyncEnabled") {
		return &sdk.ScheduledJobResult{OK: true, Summary: "自动转单未开启，跳过本次巡检"}, nil
	}
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.ScheduledJobResult{OK: false, Error: err.Error()}, nil
	}
	plan, err := BuildIncrementalSyncPlan(ctx, client, req.Config)
	if err != nil {
		return &sdk.ScheduledJobResult{OK: false, Error: err.Error()}, nil
	}
	return &sdk.ScheduledJobResult{
		OK:            true,
		Summary:       fmt.Sprintf("命中 %d 条高优线上异常（降噪过滤 %d 条）", len(plan.Upserts), plan.FilteredCount),
		EntityUpserts: plan.Upserts,
	}, nil
}

// HandleWebhook 处理 Sentry Webhook（HMAC-SHA256 验签、降噪转单、Regression 回归唤醒）
func HandleWebhook(ctx context.Context, req sdk.WebhookRequest) (*sdk.WebhookResult, error) {
	if sec := req.Config.Get("webhookSecret"); sec != "" {
		if !verifySentryWebhookSignature(sec, req.Headers, []byte(req.Body)) {
			return nil, fmt.Errorf("Sentry Webhook 签名校验失败")
		}
	}

	var payload struct {
		Action string `json:"action"` // created | resolved | assigned | ignored | regressed
		Data   struct {
			Issue *Issue `json:"issue"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(req.Body), &payload); err != nil {
		return &sdk.WebhookResult{Accepted: false, Summary: "无法解析 Sentry Webhook JSON"}, nil
	}
	if payload.Data.Issue == nil {
		return &sdk.WebhookResult{Accepted: true, EventType: "sentry_" + firstNonEmpty(payload.Action, "event"), Summary: "非 Issue 事件已忽略"}, nil
	}

	issue := *payload.Data.Issue
	if strings.EqualFold(payload.Action, "regressed") && issue.Substatus == "" {
		issue.Substatus = "regressed"
	}
	client, err := NewClientFromConfig(req.Config)
	if err != nil {
		return &sdk.WebhookResult{Accepted: true, EventType: "sentry_" + payload.Action, Summary: "插件配置不完整，跳过处理"}, nil
	}

	res := &sdk.WebhookResult{
		Accepted:     true,
		EventType:    "sentry_issue_" + firstNonEmpty(payload.Action, "updated"),
		Summary:      fmt.Sprintf("收到 Sentry %s (%s / %s)", firstNonEmpty(issue.ShortID, issue.ID), issue.Level, issue.EffectiveStatus()),
		ExternalID:   issue.ID,
		ResourceType: ResourceTypeIssue,
		Status:       issue.EffectiveStatus(),
		URL:          client.IssueURL(issue),
	}

	// Regression 回归事件无论是否首次建单均附带醒目通知唤醒负责人
	if issue.IsRegressed() || strings.EqualFold(payload.Action, "regressed") {
		res.NotifyTitle = fmt.Sprintf("⚠️ Sentry 线上异常回归：%s", firstNonEmpty(issue.ShortID, issue.ID))
		res.NotifyBody = fmt.Sprintf("项目 `%s` 已修复异常再次爆发：%s（级别：%s，影响用户：%d）",
			firstNonEmpty(issue.Project.Slug, "-"), sdk.MaskSensitiveText(issue.Title), issue.Level, issue.UserCount)
	}

	// 开启自动转单且命中降噪阈值时，实时生成幂等 entityUpserts
	if req.Config.GetBool("autoSyncEnabled") && (payload.Action == "created" || payload.Action == "regressed" || payload.Action == "resolved") {
		if ok, reason := ShouldSyncIssue(issue, req.Config); ok {
			mapping := sdk.ParseEntityMappingConfig(req.Config.Get("entityMapping"))
			var latestEvt *EventSummary
			if payload.Action != "resolved" {
				latestEvt, _ = client.GetLatestEvent(ctx, issue.ID)
			}
			if upsert, mapped := BuildIssueUpsert(client, issue, latestEvt, mapping); mapped {
				res.EntityUpserts = []sdk.EntityUpsertSpec{upsert}
			}
		} else {
			res.Summary = fmt.Sprintf("Sentry %s 已由降噪规则过滤（%s）", firstNonEmpty(issue.ShortID, issue.ID), reason)
		}
	}
	return res, nil
}

// ==================== 内部辅助函数 ====================

func collectSentryLinks(ent sdk.EntityContext) []sdk.ExternalLinkSnapshot {
	out := make([]sdk.ExternalLinkSnapshot, 0)
	seen := map[string]struct{}{}
	for _, lk := range ent.DirectLinks {
		if lk.ResourceType == ResourceTypeIssue {
			if _, ok := seen[lk.ExternalID]; !ok {
				seen[lk.ExternalID] = struct{}{}
				out = append(out, lk)
			}
		}
	}
	return out
}

func statusBadgeForSentry(issue Issue) *sdk.PanelBadge {
	switch issue.EffectiveStatus() {
	case "resolved":
		return &sdk.PanelBadge{Label: "已解决", Tone: "success"}
	case "resolvedInNextRelease":
		return &sdk.PanelBadge{Label: "下一版本解决", Tone: "info"}
	case "ignored":
		return &sdk.PanelBadge{Label: "已忽略", Tone: "neutral"}
	default:
		if issue.IsRegressed() {
			return &sdk.PanelBadge{Label: "回归告警", Tone: "danger"}
		}
		return &sdk.PanelBadge{Label: "未解决", Tone: "warning"}
	}
}

func verifySentryWebhookSignature(secret string, headers map[string]string, body []byte) bool {
	var sig string
	for k, v := range headers {
		if strings.EqualFold(k, "Sentry-Hook-Signature") {
			sig = strings.TrimSpace(v)
			break
		}
	}
	if sig == "" {
		return false
	}
	sig = strings.TrimPrefix(sig, "sha256=")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(strings.ToLower(sig)), []byte(expected))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}
