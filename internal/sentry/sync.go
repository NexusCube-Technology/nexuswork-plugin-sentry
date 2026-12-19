package sentry

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	sdk "github.com/NexusCube-Technology/nexuswork-plugin-sdk-go"
)

func parseCSVList(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	})
	seen := map[string]struct{}{}
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func levelRank(level string) int {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "fatal":
		return 3
	case "error":
		return 2
	case "warning":
		return 1
	default:
		return 0
	}
}

// EventVolumeBucket 将累计事件数折算为量级档位，避免高频线上报错每秒 +1 触发 syncHash 抖动写放大
func EventVolumeBucket(count int) string {
	switch {
	case count >= 10000:
		return "10000+"
	case count >= 1000:
		return "1000+"
	case count >= 100:
		return "100+"
	case count >= 10:
		return "10+"
	default:
		return "1-9"
	}
}

// DiscoverSyncSchema 并发拉取 Sentry 组织项目与动态可映射元数据（供前端 entity_mapping 控件动态渲染）
func DiscoverSyncSchema(ctx context.Context, client *Client, cfg sdk.ConfigMap) *sdk.ExternalSyncSchema {
	schema := &sdk.ExternalSyncSchema{
		BoardType:   "generic",
		RefreshedAt: time.Now().UTC().Format(time.RFC3339),
		SourceTypes: []sdk.ExternalSyncSourceType{
			{
				ID:       SourceTypeIssue,
				Name:     "Sentry Issue",
				SubLabel: "线上异常",
				Kind:     "issue",
			},
		},
		Priorities: []string{"fatal", "error", "warning"},
		Fields: []sdk.ExternalSyncField{
			{ID: "shortId", Label: "Sentry 异常编号 (shortId)"},
			{ID: "project", Label: "来源项目 (project)"},
			{ID: "environment", Label: "运行环境 (environment)"},
			{ID: "level", Label: "异常级别 (level)"},
			{ID: "culprit", Label: "崩溃位置 (culprit)"},
			{ID: "release", Label: "发版版本 (release)"},
			{ID: "userCount", Label: "影响用户数 (userCount)"},
			{ID: "count", Label: "累计事件数 (count)"},
		},
		Statuses: []string{"unresolved", "resolvedInNextRelease", "resolved", "ignored"},
	}

	projects, err := client.ListProjects(ctx)
	if err == nil {
		for _, p := range projects {
			schema.Projects = append(schema.Projects, sdk.ConfigFieldOption{
				Value: p.Slug,
				Label: fmt.Sprintf("%s (%s)", firstNonEmpty(p.Name, p.Slug), p.Slug),
			})
		}
	}
	return schema
}

// ResolveProjectIDs 将配置的 projectSlugs 并发映射为 Sentry API 所需的数字 project IDs
func ResolveProjectIDs(ctx context.Context, client *Client, cfg sdk.ConfigMap) []string {
	wanted := parseCSVList(cfg.Get("projectSlugs"))
	if len(wanted) == 0 {
		return nil
	}
	projects, err := client.ListProjects(ctx)
	if err != nil {
		return nil
	}
	bySlug := map[string]string{}
	for _, p := range projects {
		bySlug[strings.ToLower(p.Slug)] = p.ID
	}
	out := make([]string, 0, len(wanted))
	for _, w := range wanted {
		if id, ok := bySlug[strings.ToLower(w)]; ok && id != "" {
			out = append(out, id)
		}
	}
	return out
}

// ShouldSyncIssue 严格执行降噪阈值判定（环境白名单 + 最低级别 + 最低影响用户数，fatal 级别豁免用户数阈值直通）
func ShouldSyncIssue(issue Issue, cfg sdk.ConfigMap) (bool, string) {
	// 1. 监控项目白名单
	wantedProjects := parseCSVList(cfg.Get("projectSlugs"))
	if len(wantedProjects) > 0 && issue.Project.Slug != "" {
		matched := false
		for _, wp := range wantedProjects {
			if strings.EqualFold(wp, issue.Project.Slug) {
				matched = true
				break
			}
		}
		if !matched {
			return false, "不在监控项目白名单内"
		}
	}

	// 2. 环境白名单（若事件携带了环境信息）
	wantedEnvs := parseCSVList(cfg.Get("syncEnvironments"))
	if len(wantedEnvs) > 0 && strings.TrimSpace(issue.Environment) != "" {
		matched := false
		for _, we := range wantedEnvs {
			if strings.EqualFold(we, strings.TrimSpace(issue.Environment)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, fmt.Sprintf("环境 %s 不在监控白名单内", issue.Environment)
		}
	}

	// 3. 最低异常级别
	minLvl := cfg.Get("minLevel")
	if minLvl == "" {
		minLvl = "error"
	}
	if levelRank(issue.Level) < levelRank(minLvl) {
		return false, fmt.Sprintf("级别 %s 低于阈值 %s", issue.Level, minLvl)
	}

	// 4. 最低影响用户数（fatal 致命崩溃与回归告警默认豁免直通）
	minUsers := 1
	if rawMin := cfg.Get("minAffectedUsers"); rawMin != "" {
		if n, err := strconv.Atoi(rawMin); err == nil && n > 1 {
			minUsers = n
		}
	}
	if !strings.EqualFold(issue.Level, "fatal") && !issue.IsRegressed() && issue.UserCount < minUsers {
		return false, fmt.Sprintf("影响用户数 %d 低于阈值 %d", issue.UserCount, minUsers)
	}

	return true, ""
}

// BuildIssueUpsert 将命中的 Sentry Issue 按管理员动态映射配置转换为幂等 EntityUpsertSpec
func BuildIssueUpsert(client *Client, issue Issue, latestEvt *EventSummary, mapping sdk.EntityMappingConfig) (sdk.EntityUpsertSpec, bool) {
	targetVal := strings.TrimSpace(mapping.TypeMap[SourceTypeIssue])
	if !strings.HasPrefix(targetVal, "entity:") {
		return sdk.EntityUpsertSpec{}, false
	}
	targetType := strings.TrimSpace(strings.TrimPrefix(targetVal, "entity:"))
	if targetType == "" || strings.TrimSpace(issue.ID) == "" {
		return sdk.EntityUpsertSpec{}, false
	}

	// 优先级映射（优先使用管理员配置，缺省按 fatal→P0 / error→P1 / warning→P2）
	lvlKey := strings.ToLower(strings.TrimSpace(issue.Level))
	priority := defaultLevelPriority(lvlKey)
	if mappedP, ok := mapping.PriorityMap[lvlKey]; ok && strings.TrimSpace(mappedP) != "" {
		priority = strings.ToUpper(strings.TrimSpace(mappedP))
	}

	env := issue.Environment
	rel := issue.Release
	if latestEvt != nil {
		if env == "" {
			env = latestEvt.Environment
		}
		if rel == "" {
			rel = latestEvt.Release
		}
	}

	fieldValues := map[string]string{
		"shortId":     issue.ShortID,
		"project":     issue.Project.Slug,
		"environment": env,
		"level":       lvlKey,
		"culprit":     issue.Culprit,
		"release":     rel,
		"userCount":   strconv.Itoa(issue.UserCount),
		"count":       strconv.Itoa(issue.EventCountInt()),
	}

	attrs := map[string]string{
		"Sentry 异常": firstNonEmpty(issue.ShortID, issue.ID),
		"Sentry 状态": issue.EffectiveStatus(),
		"异常级别":      lvlKey,
		"影响用户":      strconv.Itoa(issue.UserCount),
	}
	if env != "" {
		attrs["环境"] = env
	}
	if rel != "" {
		attrs["发版版本"] = rel
	}
	for extField, nwAttr := range mapping.FieldMappings {
		if strings.TrimSpace(nwAttr) == "" {
			continue
		}
		if val := strings.TrimSpace(fieldValues[extField]); val != "" {
			attrs[nwAttr] = val
		}
	}

	var desc strings.Builder
	desc.WriteString(fmt.Sprintf("**Sentry 异常**：`%s`（项目：`%s` | 级别：`%s` | 环境：`%s`）\n",
		firstNonEmpty(issue.ShortID, issue.ID), firstNonEmpty(issue.Project.Slug, "-"), lvlKey, firstNonEmpty(env, "-")))
	if issue.IsRegressed() {
		desc.WriteString("\n> ⚠️ **回归告警（Regression）**：该异常曾已修复，现再次触发。\n")
	}
	if issue.Culprit != "" {
		desc.WriteString(fmt.Sprintf("\n**崩溃入口**：`%s`\n", sdk.MaskSensitiveText(issue.Culprit)))
	}
	if latestEvt != nil && len(latestEvt.Frames) > 0 {
		desc.WriteString("\n**脱敏 Top 堆栈**：\n```\n" + strings.Join(latestEvt.Frames, "\n") + "\n```\n")
	}
	desc.WriteString(fmt.Sprintf("\n[在 Sentry 中查看完整上下文](%s)", client.IssueURL(issue)))

	title := sdk.MaskSensitiveText(firstNonEmpty(issue.Title, issue.ShortID, "Sentry Issue "+issue.ID))
	spec := sdk.EntityUpsertSpec{
		ExternalID:     issue.ID,
		ResourceType:   ResourceTypeIssue,
		ExternalURL:    client.IssueURL(issue),
		EntityTypeKey:  targetType,
		Title:          sdk.TruncateRunes(title, 180),
		Description:    desc.String(),
		Priority:       priority,
		ExternalStatus: issue.EffectiveStatus(),
		Attributes:     attrs,
		Meta: map[string]any{
			"shortId":   issue.ShortID,
			"project":   issue.Project.Slug,
			"level":     lvlKey,
			"regressed": issue.IsRegressed(),
		},
	}
	// 采用量级档位计算 syncHash，彻底避免事件数每秒 +1 造成数据库写放大
	spec.SyncHash = sdk.ComputeSyncHash(map[string]any{
		"id":           issue.ID,
		"title":        spec.Title,
		"status":       spec.ExternalStatus,
		"level":        lvlKey,
		"regressed":    issue.IsRegressed(),
		"release":      rel,
		"volumeBucket": EventVolumeBucket(issue.EventCountInt()),
		"userBucket":   EventVolumeBucket(issue.UserCount),
	})
	return spec, true
}

// SyncPlanResult 增量同步计划统计
type SyncPlanResult struct {
	Upserts       []sdk.EntityUpsertSpec
	FilteredCount int
}

// BuildIncrementalSyncPlan 拉取监控项目未解决异常，按降噪门槛与动态映射构造 entityUpserts
func BuildIncrementalSyncPlan(ctx context.Context, client *Client, cfg sdk.ConfigMap) (*SyncPlanResult, error) {
	mapping := sdk.ParseEntityMappingConfig(cfg.Get("entityMapping"))
	plan := &SyncPlanResult{}
	if !strings.HasPrefix(strings.TrimSpace(mapping.TypeMap[SourceTypeIssue]), "entity:") {
		return plan, nil
	}

	projIDs := ResolveProjectIDs(ctx, client, cfg)
	envs := parseCSVList(cfg.Get("syncEnvironments"))
	issues, err := client.ListIssues(ctx, "is:unresolved", projIDs, envs, "24h", 30)
	if err != nil {
		return plan, err
	}

	// 筛选达标异常并并发拉取前 10 条最新事件堆栈（控制公网耗时）
	passed := make([]Issue, 0, len(issues))
	for _, it := range issues {
		if len(envs) == 1 && it.Environment == "" {
			it.Environment = envs[0]
		}
		if ok, _ := ShouldSyncIssue(it, cfg); ok {
			passed = append(passed, it)
		} else {
			plan.FilteredCount++
		}
	}

	latestByID := make(map[string]*EventSummary, len(passed))
	var mu sync.Mutex
	var wg sync.WaitGroup
	fetchLimit := len(passed)
	if fetchLimit > 10 {
		fetchLimit = 10
	}
	for i := 0; i < fetchLimit; i++ {
		issueID := passed[i].ID
		wg.Add(1)
		go func() {
			defer wg.Done()
			if evt, eErr := client.GetLatestEvent(ctx, issueID); eErr == nil && evt != nil {
				mu.Lock()
				latestByID[issueID] = evt
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	for _, it := range passed {
		if upsert, ok := BuildIssueUpsert(client, it, latestByID[it.ID], mapping); ok {
			plan.Upserts = append(plan.Upserts, upsert)
		}
	}
	return plan, nil
}

func defaultLevelPriority(level string) string {
	switch level {
	case "fatal":
		return "P0"
	case "error":
		return "P1"
	case "warning":
		return "P2"
	default:
		return "P3"
	}
}
