package sentry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	sdk "github.com/NexusCube-Technology/nexuswork-plugin-sdk-go"
)

// Client Sentry Cloud (sentry.io) 与 Self-Hosted Sentry 通用 REST API 客户端
type Client struct {
	BaseURL    string
	OrgSlug    string
	AuthToken  string
	HTTPClient *http.Client
}

// NewClientFromConfig 从 NexusWork 解密配置构建 Sentry 客户端
func NewClientFromConfig(cfg sdk.ConfigMap) (*Client, error) {
	base := strings.TrimRight(cfg.Get("sentryBaseUrl"), "/")
	if base == "" {
		base = "https://sentry.io"
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return nil, fmt.Errorf("sentryBaseUrl 必须以 http:// 或 https:// 开头")
	}
	org := cfg.Get("orgSlug")
	if org == "" {
		return nil, fmt.Errorf("缺少必填配置：orgSlug")
	}
	token := cfg.Get("authToken")
	if token == "" {
		return nil, fmt.Errorf("缺少必填配置：authToken")
	}
	return &Client{
		BaseURL:   base,
		OrgSlug:   org,
		AuthToken: token,
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}, nil
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.AuthToken)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("请求 Sentry 失败：%w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("读取 Sentry 响应失败：%w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBody))
		if len(msg) > 240 {
			msg = msg[:240] + "…"
		}
		return fmt.Errorf("Sentry API 返回 HTTP %d：%s", resp.StatusCode, msg)
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("解析 Sentry JSON 失败：%w", err)
		}
	}
	return nil
}

// ==================== Sentry 领域 DTO ====================

type Organization struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type Project struct {
	ID       string `json:"id"`
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Platform string `json:"platform,omitempty"`
}

type Environment struct {
	ID   any    `json:"id"`
	Name string `json:"name"`
}

type IssueProjectRef struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type Issue struct {
	ID            string          `json:"id"`
	ShortID       string          `json:"shortId"`
	Title         string          `json:"title"`
	Culprit       string          `json:"culprit"`
	Permalink     string          `json:"permalink"`
	Level         string          `json:"level"`      // fatal | error | warning | info
	Status        string          `json:"status"`     // unresolved | resolved | ignored
	Substatus     string          `json:"substatus"`  // ongoing | escalating | regressed | new ...
	StatusDetails map[string]any  `json:"statusDetails,omitempty"`
	Count         string          `json:"count"`
	UserCount     int             `json:"userCount"`
	FirstSeen     string          `json:"firstSeen"`
	LastSeen      string          `json:"lastSeen"`
	Project       IssueProjectRef `json:"project"`
	Metadata      map[string]any  `json:"metadata,omitempty"`
	// 可选：来自 Webhook 或最新事件提取的补充字段
	Environment string `json:"-"`
	Release     string `json:"-"`
}

// EventCountInt 安全解析 Sentry 字符串形式的累计事件数
func (i Issue) EventCountInt() int {
	n, err := strconv.Atoi(strings.TrimSpace(i.Count))
	if err != nil {
		return 0
	}
	return n
}

// IsRegressed 判断该异常是否处于回归状态
func (i Issue) IsRegressed() bool {
	return strings.EqualFold(strings.TrimSpace(i.Substatus), "regressed")
}

// EffectiveStatus 返回包含 resolvedInNextRelease 语义的归一化状态
func (i Issue) EffectiveStatus() string {
	if strings.EqualFold(i.Status, "resolved") {
		if i.StatusDetails != nil {
			if _, ok := i.StatusDetails["inNextRelease"]; ok {
				return "resolvedInNextRelease"
			}
		}
		return "resolved"
	}
	return strings.ToLower(strings.TrimSpace(i.Status))
}

type EventSummary struct {
	EventID     string
	DateCreated string
	Environment string
	Release     string
	RequestURL  string
	Tags        map[string]string
	Frames      []string
	Breadcrumbs []string
}

type ReleaseInfo struct {
	Version      string `json:"version"`
	ShortVersion string `json:"shortVersion"`
	DateCreated  string `json:"dateCreated"`
	NewGroups    int    `json:"newGroups"`
	LastDeploy   any    `json:"lastDeploy,omitempty"`
}

// ==================== API 操作方法 ====================

func (c *Client) VerifyOrg(ctx context.Context) (*Organization, error) {
	var org Organization
	if err := c.doJSON(ctx, http.MethodGet, "/api/0/organizations/"+url.PathEscape(c.OrgSlug)+"/", nil, &org); err != nil {
		return nil, err
	}
	return &org, nil
}

func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	var projects []Project
	if err := c.doJSON(ctx, http.MethodGet, "/api/0/organizations/"+url.PathEscape(c.OrgSlug)+"/projects/", nil, &projects); err != nil {
		return nil, err
	}
	return projects, nil
}

func (c *Client) ListProjectEnvironments(ctx context.Context, projectSlug string) ([]Environment, error) {
	var envs []Environment
	path := fmt.Sprintf("/api/0/projects/%s/%s/environments/", url.PathEscape(c.OrgSlug), url.PathEscape(projectSlug))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &envs); err != nil {
		return nil, err
	}
	return envs, nil
}

func (c *Client) ListIssues(ctx context.Context, query string, projectIDs []string, environments []string, statsPeriod string, limit int) ([]Issue, error) {
	q := url.Values{}
	if strings.TrimSpace(query) != "" {
		q.Set("query", strings.TrimSpace(query))
	}
	for _, pid := range projectIDs {
		if strings.TrimSpace(pid) != "" {
			q.Add("project", strings.TrimSpace(pid))
		}
	}
	for _, env := range environments {
		if strings.TrimSpace(env) != "" {
			q.Add("environment", strings.TrimSpace(env))
		}
	}
	if strings.TrimSpace(statsPeriod) != "" {
		q.Set("statsPeriod", strings.TrimSpace(statsPeriod))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/0/organizations/" + url.PathEscape(c.OrgSlug) + "/issues/?" + q.Encode()
	var issues []Issue
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &issues); err != nil {
		return nil, err
	}
	return issues, nil
}

func (c *Client) GetIssue(ctx context.Context, issueID string) (*Issue, error) {
	id := strings.TrimSpace(issueID)
	var issue Issue
	path := fmt.Sprintf("/api/0/organizations/%s/issues/%s/", url.PathEscape(c.OrgSlug), url.PathEscape(id))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &issue); err != nil {
		// 兼容旧版 Self-Hosted Sentry 的 /api/0/issues/{id}/ 路由
		if err2 := c.doJSON(ctx, http.MethodGet, "/api/0/issues/"+url.PathEscape(id)+"/", nil, &issue); err2 != nil {
			return nil, err
		}
	}
	return &issue, nil
}

func (c *Client) GetLatestEvent(ctx context.Context, issueID string) (*EventSummary, error) {
	id := strings.TrimSpace(issueID)
	var raw map[string]any
	path := fmt.Sprintf("/api/0/organizations/%s/issues/%s/events/latest/", url.PathEscape(c.OrgSlug), url.PathEscape(id))
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &raw); err != nil {
		if err2 := c.doJSON(ctx, http.MethodGet, "/api/0/issues/"+url.PathEscape(id)+"/events/latest/", nil, &raw); err2 != nil {
			return nil, err
		}
	}
	return ParseEventSummary(raw), nil
}

func (c *Client) UpdateIssueStatus(ctx context.Context, issueID string, payload map[string]any) (*Issue, error) {
	id := strings.TrimSpace(issueID)
	var issue Issue
	path := fmt.Sprintf("/api/0/organizations/%s/issues/%s/", url.PathEscape(c.OrgSlug), url.PathEscape(id))
	if err := c.doJSON(ctx, http.MethodPut, path, payload, &issue); err != nil {
		if err2 := c.doJSON(ctx, http.MethodPut, "/api/0/issues/"+url.PathEscape(id)+"/", payload, &issue); err2 != nil {
			return nil, err
		}
	}
	return &issue, nil
}

func (c *Client) ListReleases(ctx context.Context, limit int) ([]ReleaseInfo, error) {
	if limit <= 0 || limit > 15 {
		limit = 5
	}
	var releases []ReleaseInfo
	path := fmt.Sprintf("/api/0/organizations/%s/releases/?per_page=%d", url.PathEscape(c.OrgSlug), limit)
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &releases); err != nil {
		return nil, err
	}
	return releases, nil
}

// IssueURL 兜底生成 Sentry Issue 浏览器直达地址
func (c *Client) IssueURL(issue Issue) string {
	if strings.TrimSpace(issue.Permalink) != "" {
		return strings.TrimSpace(issue.Permalink)
	}
	return fmt.Sprintf("%s/organizations/%s/issues/%s/", c.BaseURL, url.PathEscape(c.OrgSlug), url.PathEscape(issue.ID))
}

// ParseEventSummary 从 Sentry Event 原始 JSON 提取脱敏的 Top 堆栈帧、Breadcrumbs、Tags 与请求上下文
func ParseEventSummary(raw map[string]any) *EventSummary {
	sum := &EventSummary{
		Tags: map[string]string{},
	}
	if raw == nil {
		return sum
	}
	sum.EventID, _ = raw["eventID"].(string)
	if sum.EventID == "" {
		sum.EventID, _ = raw["id"].(string)
	}
	sum.DateCreated, _ = raw["dateCreated"].(string)
	if rel, ok := raw["release"].(map[string]any); ok {
		sum.Release, _ = rel["version"].(string)
	} else if relStr, ok := raw["release"].(string); ok {
		sum.Release = relStr
	}

	// 1. 提取 Tags（脱敏）
	if rawTags, ok := raw["tags"].([]any); ok {
		for _, rt := range rawTags {
			tm, ok := rt.(map[string]any)
			if !ok {
				continue
			}
			k, _ := tm["key"].(string)
			v, _ := tm["value"].(string)
			if k == "" || v == "" {
				continue
			}
			cleanV := sdk.MaskSensitiveText(v)
			sum.Tags[k] = cleanV
			if k == "environment" && sum.Environment == "" {
				sum.Environment = cleanV
			}
			if k == "release" && sum.Release == "" {
				sum.Release = cleanV
			}
			if k == "url" && sum.RequestURL == "" {
				sum.RequestURL = cleanV
			}
		}
	}

	// 2. 遍历 entries 提取 exception 堆栈帧、breadcrumbs 与 request URL
	entries, _ := raw["entries"].([]any)
	for _, rawEntry := range entries {
		em, ok := rawEntry.(map[string]any)
		if !ok {
			continue
		}
		entryType, _ := em["type"].(string)
		data, _ := em["data"].(map[string]any)
		if data == nil {
			continue
		}
		switch entryType {
		case "exception":
			vals, _ := data["values"].([]any)
			for _, rv := range vals {
				vm, ok := rv.(map[string]any)
				if !ok {
					continue
				}
				excType, _ := vm["type"].(string)
				excVal, _ := vm["value"].(string)
				if excType != "" || excVal != "" {
					sum.Frames = append(sum.Frames, sdk.MaskSensitiveText(strings.TrimSpace(excType+": "+excVal)))
				}
				st, _ := vm["stacktrace"].(map[string]any)
				if st == nil {
					continue
				}
				frames, _ := st["frames"].([]any)
				// Sentry 栈帧按调用顺序排列，最靠近崩溃点的在末尾，倒序取前 8 帧最直观
				taken := 0
				for i := len(frames) - 1; i >= 0 && taken < 8; i-- {
					fm, ok := frames[i].(map[string]any)
					if !ok {
						continue
					}
					fn, _ := fm["filename"].(string)
					if fn == "" {
						fn, _ = fm["absPath"].(string)
					}
					funcName, _ := fm["function"].(string)
					lineNo := ""
					if ln, ok := fm["lineNo"].(float64); ok && ln > 0 {
						lineNo = ":" + strconv.Itoa(int(ln))
					}
					inAppMark := ""
					if inApp, ok := fm["inApp"].(bool); ok && inApp {
						inAppMark = " [in-app]"
					}
					line := fmt.Sprintf("  at %s%s (%s)%s", firstNonEmpty(fn, "<unknown>"), lineNo, firstNonEmpty(funcName, "<anonymous>"), inAppMark)
					sum.Frames = append(sum.Frames, sdk.MaskSensitiveText(line))
					taken++
				}
			}
		case "breadcrumbs":
			vals, _ := data["values"].([]any)
			start := len(vals) - 5
			if start < 0 {
				start = 0
			}
			for _, rb := range vals[start:] {
				bm, ok := rb.(map[string]any)
				if !ok {
					continue
				}
				cat, _ := bm["category"].(string)
				msg, _ := bm["message"].(string)
				ts, _ := bm["timestamp"].(string)
				if msg == "" {
					if bData, ok := bm["data"].(map[string]any); ok {
						u, _ := bData["url"].(string)
						m, _ := bData["method"].(string)
						if u != "" {
							msg = strings.TrimSpace(m + " " + u)
						}
					}
				}
				if msg == "" {
					continue
				}
				sum.Breadcrumbs = append(sum.Breadcrumbs, sdk.MaskSensitiveText(fmt.Sprintf("%s [%s] %s", shortTime(ts), firstNonEmpty(cat, "event"), sdk.TruncateRunes(msg, 160))))
			}
		case "request":
			if u, ok := data["url"].(string); ok && u != "" && sum.RequestURL == "" {
				method, _ := data["method"].(string)
				sum.RequestURL = sdk.MaskSensitiveText(strings.TrimSpace(method + " " + u))
			}
		}
	}
	return sum
}

func shortTime(iso string) string {
	s := strings.TrimSpace(iso)
	if idx := strings.Index(s, "T"); idx >= 0 && len(s) >= idx+9 {
		return s[idx+1 : idx+9]
	}
	return firstNonEmpty(s, "-")
}
