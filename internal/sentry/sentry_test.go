package sentry

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdk "github.com/NexusCube-Technology/nexuswork-plugin-sdk-go"
)

func newMockSentryServer(t *testing.T, issueStatus string, inNextRelease bool) (*httptest.Server, *string) {
	t.Helper()
	var lastUpdateBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sntrys_test_token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/0/organizations/acme-pay/":
			_ = json.NewEncoder(w).Encode(Organization{ID: "1", Slug: "acme-pay", Name: "Acme Pay"})
		case r.URL.Path == "/api/0/organizations/acme-pay/projects/":
			_ = json.NewEncoder(w).Encode([]Project{
				{ID: "101", Slug: "payment-api", Name: "Payment API"},
				{ID: "102", Slug: "checkout-web", Name: "Checkout Web"},
			})
		case r.URL.Path == "/api/0/organizations/acme-pay/issues/":
			q := r.URL.Query().Get("query")
			if strings.Contains(q, "level:fatal") && issueStatus != "unresolved" {
				_ = json.NewEncoder(w).Encode([]Issue{})
				return
			}
			_ = json.NewEncoder(w).Encode([]Issue{
				{
					ID: "88421", ShortID: "PAYMENT-API-4K",
					Title:   "ZeroDivisionError: split ratio sum is zero",
					Culprit: "internal/settle/split.go:142 in CalcMerchantShare",
					Level:   "fatal", Status: issueStatus, Count: "342", UserCount: 48,
					Project: IssueProjectRef{ID: "101", Slug: "payment-api"},
				},
				{
					ID: "88422", ShortID: "PAYMENT-API-5M",
					Title:   "偶发抖动告警",
					Level:   "warning", Status: "unresolved", Count: "3", UserCount: 1,
					Project: IssueProjectRef{ID: "101", Slug: "payment-api"},
				},
			})
		case r.URL.Path == "/api/0/organizations/acme-pay/issues/88421/":
			if r.Method == http.MethodPut {
				var raw map[string]any
				_ = json.NewDecoder(r.Body).Decode(&raw)
				b, _ := json.Marshal(raw)
				lastUpdateBody = string(b)
				_ = json.NewEncoder(w).Encode(Issue{
					ID: "88421", ShortID: "PAYMENT-API-4K", Status: "resolved",
					StatusDetails: map[string]any{"inNextRelease": true},
				})
				return
			}
			details := map[string]any{}
			if inNextRelease {
				details["inNextRelease"] = true
			}
			_ = json.NewEncoder(w).Encode(Issue{
				ID: "88421", ShortID: "PAYMENT-API-4K",
				Title: "ZeroDivisionError: split ratio sum is zero",
				Culprit: "internal/settle/split.go:142 in CalcMerchantShare",
				Level: "fatal", Status: issueStatus, StatusDetails: details,
				Count: "342", UserCount: 48,
				Project: IssueProjectRef{ID: "101", Slug: "payment-api"},
			})
		case r.URL.Path == "/api/0/organizations/acme-pay/issues/88421/events/latest/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventID":     "evt-999",
				"dateCreated": "2026-12-19T10:12:03Z",
				"release":     map[string]any{"version": "payment-api@2.4.1"},
				"tags": []any{
					map[string]any{"key": "environment", "value": "production"},
					map[string]any{"key": "url", "value": "https://pay.acme.com/wxpay?api_token=superSecretToken999"},
				},
				"entries": []any{
					map[string]any{
						"type": "exception",
						"data": map[string]any{
							"values": []any{
								map[string]any{
									"type":  "ZeroDivisionError",
									"value": "integer divide by zero Bearer secretBearerToken123456",
									"stacktrace": map[string]any{
										"frames": []any{
											map[string]any{"filename": "internal/settle/handler.go", "function": "HandleWeChatNotify", "lineNo": float64(88), "inApp": true},
											map[string]any{"filename": "internal/settle/split.go", "function": "CalcMerchantShare", "lineNo": float64(142), "inApp": true},
										},
									},
								},
							},
						},
					},
					map[string]any{
						"type": "breadcrumbs",
						"data": map[string]any{
							"values": []any{
								map[string]any{"category": "db", "message": "SELECT ratios FROM t_merchant_split -> 0 rows", "timestamp": "2026-12-19T10:12:03Z"},
							},
						},
					},
				},
			})
		case r.URL.Path == "/api/0/organizations/acme-pay/releases/":
			_ = json.NewEncoder(w).Encode([]ReleaseInfo{
				{Version: "payment-api@2.4.1", DateCreated: "2026-12-19T09:00:00Z", NewGroups: 1},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	return srv, &lastUpdateBody
}

func TestHealthDiscoveryAndNoiseFilteredSync(t *testing.T) {
	srv, _ := newMockSentryServer(t, "unresolved", false)
	defer srv.Close()

	cfg := sdk.ConfigMap{
		"sentryBaseUrl":    srv.URL,
		"orgSlug":          "acme-pay",
		"authToken":        "sntrys_test_token",
		"autoSyncEnabled":  "true",
		"projectSlugs":     "payment-api",
		"syncEnvironments": "production",
		"minLevel":         "error",
		"minAffectedUsers": "5",
		"entityMapping":    `{"typeMap":{"$sentry_issue":"entity:bug"},"priorityMap":{"fatal":"P0","error":"P1"}}`,
	}

	// 1. /health 连通测试与动态自省
	hRes, err := HandleHealth(context.Background(), sdk.HealthRequest{Config: cfg})
	if err != nil || !hRes.OK || hRes.SyncSchema == nil || len(hRes.SyncSchema.Projects) != 2 {
		t.Fatalf("Health 动态自省失败：%+v err=%v", hRes, err)
	}

	// 2. 定时巡检同步：仅 fatal 达标入库，warning/1人 被降噪过滤，且堆栈脱敏
	jobRes, err := HandleScheduledJob(context.Background(), sdk.ScheduledJobRequest{JobKey: JobIssueSync, Config: cfg})
	if err != nil || !jobRes.OK || len(jobRes.EntityUpserts) != 1 {
		t.Fatalf("期望命中 1 条高优异常并过滤 1 条噪声，实际：%+v err=%v", jobRes, err)
	}
	u := jobRes.EntityUpserts[0]
	if u.EntityTypeKey != "bug" || u.Priority != "P0" || u.ExternalID != "88421" {
		t.Fatalf("EntityUpsert 映射异常：%+v", u)
	}
	if strings.Contains(u.Description, "secretBearerToken123456") || !strings.Contains(u.Description, "split.go:142") {
		t.Fatalf("堆栈提取或脱敏失败：\n%s", u.Description)
	}

	// 3. 验证量级档位防写放大：342 次和 380 次落在同一档位 100+，syncHash 保持不变
	if EventVolumeBucket(342) != EventVolumeBucket(380) || EventVolumeBucket(342) == EventVolumeBucket(1200) {
		t.Fatalf("EventVolumeBucket 分档异常")
	}
}

func TestGuardsResolvedInNextReleaseAndMCPRedline(t *testing.T) {
	// 场景 A：已标记「下一版本解决 (resolvedInNextRelease)」→ 不死锁放行！
	srvResolvedNext, lastUpdate := newMockSentryServer(t, "resolved", true)
	defer srvResolvedNext.Close()

	cfg := sdk.ConfigMap{
		"sentryBaseUrl":     srvResolvedNext.URL,
		"orgSlug":           "acme-pay",
		"authToken":         "sntrys_test_token",
		"allowAgentResolve": "true",
		"webhookSecret":     "wh-sec-123",
	}
	entCtx := sdk.EntityContext{
		EntityCode:  "BUG-108",
		DirectLinks: []sdk.ExternalLinkSnapshot{{ResourceType: ResourceTypeIssue, ExternalID: "88421"}},
	}

	gFatal, _ := HandleGuard(context.Background(), sdk.GuardRequest{Entity: entCtx, CapabilityKey: GuardNoNewFatalIssues, Config: cfg})
	if !gFatal.Passed {
		t.Fatalf("无未解决 Fatal 时应放行，实际：%s", gFatal.Message)
	}
	gLinked, _ := HandleGuard(context.Background(), sdk.GuardRequest{Entity: entCtx, CapabilityKey: GuardLinkedIssuesResolved, Config: cfg})
	if !gLinked.Passed {
		t.Fatalf("resolvedInNextRelease 应放行（防死锁），实际：%s", gLinked.Message)
	}

	// Prompt 注入含脱敏堆栈与 Breadcrumbs
	pRes, err := HandlePromptContext(context.Background(), sdk.PromptContextRequest{Entity: entCtx, Config: cfg})
	if err != nil || len(pRes.Snippets) == 0 || !strings.Contains(pRes.Snippets[0].Content, "CalcMerchantShare") || strings.Contains(pRes.Snippets[0].Content, "superSecretToken999") {
		t.Fatalf("Prompt 上下文脱敏注入异常：%+v err=%v", pRes, err)
	}

	// MCP 仅允许标记下一版本解决，且永久拦截任何 ignore 企图
	mcpRes, _ := HandleMCPTool(context.Background(), sdk.MCPToolRequest{
		ToolName: "resolve_issue_in_next_release",
		Args:     map[string]any{"issueId": "88421"},
		Config:   cfg,
	})
	if !mcpRes.OK || !strings.Contains(*lastUpdate, `"inNextRelease":true`) {
		t.Fatalf("MCP 标记下一版本解决异常：%+v update=%s", mcpRes, *lastUpdate)
	}
	ignoreRes, _ := HandleMCPTool(context.Background(), sdk.MCPToolRequest{
		ToolName: "ignore_issue",
		Args:     map[string]any{"issueId": "88421"},
		Config:   cfg,
	})
	if ignoreRes.OK || !strings.Contains(ignoreRes.Error, "安全硬红线拦截") {
		t.Fatalf("AI 尝试忽略线上故障必须被红线拦截，实际：%+v", ignoreRes)
	}

	// Webhook HMAC-SHA256 验签与 Regression 回归唤醒
	whBody := `{"action":"regressed","data":{"issue":{"id":"88421","shortId":"PAYMENT-API-4K","title":"ZeroDivisionError","level":"fatal","status":"unresolved","count":"350","userCount":50,"project":{"slug":"payment-api"}}}}`
	mac := hmac.New(sha256.New, []byte("wh-sec-123"))
	mac.Write([]byte(whBody))
	sig := hex.EncodeToString(mac.Sum(nil))

	whCfg := sdk.ConfigMap{
		"sentryBaseUrl":   srvResolvedNext.URL,
		"orgSlug":         "acme-pay",
		"authToken":       "sntrys_test_token",
		"webhookSecret":   "wh-sec-123",
		"autoSyncEnabled": "true",
		"entityMapping":   `{"typeMap":{"$sentry_issue":"entity:bug"}}`,
	}
	whRes, err := HandleWebhook(context.Background(), sdk.WebhookRequest{
		Headers: map[string]string{"Sentry-Hook-Signature": sig},
		Body:    whBody,
		Config:  whCfg,
	})
	if err != nil || !whRes.Accepted || !strings.Contains(whRes.NotifyTitle, "回归") || len(whRes.EntityUpserts) != 1 {
		t.Fatalf("Webhook 回归处理异常：%+v err=%v", whRes, err)
	}
}
