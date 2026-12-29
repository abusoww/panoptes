package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTempKeys(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "api-keys.yml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadTenants(t *testing.T) {
	keysFilePath = writeTempKeys(t, `
tenants:
  - name: alpha
    key: pnpt_alpha_123
    default: true
    telegram_chat_ids:
      - "-100111"
      - "-100222"
  - name: beta
    key: pnpt_beta_456
    telegram_chat_ids:
      - "-100333"
  - name: empty
    key: pnpt_empty_789
    telegram_chat_ids: []
`)
	loadTenants()

	mu.RLock()
	defer mu.RUnlock()

	if len(tenants) != 3 {
		t.Fatalf("expected 3 tenants, got %d", len(tenants))
	}
	if len(tenants["alpha"]) != 2 {
		t.Fatalf("expected 2 chat IDs for alpha, got %d", len(tenants["alpha"]))
	}
	if len(tenants["beta"]) != 1 {
		t.Fatalf("expected 1 chat ID for beta, got %d", len(tenants["beta"]))
	}
	if len(defaultChatIDs) != 2 {
		t.Fatalf("expected 2 default chat IDs, got %d", len(defaultChatIDs))
	}
	if defaultChatIDs[0] != "-100111" {
		t.Fatalf("expected default chat ID -100111, got %s", defaultChatIDs[0])
	}
}

func TestLoadTenantsNumericChatID(t *testing.T) {
	keysFilePath = writeTempKeys(t, `
tenants:
  - name: numeric
    key: pnpt_num_123
    default: true
    telegram_chat_ids:
      - -100999888
`)
	loadTenants()

	mu.RLock()
	defer mu.RUnlock()

	if len(defaultChatIDs) != 1 {
		t.Fatalf("expected 1 default chat ID, got %d", len(defaultChatIDs))
	}
	if defaultChatIDs[0] != "-100999888" {
		t.Fatalf("expected -100999888, got %s", defaultChatIDs[0])
	}
}

func TestGetChatIDs(t *testing.T) {
	mu.Lock()
	tenants = map[string][]string{
		"alpha": {"-100111", "-100222"},
		"empty": {},
	}
	defaultChatIDs = []string{"-100999"}
	mu.Unlock()

	ids := getChatIDs("alpha")
	if len(ids) != 2 || ids[0] != "-100111" {
		t.Fatalf("expected alpha's chat IDs, got %v", ids)
	}

	ids = getChatIDs("unknown")
	if len(ids) != 1 || ids[0] != "-100999" {
		t.Fatalf("expected default chat IDs for unknown tenant, got %v", ids)
	}

	ids = getChatIDs("")
	if len(ids) != 1 || ids[0] != "-100999" {
		t.Fatalf("expected default chat IDs for empty tenant, got %v", ids)
	}

	ids = getChatIDs("empty")
	if len(ids) != 1 || ids[0] != "-100999" {
		t.Fatalf("expected default chat IDs for tenant with empty list, got %v", ids)
	}
}

func TestFormatMessageFiring(t *testing.T) {
	a := alert{
		Labels:      map[string]string{"severity": "critical", "alertname": "HighCPU", "instance": "srv1:9100"},
		Annotations: map[string]string{"summary": "CPU is high", "description": "CPU above 95%"},
	}
	msg := formatMessage(a, "firing")
	if !strings.HasPrefix(msg, "[CRITICAL] HighCPU (srv1:9100)") {
		t.Fatalf("unexpected message: %s", msg)
	}
	if !strings.Contains(msg, "CPU is high") || !strings.Contains(msg, "CPU above 95%") {
		t.Fatalf("missing annotations in message: %s", msg)
	}
}

func TestFormatMessageResolved(t *testing.T) {
	a := alert{
		Labels:      map[string]string{"severity": "warning", "alertname": "DiskLow"},
		Annotations: map[string]string{"summary": "Disk recovered"},
	}
	msg := formatMessage(a, "resolved")
	if !strings.HasPrefix(msg, "[RESOLVED] DiskLow") {
		t.Fatalf("unexpected message: %s", msg)
	}
	if strings.Contains(msg, "(") {
		t.Fatalf("should not have instance in message: %s", msg)
	}
}

func TestFormatMessageNoAnnotations(t *testing.T) {
	a := alert{
		Labels: map[string]string{"alertname": "Test"},
	}
	msg := formatMessage(a, "firing")
	if msg != "[UNKNOWN] Test" {
		t.Fatalf("expected '[UNKNOWN] Test', got '%s'", msg)
	}
}

func TestHandleHealth(t *testing.T) {
	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()
	handleHealth(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var body map[string]string
	json.NewDecoder(w.Body).Decode(&body)
	if body["status"] != "healthy" {
		t.Fatalf("expected healthy, got %s", body["status"])
	}
}

func TestHandleReload(t *testing.T) {
	keysFilePath = writeTempKeys(t, `
tenants:
  - name: test
    key: pnpt_test_123
    telegram_chat_ids:
      - "-100test"
`)
	req := httptest.NewRequest("POST", "/reload", nil)
	w := httptest.NewRecorder()
	handleReload(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var body map[string]any
	json.NewDecoder(w.Body).Decode(&body)
	if body["status"] != "reloaded" {
		t.Fatalf("expected reloaded, got %v", body["status"])
	}
	if body["tenants"].(float64) != 1 {
		t.Fatalf("expected 1 tenant, got %v", body["tenants"])
	}
}

func TestHandleWebhook(t *testing.T) {
	tgServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer tgServer.Close()

	origAPI := telegramAPI
	telegramAPI = tgServer.URL + "/%s"
	botToken = "test-token"
	defer func() {
		telegramAPI = origAPI
		botToken = ""
	}()

	mu.Lock()
	tenants = map[string][]string{"lab": {"-100lab1", "-100lab2"}}
	defaultChatIDs = []string{"-100default"}
	mu.Unlock()

	payload := `{
		"status": "firing",
		"alerts": [
			{
				"status": "firing",
				"labels": {"alertname": "HighCPU", "severity": "critical", "tenant": "lab", "instance": "srv1:9100"},
				"annotations": {"summary": "CPU high"}
			},
			{
				"status": "firing",
				"labels": {"alertname": "DiskFull", "severity": "warning"},
				"annotations": {"summary": "Disk full"}
			}
		]
	}`

	req := httptest.NewRequest("POST", "/webhook", strings.NewReader(payload))
	w := httptest.NewRecorder()
	handleWebhook(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var body map[string][]webhookResult
	json.NewDecoder(w.Body).Decode(&body)
	results := body["results"]

	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}

	if results[0].Alert != "HighCPU" || results[0].Tenant != "lab" || results[0].SentTo != 2 || results[0].TotalChats != 2 {
		t.Fatalf("unexpected first result: %+v", results[0])
	}

	if results[1].Alert != "DiskFull" || results[1].Tenant != "default" || results[1].SentTo != 1 || results[1].TotalChats != 1 {
		t.Fatalf("unexpected second result: %+v", results[1])
	}
}

func TestHandleWebhookInvalidJSON(t *testing.T) {
	req := httptest.NewRequest("POST", "/webhook", strings.NewReader("not json"))
	w := httptest.NewRecorder()
	handleWebhook(w, req)

	if w.Code != 400 {
		t.Fatalf("expected 400 for invalid json, got %d", w.Code)
	}
}

func TestHandleWebhookEmptyAlertsReturnsEmptyArray(t *testing.T) {
	req := httptest.NewRequest("POST", "/webhook", strings.NewReader(`{"status":"firing","alerts":[]}`))
	w := httptest.NewRecorder()
	handleWebhook(w, req)

	if w.Code != 200 {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), "null") {
		t.Fatalf("expected empty JSON array, got %s", w.Body.String())
	}
}

func TestHandleReloadFailureReturns500(t *testing.T) {
	keysFilePath = writeTempKeys(t, "tenants: [invalid")
	req := httptest.NewRequest("POST", "/reload", nil)
	w := httptest.NewRecorder()
	handleReload(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on invalid keys file, got %d", w.Code)
	}
}

func TestFormatMessageTruncatesLongText(t *testing.T) {
	a := alert{
		Labels:      map[string]string{"severity": "critical", "alertname": "VerboseAlert"},
		Annotations: map[string]string{"description": strings.Repeat("x", 5000)},
	}
	msg := formatMessage(a, "firing")
	if len([]rune(msg)) != maxTelegramMessageLen {
		t.Fatalf("expected length %d, got %d", maxTelegramMessageLen, len([]rune(msg)))
	}
	if !strings.HasSuffix(msg, "...") {
		t.Fatalf("expected truncated message to end with '...'")
	}
}

func TestSendTelegramDoesNotLeakTokenInLogs(t *testing.T) {
	deadServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := deadServer.URL
	deadServer.Close()

	origAPI := telegramAPI
	origToken := botToken
	origLogger := slog.Default()
	telegramAPI = deadURL + "/bot%s/sendMessage"
	botToken = "123456:SUPER_SECRET_BOT_TOKEN"

	var logBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))
	defer func() {
		telegramAPI = origAPI
		botToken = origToken
		slog.SetDefault(origLogger)
	}()

	ok := sendTelegram(context.Background(), "-100123", "test alert")
	if ok {
		t.Fatal("expected sendTelegram to fail against closed server")
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "failed to send telegram message") {
		t.Fatalf("expected error log entry, got: %q", logged)
	}
	if strings.Contains(logged, botToken) {
		t.Fatalf("bot token leaked in logs: %s", logged)
	}
}

func TestWatchFileRetriesAfterFailedLoad(t *testing.T) {
	path := writeTempKeys(t, "tenants: [broken")
	keysFilePath = path

	mu.Lock()
	tenants = make(map[string][]string)
	defaultChatIDs = nil
	mu.Unlock()

	origInterval := reloadInterval
	reloadInterval = 15 * time.Millisecond
	defer func() { reloadInterval = origInterval }()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		watchFile(ctx, time.Time{})
		close(done)
	}()

	time.Sleep(40 * time.Millisecond)

	// Preserve the exact same mtime to prove a failed parse did not advance lastMtime.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	validYAML := "tenants:\n  - name: recovered\n    key: pnpt_rec_1\n    telegram_chat_ids:\n      - \"-100777\"\n"
	if err := os.WriteFile(path, []byte(validYAML), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		ids := getChatIDs("recovered")
		if len(ids) == 1 && ids[0] == "-100777" {
			cancel()
			<-done
			return
		}
		time.Sleep(15 * time.Millisecond)
	}

	cancel()
	<-done
	t.Fatal("watchFile did not retry loading tenants after initial parse error")
}

func TestHandleWebhookDeliversAfterCallerDisconnects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	received := 0
	telegram := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received++
		cancel()
		w.WriteHeader(http.StatusOK)
	}))
	defer telegram.Close()

	origAPI, origToken := telegramAPI, botToken
	telegramAPI = telegram.URL + "/bot%s/sendMessage"
	botToken = "test-token"
	defer func() { telegramAPI, botToken = origAPI, origToken }()

	mu.Lock()
	tenants = map[string][]string{"acme": {"1", "2", "3"}}
	mu.Unlock()

	body := `{"status":"firing","alerts":[{"labels":{"tenant":"acme","alertname":"Test"}}]}`
	req := httptest.NewRequest("POST", "/webhook", strings.NewReader(body)).WithContext(ctx)
	handleWebhook(httptest.NewRecorder(), req)

	if received != 3 {
		t.Fatalf("expected all 3 chats to be notified, got %d", received)
	}
}
