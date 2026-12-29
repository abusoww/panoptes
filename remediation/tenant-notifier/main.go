package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxTelegramMessageLen = 4096
	maxWebhookBodyBytes   = 1 << 20
)

type tenantEntry struct {
	Name            string   `yaml:"name"`
	Key             string   `yaml:"key"`
	Default         bool     `yaml:"default"`
	TelegramChatIDs []string `yaml:"telegram_chat_ids"`
}

type keysFile struct {
	Tenants []tenantEntry `yaml:"tenants"`
}

type alertPayload struct {
	Status string  `json:"status"`
	Alerts []alert `json:"alerts"`
}

type alert struct {
	Status      string            `json:"status"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
}

type webhookResult struct {
	Alert      string `json:"alert"`
	Tenant     string `json:"tenant"`
	SentTo     int    `json:"sent_to"`
	TotalChats int    `json:"total_chats"`
	Timestamp  string `json:"timestamp"`
}

var (
	keysFilePath   string
	botToken       string
	httpClient     = &http.Client{Timeout: 10 * time.Second}
	telegramAPI    = "https://api.telegram.org/bot%s/sendMessage"
	reloadInterval = 10 * time.Second

	mu             sync.RWMutex
	tenants        = make(map[string][]string)
	defaultChatIDs []string
)

func loadTenants() error {
	data, err := os.ReadFile(keysFilePath)
	if err != nil {
		slog.Error("failed to read keys file", "path", keysFilePath, "error", err)
		return err
	}

	var kf keysFile
	if err := yaml.Unmarshal(data, &kf); err != nil {
		slog.Error("failed to parse keys file", "error", err)
		return err
	}

	newTenants := make(map[string][]string)
	var newDefaults []string
	for _, t := range kf.Tenants {
		if t.Name == "" {
			continue
		}
		var ids []string
		for _, id := range t.TelegramChatIDs {
			if id != "" {
				ids = append(ids, id)
			}
		}
		newTenants[t.Name] = ids
		if t.Default && len(ids) > 0 {
			newDefaults = ids
		}
	}

	mu.Lock()
	tenants = newTenants
	defaultChatIDs = newDefaults
	mu.Unlock()

	slog.Info("loaded tenants", "count", len(newTenants))
	return nil
}

func getChatIDs(tenant string) []string {
	mu.RLock()
	defer mu.RUnlock()

	if tenant != "" {
		if ids, ok := tenants[tenant]; ok && len(ids) > 0 {
			result := make([]string, len(ids))
			copy(result, ids)
			return result
		}
	}
	result := make([]string, len(defaultChatIDs))
	copy(result, defaultChatIDs)
	return result
}

func formatMessage(a alert, status string) string {
	severity := strings.ToUpper(a.Labels["severity"])
	if severity == "" {
		severity = "UNKNOWN"
	}
	alertname := a.Labels["alertname"]
	if alertname == "" {
		alertname = "unknown"
	}
	instance := a.Labels["instance"]
	summary := a.Annotations["summary"]
	description := a.Annotations["description"]

	tag := severity
	if status == "resolved" {
		tag = "RESOLVED"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s", tag, alertname)
	if instance != "" {
		fmt.Fprintf(&b, " (%s)", instance)
	}
	if summary != "" {
		fmt.Fprintf(&b, "\n%s", summary)
	}
	if description != "" {
		fmt.Fprintf(&b, "\n%s", description)
	}
	msg := b.String()
	if runes := []rune(msg); len(runes) > maxTelegramMessageLen {
		return string(runes[:maxTelegramMessageLen-3]) + "..."
	}
	return msg
}

func sanitizeError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	msg := err.Error()
	if botToken != "" {
		msg = strings.ReplaceAll(msg, botToken, "[REDACTED]")
	}
	return msg
}

func sendTelegram(ctx context.Context, chatID, message string) bool {
	if botToken == "" || chatID == "" {
		slog.Warn("missing bot token or chat_id, skipping")
		return false
	}

	body, err := json.Marshal(map[string]string{
		"chat_id": chatID,
		"text":    message,
	})
	if err != nil {
		slog.Error("failed to marshal telegram payload", "chat_id", chatID, "error", err)
		return false
	}

	endpoint := fmt.Sprintf(telegramAPI, botToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		slog.Error("failed to build telegram request", "chat_id", chatID, "error", sanitizeError(err))
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		slog.Error("failed to send telegram message", "chat_id", chatID, "error", sanitizeError(err))
		return false
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()
	}()

	if resp.StatusCode == http.StatusOK {
		return true
	}

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	slog.Error("telegram API error", "status", resp.StatusCode, "chat_id", chatID, "body", strings.TrimSpace(string(respBody)))
	return false
}

func watchFile(ctx context.Context, initialMtime time.Time) {
	lastMtime := initialMtime
	ticker := time.NewTicker(reloadInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := os.Stat(keysFilePath)
			if err != nil {
				continue
			}
			mtime := info.ModTime()
			if !mtime.Equal(lastMtime) {
				if err := loadTenants(); err == nil {
					lastMtime = mtime
				}
			}
		}
	}
}

func handleWebhook(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBodyBytes)
	var payload alertPayload
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		w.Header().Set("Content-Type", "application/json")
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			json.NewEncoder(w).Encode(map[string]string{"error": "request body too large"})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid json"})
		return
	}

	// Finish delivering to every chat even if the caller disconnects midway.
	sendCtx := context.WithoutCancel(r.Context())

	results := make([]webhookResult, 0, len(payload.Alerts))
	for _, a := range payload.Alerts {
		tenant := a.Labels["tenant"]
		alertname := a.Labels["alertname"]
		if alertname == "" {
			alertname = "unknown"
		}
		status := a.Status
		if status == "" {
			status = payload.Status
		}

		chatIDs := getChatIDs(tenant)
		message := formatMessage(a, status)

		sentTo := 0
		for _, chatID := range chatIDs {
			if sendTelegram(sendCtx, chatID, message) {
				sentTo++
			}
		}

		displayTenant := tenant
		if displayTenant == "" {
			displayTenant = "default"
		}

		results = append(results, webhookResult{
			Alert:      alertname,
			Tenant:     displayTenant,
			SentTo:     sentTo,
			TotalChats: len(chatIDs),
			Timestamp:  time.Now().UTC().Format(time.RFC3339),
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"results": results})
}

func handleReload(w http.ResponseWriter, r *http.Request) {
	if err := loadTenants(); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]string{"error": "failed to reload keys file"})
		return
	}

	mu.RLock()
	count := len(tenants)
	mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"status": "reloaded", "tenants": count})
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "healthy"})
}

func main() {
	keysFilePath = os.Getenv("KEYS_FILE")
	if keysFilePath == "" {
		keysFilePath = "/etc/nginx/api-keys.yml"
	}
	botToken = os.Getenv("TELEGRAM_BOT_TOKEN")

	var initialMtime time.Time
	if err := loadTenants(); err == nil {
		if info, err := os.Stat(keysFilePath); err == nil {
			initialMtime = info.ModTime()
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go watchFile(ctx, initialMtime)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /webhook", handleWebhook)
	mux.HandleFunc("POST /reload", handleReload)
	mux.HandleFunc("GET /health", handleHealth)

	srv := &http.Server{
		Addr:              ":5002",
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("starting tenant-notifier", "port", 5002)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			slog.Error("server failed", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		slog.Info("shutting down tenant-notifier")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Error("graceful shutdown failed", "error", err)
		}
	}
}
