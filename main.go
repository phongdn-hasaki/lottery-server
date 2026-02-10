package main

import (
	"bytes"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Total numbers in the game (1..maxNumber)
	maxNumber = 90
)

type GameState struct {
	Status        string `json:"status"`        // "idle", "playing", "ended"
	CurrentNumber *int   `json:"currentNumber"` // số hiện tại (có thể nil nếu chưa pick)
	History       []int  `json:"history"`       // danh sách các số đã pick
	TelegramOn    bool   `json:"telegramEnabled"`
	HostName      string `json:"hostName"`
}

// Config holds server configuration loaded from JSON files and/or env.
type Config struct {
	HostPassword     string `json:"hostPassword"`
	TelegramEnabled  bool   `json:"telegramEnabled"`
	TelegramBotToken string `json:"telegramBotToken"`
	TelegramChatID   string `json:"telegramChatId"`
	ForceSecret      string `json:"forceSecret"`
}

var (
	mu    sync.Mutex
	state = GameState{
		Status:        "idle",
		CurrentNumber: nil,
		History:       []int{},
		TelegramOn:    false,
		HostName:      "",
	}

	clients = make(map[chan GameState]struct{})

	telegramEnabled bool
	telegramToken   string
	telegramChatID  string

	hostPassword  string
	hostTokenHash []byte
	currentHost   string
	forceSecret   string
)

func init() {
	rand.Seed(time.Now().UnixNano())
}

func main() {
	log.Println("Starting server...")
	// Load config từ file (config.local.json ưu tiên hơn config.json)
	cfg := loadConfig()

	// Host password: ưu tiên env, sau đó tới config, cuối cùng default.
	hostPassword = cfg.HostPassword
	if env := os.Getenv("HOST_PASSWORD"); env != "" {
		hostPassword = env
	}
	if hostPassword == "" {
		hostPassword = "changeme"
	}

	forceSecret = strings.TrimSpace(cfg.ForceSecret)
	if env := os.Getenv("FORCE_SECRET"); env != "" {
		forceSecret = strings.TrimSpace(env)
	}

	// Telegram config (optional)
	telegramToken = cfg.TelegramBotToken
	if env := os.Getenv("TELEGRAM_BOT_TOKEN"); env != "" {
		telegramToken = env
	}
	telegramChatID = cfg.TelegramChatID
	if env := os.Getenv("TELEGRAM_CHAT_ID"); env != "" {
		telegramChatID = env
	}

	telegramEnabled = cfg.TelegramEnabled && telegramToken != "" && telegramChatID != ""
	if env := os.Getenv("TELEGRAM_ENABLED"); env != "" {
		telegramEnabled = env == "true"
	}

	if telegramEnabled {
		log.Printf("Telegram notifications enabled for chat_id=%s", telegramChatID)
	} else {
		log.Printf("Telegram notifications disabled. You can configure it via server/config.local.json or env variables.")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/events", handleEvents)
	mux.HandleFunc("/host/login", handleHostLogin)
	mux.HandleFunc("/host/change-password", handleChangePassword)
	mux.HandleFunc("/host/force-change-password", handleForceChangePassword)
	mux.HandleFunc("/host/release", handleHostRelease)
	mux.HandleFunc("/pick", handlePick)
	mux.HandleFunc("/game/start", handleStartGame)
	mux.HandleFunc("/game/end", handleEndGame)
	mux.HandleFunc("/game/reset", handleResetGame)
	mux.HandleFunc("/settings/telegram", handleTelegramSettings)
	mux.HandleFunc("/state", handleState) // optional debug endpoint

	addr := ":8080"
	log.Printf("Starting SSE lottery server on %s", addr)
	if err := http.ListenAndServe(addr, withCORS(mux)); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// withCORS adds basic CORS headers so the React frontend (different origin) can call the server.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// handleEvents exposes the SSE stream: clients subscribe here to receive realtime game state.
func handleEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	events := make(chan GameState, 1)

	// Register client
	mu.Lock()
	clients[events] = struct{}{}
	// Send current state immediately so late viewers see current game
	current := state
	current.TelegramOn = telegramEnabled
	mu.Unlock()

	events <- current

	defer func() {
		mu.Lock()
		delete(clients, events)
		mu.Unlock()
		close(events)
	}()

	notify := r.Context().Done()

	for {
		select {
		case <-notify:
			return
		case s, ok := <-events:
			if !ok {
				return
			}

			data, err := json.Marshal(s)
			if err != nil {
				log.Printf("marshal state error: %v", err)
				continue
			}

			// Standard SSE format: "data: <json>\n\n"
			if _, err := w.Write([]byte("data: ")); err != nil {
				return
			}
			if _, err := w.Write(data); err != nil {
				return
			}
			if _, err := w.Write([]byte("\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// handlePick handles picking a new number (host-only, token-based auth).
func handlePick(w http.ResponseWriter, r *http.Request) {
	type pickResponse struct {
		Number         int       `json:"number"`
		CurrentNumber  int       `json:"currentNumber"`
		History        []int     `json:"history"`
		RemainingCount int       `json:"remainingCount"`
		MaxNumber      int       `json:"maxNumber"`
		Timestamp      time.Time `json:"timestamp"`
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	num, remaining, history, err := pickRandomNumber()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	resp := pickResponse{
		Number:         num,
		CurrentNumber:  num,
		History:        history,
		RemainingCount: remaining,
		MaxNumber:      maxNumber,
		Timestamp:      time.Now().UTC(),
	}

	// Gửi Telegram (nếu bật) nhưng không block response cho client
	if telegramEnabled {
		go notifyTelegram(num)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.Printf("encode pick response error: %v", err)
	}
}

// pickRandomNumber updates global state with a new random number (not picked before).
//
// It returns: picked number, remaining count, history snapshot, error.
func pickRandomNumber() (int, int, []int, error) {
	mu.Lock()
	defer mu.Unlock()

	used := make(map[int]bool, len(state.History))
	for _, n := range state.History {
		used[n] = true
	}

	var available []int
	for i := 1; i <= maxNumber; i++ {
		if !used[i] {
			available = append(available, i)
		}
	}

	if len(available) == 0 {
		return 0, 0, append([]int(nil), state.History...), &gameError{Message: "all numbers picked"}
	}

	idx := rand.Intn(len(available))
	num := available[idx]

	// Cập nhật state game
	if state.Status != "playing" {
		state.Status = "playing"
	}
	state.CurrentNumber = &num
	state.History = append(state.History, num)

	// Broadcast updated state to all connected SSE clients.
	go broadcastState()

	remaining := len(available) - 1
	historyCopy := append([]int(nil), state.History...)

	return num, remaining, historyCopy, nil
}

// broadcastState pushes the current state to all connected SSE clients.
func broadcastState() {
	mu.Lock()
	defer mu.Unlock()

	snapshot := state
	snapshot.TelegramOn = telegramEnabled
	for ch := range clients {
		select {
		case ch <- snapshot:
		default:
			// If client's channel is full or blocked, skip to avoid blocking others.
		}
	}
}

// gameError is a simple error type for user-facing messages.
type gameError struct {
	Message string
}

func (e *gameError) Error() string {
	return e.Message
}

// Optional: expose current state via HTTP GET (useful for debugging or non-SSE clients).
func handleState(w http.ResponseWriter, _ *http.Request) {
	mu.Lock()
	defer mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(state); err != nil {
		log.Printf("encode state error: %v", err)
	}
}

// handleHostLogin authenticates the host by password and issues a short-lived token.
// The token is stored as a hash in memory and must be sent with privileged actions.
func handleHostLogin(w http.ResponseWriter, r *http.Request) {
	type loginRequest struct {
		Password string `json:"password"`
		Name     string `json:"name"`
	}

	type loginResponse struct {
		Token    string `json:"token"`
		HostName string `json:"hostName"`
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}

	mu.Lock()
	defer mu.Unlock()

	if req.Password != hostPassword {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// Không cho phép lấy host nếu đã có host active
	if len(hostTokenHash) != 0 {
		http.Error(w, "host already active", http.StatusConflict)
		return
	}

	token, err := generateHostToken()
	if err != nil {
		log.Printf("failed to generate host token: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	setHostToken(token)
	currentHost = name
	state.HostName = name

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(loginResponse{Token: token, HostName: name}); err != nil {
		log.Printf("encode host login response error: %v", err)
	}

	// Broadcast host name thay đổi
	go broadcastState()
}

// handleStartGame marks the game as playing (host-only) and broadcasts state.
func handleStartGame(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	mu.Lock()
	if state.Status != "playing" {
		state.Status = "playing"
	}
	snapshot := state
	host := currentHost
	mu.Unlock()

	// Broadcast new state
	go broadcastState()

	// Thông báo Telegram khi bắt đầu game (nếu bật)
	if telegramEnabled {
		go notifyTelegramText("Start game - host: " + host)
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(snapshot); err != nil {
		log.Printf("encode start game response error: %v", err)
	}
}

// handleEndGame marks the game as ended (host-only) and broadcasts state.
func handleEndGame(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	mu.Lock()
	state.Status = "ended"
	snapshot := state
	mu.Unlock()

	go broadcastState()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(snapshot); err != nil {
		log.Printf("encode end game response error: %v", err)
	}
}

// handleResetGame clears game data and goes back to idle (host-only).
func handleResetGame(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	mu.Lock()
	state = GameState{
		Status:        "idle",
		CurrentNumber: nil,
		History:       []int{},
		TelegramOn:    telegramEnabled,
	}
	snapshot := state
	mu.Unlock()

	go broadcastState()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(snapshot); err != nil {
		log.Printf("encode reset game response error: %v", err)
	}
}

// handleReleaseHost clears the current host (called by the active host).
func handleReleaseHost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	mu.Lock()
	hostTokenHash = nil
	currentHost = ""
	state.HostName = ""
	mu.Unlock()

	go broadcastState()

	w.WriteHeader(http.StatusNoContent)
}

// loadConfig tries to read configuration from config.local.json (ignored by git),
// then falls back to config.json. If neither exists or parsing fails, it returns
// a config with sane defaults.
func loadConfig() Config {
	cfg := Config{
		HostPassword:    "changeme",
		TelegramEnabled: false,
		ForceSecret:     "",
	}

	// Prefer config.local.json (for secrets, not committed)
	if data, err := os.ReadFile("config.local.json"); err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Printf("failed to parse config.local.json: %v", err)
		}
		return cfg
	} else if !os.IsNotExist(err) {
		log.Printf("failed to read config.local.json: %v", err)
	}

	// Fallback to config.json (committed default config)
	if data, err := os.ReadFile("config.json"); err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			log.Printf("failed to parse config.json: %v", err)
		}
		return cfg
	} else if !os.IsNotExist(err) {
		log.Printf("failed to read config.json: %v", err)
	}

	return cfg
}

// handleForceChangePassword allows an external caller (with FORCE_SECRET) to
// change the host password in memory and forcibly remove the current host.
func handleForceChangePassword(w http.ResponseWriter, r *http.Request) {
	type forceRequest struct {
		Secret      string `json:"secret"`
		NewPassword string `json:"newPassword"`
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if forceSecret == "" {
		http.Error(w, "force secret not configured", http.StatusForbidden)
		return
	}

	var req forceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if strings.TrimSpace(req.Secret) != forceSecret {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	newPass := strings.TrimSpace(req.NewPassword)
	if len(newPass) < 4 {
		http.Error(w, "password too short (min 4 chars)", http.StatusBadRequest)
		return
	}

	mu.Lock()
	hostPassword = newPass
	hostTokenHash = nil
	currentHost = ""
	state.HostName = ""
	mu.Unlock()

	go broadcastState()

	w.WriteHeader(http.StatusNoContent)
}

// handleHostRelease allows the current host (via token) to voluntarily release host role.
func handleHostRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	mu.Lock()
	hostTokenHash = nil
	currentHost = ""
	state.HostName = ""
	mu.Unlock()

	go broadcastState()

	w.WriteHeader(http.StatusNoContent)
}

// handleChangePassword allows the current host (identified by token) to change the host password in memory.
// The new password will be required for subsequent /host/login calls but does not persist to disk.
func handleChangePassword(w http.ResponseWriter, r *http.Request) {
	type changeRequest struct {
		NewPassword string `json:"newPassword"`
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req changeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if len(strings.TrimSpace(req.NewPassword)) < 4 {
		http.Error(w, "password too short (min 4 chars)", http.StatusBadRequest)
		return
	}

	mu.Lock()
	hostPassword = strings.TrimSpace(req.NewPassword)
	mu.Unlock()

	w.WriteHeader(http.StatusNoContent)
}

// handleTelegramSettings lets the host enable/disable Telegram notifications at runtime.
func handleTelegramSettings(w http.ResponseWriter, r *http.Request) {
	type telegramRequest struct {
		Enabled *bool `json:"enabled"`
	}

	type telegramResponse struct {
		Enabled bool `json:"enabled"`
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	token := getHostTokenFromRequest(r)
	if !validateHostToken(token) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req telegramRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if req.Enabled == nil {
		http.Error(w, "enabled is required", http.StatusBadRequest)
		return
	}

	mu.Lock()
	telegramEnabled = *req.Enabled
	mu.Unlock()

	// Broadcast updated flag via SSE
	go broadcastState()

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(telegramResponse{Enabled: telegramEnabled}); err != nil {
		log.Printf("encode telegram settings response error: %v", err)
	}
}

// generateHostToken tạo một token ngẫu nhiên cho host.
func generateHostToken() (string, error) {
	b := make([]byte, 16) // 128-bit token, encode hex => 32 chars
	if _, err := crand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// setHostToken lưu hash của token host vào bộ nhớ.
func setHostToken(token string) {
	sum := sha256.Sum256([]byte(token))
	hostTokenHash = sum[:]
}

// validateHostToken kiểm tra token client gửi có khớp hash đang lưu không.
func validateHostToken(token string) bool {
	if len(hostTokenHash) == 0 {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(sum[:], hostTokenHash) == 1 {
		return true
	}
	return false
}

// getHostTokenFromRequest reads the Bearer token from Authorization header.
func getHostTokenFromRequest(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return ""
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		return ""
	}
	return strings.TrimSpace(auth[len(prefix):])
}

// notifyTelegram gửi số vừa pick lên Telegram nếu đã bật và cấu hình đầy đủ.
func notifyTelegramText(text string) {
	if !telegramEnabled {
		return
	}

	url := "https://api.telegram.org/bot" + telegramToken + "/sendMessage"

	payload := struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}{
		ChatID: telegramChatID,
		Text:   text,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("telegram marshal error: %v", err)
		return
	}

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		log.Printf("telegram request build error: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("telegram send error: %v", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		log.Printf("telegram send failed: status=%d", resp.StatusCode)
	}
}

// notifyTelegram gửi số vừa pick lên Telegram nếu đã bật và cấu hình đầy đủ.
func notifyTelegram(number int) {
	notifyTelegramText(strconv.Itoa(number))
}
