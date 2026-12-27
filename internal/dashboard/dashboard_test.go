package dashboard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/robinostlund/gluetun-proton-list-updater/internal/catalog"
	"github.com/robinostlund/gluetun-proton-list-updater/internal/engine"
	"github.com/robinostlund/gluetun-proton-list-updater/internal/logbuf"
)

// stubController records what the dashboard asked for and lets tests inject
// failures.
type stubController struct {
	mu          sync.Mutex
	calls       []string
	failWith    error
	totpAccepts bool
	healthy     bool
	updates     chan struct{}
}

func newStub() *stubController {
	return &stubController{
		totpAccepts: true,
		healthy:     true,
		updates:     make(chan struct{}, 1),
	}
}

func (s *stubController) record(name string) error {
	s.mu.Lock()
	s.calls = append(s.calls, name)
	s.mu.Unlock()
	return s.failWith
}

func (s *stubController) recorded() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func (s *stubController) Explain(query string) ([]catalog.Explanation, error) {
	_ = s.record("explain:" + query)
	if s.failWith != nil {
		return nil, s.failWith
	}
	return []catalog.Explanation{{ServerName: "SE#444", Country: "Sweden", Included: false,
		Reasons: []string{"load 95% is above MAX_LOAD=80"}}}, nil
}

func (s *stubController) Snapshot() engine.Snapshot {
	return engine.Snapshot{Version: "test", At: time.Now(), CandidatesTotal: 3}
}

func (s *stubController) Subscribe() (<-chan struct{}, func()) {
	return s.updates, func() {}
}

func (s *stubController) RefreshList(context.Context) error      { return s.record("refresh-list") }
func (s *stubController) RefreshLoads(context.Context) error     { return s.record("refresh-loads") }
func (s *stubController) ProbeLatency(context.Context) error     { return s.record("probe") }
func (s *stubController) Evaluate(context.Context) error         { return s.record("evaluate") }
func (s *stubController) SwitchToBest(context.Context) error     { return s.record("switch-best") }
func (s *stubController) WriteServersFile(context.Context) error { return s.record("write-servers") }

func (s *stubController) SwitchTo(_ context.Context, hostname string) error {
	return s.record("switch-to:" + hostname)
}

func (s *stubController) SetAutoSwitch(_ context.Context, enabled bool) error {
	if enabled {
		return s.record("auto-switch:on")
	}
	return s.record("auto-switch:off")
}

func (s *stubController) ClearHistory(_ context.Context) error {
	return s.record("clear-history")
}

func (s *stubController) RunUpdater(_ context.Context) error {
	return s.record("run-updater")
}

func (s *stubController) CheckGluetun(_ context.Context) error {
	return s.record("check-gluetun")
}

func (s *stubController) ReadTransfer(_ context.Context) error {
	return s.record("read-transfer")
}

func (s *stubController) SetVPN(_ context.Context, status string) error {
	return s.record("set-vpn:" + status)
}

func (s *stubController) SetDNS(_ context.Context, status string) error {
	return s.record("set-dns:" + status)
}

func (s *stubController) SubmitTOTP(code string) bool {
	_ = s.record("totp:" + code)
	return s.totpAccepts
}

func (s *stubController) Healthy() (bool, string) {
	if s.healthy {
		return true, "ok"
	}
	return false, "no candidate servers available"
}

func newTestServer(t *testing.T, controller Controller, opts Options) *httptest.Server {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	server := httptest.NewServer(New(controller, opts).routes())
	t.Cleanup(server.Close)
	return server
}

func TestServesTheEmbeddedPage(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	body, _ := io.ReadAll(response.Body)
	// The page must be self-contained: a strict environment may have no
	// outbound access at all.
	if strings.Contains(string(body), "http://") || strings.Contains(string(body), "https://") {
		if !strings.Contains(string(body), "www.w3.org") { // the inline SVG namespace is fine
			t.Error("the page appears to reference an external resource")
		}
	}
	for _, want := range []string{"style.css", "app.js", "Server selection"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("page is missing %q", want)
		}
	}
}

func TestServesAssets(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	for _, asset := range []string{"/style.css", "/app.js"} {
		response, err := server.Client().Get(server.URL + asset)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("%s: status = %d", asset, response.StatusCode)
		}
	}
}

func TestStateEndpoint(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Get(server.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	var snapshot engine.Snapshot
	if err := json.NewDecoder(response.Body).Decode(&snapshot); err != nil {
		t.Fatalf("decoding snapshot: %v", err)
	}
	if snapshot.Version != "test" || snapshot.CandidatesTotal != 3 {
		t.Errorf("unexpected snapshot: %+v", snapshot)
	}
}

func TestCommandEndpoints(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{})

	endpoints := map[string]string{
		"/api/refresh":       "refresh-list",
		"/api/loads":         "refresh-loads",
		"/api/probe":         "probe",
		"/api/evaluate":      "evaluate",
		"/api/reconnect":     "switch-best",
		"/api/servers/write": "write-servers",
	}

	for endpoint, wantCall := range endpoints {
		response, err := server.Client().Post(server.URL+endpoint, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("%s: %v", endpoint, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusAccepted {
			t.Errorf("%s: status = %d, want 202", endpoint, response.StatusCode)
		}
		if !containsString(stub.recorded(), wantCall) {
			t.Errorf("%s did not invoke %q, calls: %v", endpoint, wantCall, stub.recorded())
		}
	}
}

func TestSwitchRequiresHostname(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Post(server.URL+"/api/switch", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.StatusCode)
	}
}

func TestSwitchPassesHostname(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{})

	response, err := server.Client().Post(server.URL+"/api/switch", "application/json",
		strings.NewReader(`{"hostname":"se-02.protonvpn.net"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", response.StatusCode)
	}
	if !containsString(stub.recorded(), "switch-to:se-02.protonvpn.net") {
		t.Errorf("calls = %v", stub.recorded())
	}
}

// An unknown field is far more likely to be a client bug than an intention, so
// it should be rejected rather than silently ignored.
func TestRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Post(server.URL+"/api/switch", "application/json",
		strings.NewReader(`{"host":"typo"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.StatusCode)
	}
}

func TestAutoSwitchToggle(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{})

	for body, wantCall := range map[string]string{
		`{"enabled":true}`:  "auto-switch:on",
		`{"enabled":false}`: "auto-switch:off",
	} {
		response, err := server.Client().Post(server.URL+"/api/auto-switch", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Errorf("%s: status = %d", body, response.StatusCode)
		}
		if !containsString(stub.recorded(), wantCall) {
			t.Errorf("%s did not invoke %q", body, wantCall)
		}
	}
}

func TestTOTPSubmission(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{})

	response, err := server.Client().Post(server.URL+"/api/totp", "application/json",
		strings.NewReader(`{"code":"123456"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusAccepted {
		t.Errorf("status = %d, want 202", response.StatusCode)
	}

	// When no login is waiting, the user needs to be told rather than left
	// thinking the code was used.
	stub.totpAccepts = false
	response, err = server.Client().Post(server.URL+"/api/totp", "application/json",
		strings.NewReader(`{"code":"123456"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusConflict {
		t.Errorf("status = %d, want 409", response.StatusCode)
	}
}

func TestCommandFailureIsReported(t *testing.T) {
	t.Parallel()

	stub := newStub()
	stub.failWith = context.DeadlineExceeded
	server := newTestServer(t, stub, Options{})

	response, err := server.Client().Post(server.URL+"/api/refresh", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", response.StatusCode)
	}
	var payload struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.OK || payload.Error == "" {
		t.Errorf("payload = %+v, want ok=false with an error", payload)
	}
}

func TestBasicAuth(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{Username: "admin", Password: "hunter2"})

	response, err := server.Client().Get(server.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status without credentials = %d, want 401", response.StatusCode)
	}

	request, _ := http.NewRequest(http.MethodGet, server.URL+"/api/state", nil)
	request.SetBasicAuth("admin", "hunter2")
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Errorf("status with credentials = %d, want 200", response.StatusCode)
	}

	request, _ = http.NewRequest(http.MethodGet, server.URL+"/api/state", nil)
	request.SetBasicAuth("admin", "wrong")
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Errorf("status with a wrong password = %d, want 401", response.StatusCode)
	}
}

// The health endpoint must stay open so Docker's health check works without
// credentials in the compose file.
func TestHealthEndpointNeedsNoAuth(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{Username: "admin", Password: "hunter2"})

	response, err := server.Client().Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", response.StatusCode)
	}

	stub.healthy = false
	response, err = server.Client().Get(server.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("unhealthy status = %d, want 503", response.StatusCode)
	}
}

func TestLogsEndpoint(t *testing.T) {
	t.Parallel()

	logs := logbuf.NewBuffer(10)
	logs.Append(logbuf.Record{Time: time.Now(), Level: "INFO", Message: "hello"})

	server := newTestServer(t, newStub(), Options{Logs: logs})
	response, err := server.Client().Get(server.URL + "/api/logs?limit=5")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	var records []logbuf.Record
	if err := json.NewDecoder(response.Body).Decode(&records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Message != "hello" {
		t.Errorf("records = %+v", records)
	}
}

func TestEventStreamSendsAnInitialSnapshot(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/events", nil)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if got := response.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type = %q", got)
	}

	reader := bufio.NewReader(response.Body)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("reading the first event: %v", err)
	}
	if !strings.HasPrefix(line, "data: ") {
		t.Fatalf("first line = %q, want an SSE data frame", line)
	}

	var snapshot engine.Snapshot
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &snapshot); err != nil {
		t.Fatalf("decoding the streamed snapshot: %v", err)
	}
	if snapshot.Version != "test" {
		t.Errorf("streamed snapshot = %+v", snapshot)
	}
}

func containsString(haystack []string, needle string) bool {
	for _, value := range haystack {
		if value == needle {
			return true
		}
	}
	return false
}

func TestExplainEndpoint(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{})

	response, err := server.Client().Get(server.URL + "/api/explain?q=SE%23444")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	var payload struct {
		OK      bool                  `json:"ok"`
		Query   string                `json:"query"`
		Matches []catalog.Explanation `json:"matches"`
	}
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK || payload.Query != "SE#444" || len(payload.Matches) != 1 {
		t.Fatalf("payload = %+v", payload)
	}
	if len(payload.Matches[0].Reasons) == 0 {
		t.Error("the explanation should carry a reason")
	}
	if !containsString(stub.recorded(), "explain:SE#444") {
		t.Errorf("calls = %v", stub.recorded())
	}
}

func TestExplainEndpointRequiresAQuery(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Get(server.URL + "/api/explain")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.StatusCode)
	}
}

// Every element the front end writes to must exist in the page.
//
// This is a structural test rather than a behavioural one, and it exists because
// a careless edit to index.html once removed two whole cards: the front end then
// threw on the first missing element, and every render step after that point -
// including the switch history - silently stopped working. Nothing else in this
// suite noticed, because the server was serving a perfectly valid 200.
func TestEveryElementTheFrontEndUsesExists(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// IDs present in the page.
	declared := map[string]bool{}
	for _, match := range regexp.MustCompile(`id="([a-zA-Z0-9_-]+)"`).FindAllSubmatch(page, -1) {
		declared[string(match[1])] = true
	}
	// IDs the page creates at runtime, inside rendered markup rather than the
	// static document.
	for _, match := range regexp.MustCompile(`id="([a-zA-Z0-9_-]+)"`).FindAllSubmatch(script, -1) {
		declared[string(match[1])] = true
	}

	// IDs the script looks up.
	used := map[string]bool{}
	for _, pattern := range []string{`el\('([a-zA-Z0-9_-]+)'\)`, `text\('([a-zA-Z0-9_-]+)'`} {
		for _, match := range regexp.MustCompile(pattern).FindAllSubmatch(script, -1) {
			used[string(match[1])] = true
		}
	}

	if len(used) < 20 {
		t.Fatalf("only found %d element lookups, the patterns are probably wrong", len(used))
	}

	var missing []string
	for id := range used {
		if !declared[id] {
			missing = append(missing, id)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("app.js writes to elements that do not exist in index.html: %v\n"+
			"the front end throws on the first one, so every later render step stops working",
			missing)
	}
}

// The reverse direction: a card left in the page that nothing fills would show
// permanent placeholder dashes.
func TestEveryPageElementIsFilled(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// Containers and inputs are addressed in other ways (listeners, querySelector,
	// tBodies), so only value placeholders are checked.
	ignored := map[string]bool{
		"alerts": true, "candidates": true, "history": true, "logs": true,
		"settings": true, "stats": true, "toast": true, "filter": true,
		"auto-switch": true, "explain-form": true, "explain-query": true,
		"explain-result": true, "totp-form": true, "totp-code": true,
		"activity": true, "gluetun-detail": true,
		// Addressed through data-collapse rather than by id, and it carries its own
		// label text in the markup, so it can never show a placeholder dash.
		"toggle-candidates": true,
		// A container for the table, not a value slot.
		"candidates-body": true,
	}

	var unused []string
	for _, match := range regexp.MustCompile(`id="([a-zA-Z0-9_-]+)"`).FindAllSubmatch(page, -1) {
		id := string(match[1])
		if ignored[id] {
			continue
		}
		if !bytes.Contains(script, []byte("'"+id+"'")) {
			unused = append(unused, id)
		}
	}
	sort.Strings(unused)
	if len(unused) > 0 {
		t.Errorf("index.html declares elements nothing fills, so they show a permanent dash: %v", unused)
	}
}

// A blocked candidate is a row the operator can see but must not be able to use.
// The rendering is JavaScript, so this asserts statically on the asset: the fields
// the engine publishes have to be the ones the script reads, and the row has to be
// both styled and disabled. Getting either half wrong produces a row that looks
// selectable and fails on click.
func TestBlockedRowsAreRenderedAsUnusable(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	for _, fragment := range []string{
		// The snapshot fields, spelled exactly as the JSON tags on CandidateView.
		"candidate.blocked",
		"candidate.blocked_by",
		// The Use button must be disabled for them, not merely styled.
		"candidate.is_current || candidate.blocked ? 'disabled' : ''",
		// And the row must be marked so it reads as unusable.
		"is-blocked",
		"tag-blocked",
	} {
		if !bytes.Contains(script, []byte(fragment)) {
			t.Errorf("app.js does not contain %q, so blocked servers are not handled", fragment)
		}
	}

	for _, selector := range []string{"tr.is-blocked", ".tag-blocked"} {
		if !bytes.Contains(styles, []byte(selector)) {
			t.Errorf("style.css has no %q rule, so a blocked row is indistinguishable", selector)
		}
	}
}

// The P2P restriction has two possible causes and the dashboard must be able to
// name the right one; "Gluetun requires one" is meaningless to an operator who only
// ever set VPN_PORT_FORWARDING.
func TestThePortForwardingReasonIsShown(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	// The setting's name is interpolated from the snapshot rather than hard-coded, so
	// what matters is that the field is read and rendered as the restriction's cause.
	for _, fragment := range []string{
		"port_forward_requirement_from",
		"best-restriction",
	} {
		if !bytes.Contains(script, []byte(fragment)) {
			t.Errorf("app.js does not use %q, so the restriction cannot explain itself", fragment)
		}
	}
}

// Clearing the switch history goes through the engine, because the history is
// persisted: only the engine can write the state file.
func TestClearHistoryReachesTheController(t *testing.T) {
	t.Parallel()

	stub := newStub()
	server := newTestServer(t, stub, Options{})

	response, err := server.Client().Post(server.URL+"/api/history/clear",
		"application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", response.StatusCode)
	}
	if !containsString(stub.recorded(), "clear-history") {
		t.Errorf("calls = %v, want clear-history", stub.recorded())
	}
}

// Clearing the activity log empties the buffer the page reads, and deliberately
// does not involve the engine: there is no persisted state behind it.
func TestClearLogsEmptiesTheBuffer(t *testing.T) {
	t.Parallel()

	logs := logbuf.NewBuffer(50)
	logs.Append(logbuf.Record{Message: "something happened"})
	logs.Append(logbuf.Record{Message: "and again"})

	stub := newStub()
	server := newTestServer(t, stub, Options{Logs: logs})

	if got := len(logs.Records(0)); got != 2 {
		t.Fatalf("buffer should start with 2 records, got %d", got)
	}
	response, err := server.Client().Post(server.URL+"/api/logs/clear",
		"application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", response.StatusCode)
	}

	// One record survives: the confirmation written by the handler itself, which is
	// what tells the operator the clear actually happened.
	remaining := logs.Records(0)
	for _, record := range remaining {
		if strings.Contains(record.Message, "something happened") {
			t.Error("the old records are still in the buffer")
		}
	}
	if len(stub.recorded()) != 0 {
		t.Errorf("the engine should not be involved, got %v", stub.recorded())
	}
}

// A clear on an unconfigured buffer must not panic - the buffer is optional.
func TestClearLogsWithoutABufferIsHarmless(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Post(server.URL+"/api/logs/clear",
		"application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", response.StatusCode)
	}
}

// The candidate table's columns and the cells the script emits have to agree, or
// every row is shifted under the wrong headings - which looks like corrupt data
// rather than a layout bug.
func TestCandidateTableColumnsMatchTheRenderedCells(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// Country and City are separate columns; a single merged "Location" is what this
	// replaced.
	head := regexp.MustCompile(`(?s)<table id="candidates">.*?</thead>`).Find(page)
	if head == nil {
		t.Fatal("could not find the candidates table head")
	}
	headings := regexp.MustCompile(`<th[^>]*>([^<]*)</th>`).FindAllSubmatch(head, -1)
	var got []string
	for _, match := range headings {
		got = append(got, strings.TrimSpace(string(match[1])))
	}
	want := []string{"#", "Server", "Country", "City", "Load", "Latency", "Score",
		"Transferred", "Features", "Action"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("headings = %v, want %v", got, want)
	}

	// The row template must emit exactly that many cells.
	row := regexp.MustCompile(`(?s)return \x60<tr class=.*?</tr>\x60;`).Find(script)
	if row == nil {
		t.Fatal("could not find the candidate row template in app.js")
	}
	if cells := bytes.Count(row, []byte("<td")); cells != len(want) {
		t.Errorf("the row template emits %d cells for %d columns", cells, len(want))
	}
}

// The switch history is rendered in a half-width panel, and it overflowed: two full
// hostnames, a reason and an error on one nowrap line are wider than the panel, so
// the table scrolled sideways. The reason now sits under the hostnames and the prose
// cells are allowed to wrap. This pins all three parts of that fix.
func TestSwitchHistoryFitsItsPanel(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	head := regexp.MustCompile(`(?s)<table id="history">.*?</thead>`).Find(page)
	if head == nil {
		t.Fatal("could not find the history table head")
	}
	if bytes.Contains(head, []byte("Reason")) {
		t.Error("the Reason column is back; it belongs under the hostnames")
	}
	var headings []string
	for _, match := range regexp.MustCompile(`<th[^>]*>([^<]*)</th>`).FindAllSubmatch(head, -1) {
		headings = append(headings, strings.TrimSpace(string(match[1])))
	}
	want := []string{"When", "From → to", "Score", "Result"}
	if strings.Join(headings, "|") != strings.Join(want, "|") {
		t.Errorf("headings = %v, want %v", headings, want)
	}

	row := regexp.MustCompile(`(?s)snapshot\.history \|\| \[\]\)\.map\(\(record\) => \x60<tr>.*?</tr>\x60\)`).Find(script)
	if row == nil {
		t.Fatal("could not find the history row template")
	}
	if cells := bytes.Count(row, []byte("<td")); cells != len(want) {
		t.Errorf("the row template emits %d cells for %d columns", cells, len(want))
	}
	// The reason has to still be shown, just in the hostname cell.
	if !bytes.Contains(row, []byte("record.reason")) {
		t.Error("the reason is no longer rendered at all")
	}
	// The empty-state row must span the new column count, or it renders short.
	if !bytes.Contains(script, []byte(`colspan="4" class="muted">No switches recorded yet.`)) {
		t.Error(`the empty-state row does not span 4 columns`)
	}

	// Without this the cells inherit the global nowrap and the panel scrolls again.
	if !bytes.Contains(styles, []byte("#history td { white-space: normal; }")) {
		t.Error("history cells are not allowed to wrap, so long rows will overflow the panel")
	}
	if !bytes.Contains(styles, []byte("#history td:first-child { white-space: nowrap; }")) {
		t.Error("the timestamp column should stay on one line")
	}
	// The shared domain suffix is dropped for width, so the full name has to remain
	// reachable somewhere or the panel loses information.
	if !bytes.Contains(script, []byte("shortHost(record.to)")) {
		t.Error("history hostnames are not shortened, so the row stays too wide")
	}
	if !bytes.Contains(script, []byte(`<td title="${escapeHTML(`+"`"+`${record.from || '—'} → ${record.to}`+"`"+`)}">`)) {
		t.Error("the full hostnames are not preserved in the cell title")
	}
}

// A static width budget, since the rendered page cannot be measured here. The
// widest realistic history row has to fit the narrowest panel the split grid
// produces, or the scrollbar comes back.
func TestSwitchHistoryRowFitsTheNarrowestPanel(t *testing.T) {
	t.Parallel()

	// .split uses minmax(340px, 1fr), so 340px is the narrowest a panel gets before
	// the grid drops to one column and each panel becomes full width.
	const panelWidth = 340
	const cellPadding = 12 * 2 // th, td { padding: 7px 12px }

	// Widths in pixels, measured conservatively: ~7px per character at 12px in a
	// monospace face, ~6.5px at 13px in the UI face.
	// Only the widest unbreakable token in each column has to fit: everything else
	// is allowed to wrap.
	widest := []struct {
		name  string
		token string
		px    float64
	}{
		// Pinned to one line, so the whole value must fit.
		{"When", "3h ago", 6 * 6.5},
		// Breaks at the arrow, and the shared domain is dropped, so one short
		// hostname plus the arrow is the widest unbreakable run.
		{"From → to", "node-se-20 →", 12 * 7},
		// Breaks at the arrow too, leaving one score.
		{"Score", "0.750", 5 * 7},
		// The error wraps; only "failed" is unbreakable.
		{"Result", "failed", 6 * 6.5},
	}

	total := 0.0
	for _, column := range widest {
		total += column.px + cellPadding
	}
	if total > panelWidth {
		var detail []string
		for _, column := range widest {
			detail = append(detail, fmt.Sprintf("%s(%q %.0fpx)", column.name, column.token, column.px))
		}
		t.Errorf("the widest history row needs %.0fpx but the narrowest panel is %dpx; "+
			"columns %v either need to wrap or the table needs fewer of them",
			total, panelWidth, detail)
	}
}

// The four additions are rendered by JavaScript, so this asserts statically on the
// assets: the snapshot fields the engine publishes must be exactly the ones the script
// reads, and each needs somewhere to render into.
func TestTheDashboardRendersTheNewDiagnostics(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	for _, addition := range []struct {
		name     string
		element  string
		fields   []string
		selector string
	}{
		{
			name:     "load freshness",
			element:  `id="candidates-freshness"`,
			fields:   []string{"snapshot.proton.last_load_refresh", "settings.load_refresh_interval"},
			selector: ".freshness",
		},
		{
			name:    "servers gluetun knows",
			element: "", // rendered into the existing gluetun-detail list
			fields:  []string{"gluetun.known_hostnames"},
		},
		{
			// The reasoning is now a labelled row rather than a paragraph, but it must
			// still be shown: it is the answer to "why is nothing happening".
			name:    "why nothing is happening",
			element: `id="best-decision"`,
			fields:  []string{"selection.explanation"},
		},
	} {
		t.Run(addition.name, func(t *testing.T) {
			if addition.element != "" && !bytes.Contains(page, []byte(addition.element)) {
				t.Errorf("index.html has no %s to render into", addition.element)
			}
			for _, field := range addition.fields {
				if !bytes.Contains(script, []byte(field)) {
					t.Errorf("app.js never reads %q", field)
				}
			}
			if addition.selector != "" && !bytes.Contains(styles, []byte(addition.selector)) {
				t.Errorf("style.css has no %q rule", addition.selector)
			}
		})
	}
}

// Gluetun's live selection is not the operator's configured filter: pinning a server
// replaces its countries and cities with that server's own, so an operator who set
// three countries sees one. Labelling those rows "Filter:" made correct behaviour look
// like lost configuration, which is what prompted the rename.
func TestGluetunsLiveSelectionIsNotLabelledAsAFilter(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(script, []byte("`Filter: ${key}`")) {
		t.Error(`the rows are labelled "Filter: …" again; they are Gluetun's live selection, ` +
			"not the configured filters")
	}
	if !bytes.Contains(script, []byte("`Selected ${key}`")) {
		t.Error("the live-selection rows are not labelled")
	}
	// And the surprise has to be explained, not merely relabelled - now as a tooltip on
	// the rows themselves rather than a paragraph under the panel.
	for _, phrase := range []string{"SERVER_COUNTRIES", "restarts"} {
		if !bytes.Contains(script, []byte(phrase)) {
			t.Errorf("the explanation does not mention %q", phrase)
		}
	}
}

// The transfer card is rendered by JavaScript, so this asserts statically that the
// snapshot fields the engine publishes are the ones the script reads, and that each
// has somewhere to render into.
func TestTheTransferCardRendersWhatTheEnginePublishes(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	for _, element := range []string{
		"transfer-card", "transfer-down", "transfer-up",
		"transfer-down-limit", "transfer-up-limit",
		"transfer-checked", "transfer-error", "transfer-down-total", "transfer-up-total",
		"transfer-connected", "transfer-portfwd", "transfer-outcome", "transfer-switching",
		"transfer-version", "transfer-listen",
		"transfer-down-now", "transfer-up-now", "transfer-window",
	} {
		if !bytes.Contains(page, []byte(`id="`+element+`"`)) {
			t.Errorf("index.html has no %q element", element)
		}
	}

	// Field names must match the JSON tags on TransferStatus exactly.
	//
	// connection_status is deliberately absent: it feeds the port-forwarding verdict
	// in the engine, where the comparison against Gluetun's forwarded port lives, and
	// the page renders that verdict rather than re-deriving it.
	for _, field := range []string{
		"transfer.configured", "transfer.reachable", "transfer.download_speed",
		"transfer.upload_speed", "transfer.busy_download_threshold",
		"transfer.busy_upload_threshold", "transfer.busy", "transfer.deferred_for",
		"transfer.average_download", "transfer.average_upload", "transfer.busy_window",
		"transfer.listen_port",
		"transfer.max_defer", "transfer.version",
		"transfer.port_forwarding", "transfer.port_forwarding_detail",
	} {
		if !bytes.Contains(script, []byte(field)) {
			t.Errorf("app.js never reads %q", field)
		}
	}
}

// An unconfigured feature must not render as an idle one. A card reading "0 B/s"
// claims the tunnel is quiet; hiding it admits nobody is measuring.
func TestTheTransferCardHidesItselfWhenNotConfigured(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// Hidden in the markup, so it never flashes before the first snapshot arrives.
	if !regexp.MustCompile(`id="transfer-card"[^>]*hidden`).Match(page) {
		t.Error("the transfer card should start hidden")
	}
	if !bytes.Contains(script, []byte("card.hidden = !transfer.configured")) {
		t.Error("the card's visibility is not driven by transfer.configured")
	}
	if !bytes.Contains(script, []byte("if (!transfer.configured) return;")) {
		t.Error("rendering should stop early when the feature is off")
	}
}

// "Connected" must mean "this tool can reach qBittorrent's API", and nothing else.
//
// The card used to render connection_status under the words "qBittorrent is
// connected", which reads as exactly that but actually reports qBittorrent's *peer*
// connectivity. So a firewalled-but-perfectly-reachable instance looked unreachable,
// and the genuinely useful signal - can we talk to it at all - was not shown.
func TestConnectedMeansThisToolCanReachQBittorrent(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(script, []byte("el('transfer-connected').innerHTML = transfer.reachable")) {
		t.Error(`the Connected row is not driven by transfer.reachable`)
	}
	// The old conflation must not come back.
	if bytes.Contains(script, []byte("qBittorrent is ${connection}")) {
		t.Error(`the card is labelling peer connectivity as "qBittorrent is connected" again`)
	}
	// The port verdict must be rendered, not re-derived in the browser.
	if !bytes.Contains(script, []byte("transfer.port_forwarding")) {
		t.Error("the port-forwarding verdict is not rendered")
	}
	if bytes.Contains(script, []byte("=== 'firewalled'")) {
		t.Error("the browser is re-deriving the verdict from connection_status; " +
			"that comparison needs Gluetun's forwarded port and belongs in the engine")
	}
}

// The cards were consolidated from eight to four, and every one of them now answers
// the same questions in the same shape. This pins that structure, because it is the
// kind of thing that erodes one ad-hoc addition at a time.
func TestTheCardsAreConsolidatedAndConsistent(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	cards := regexp.MustCompile(`(?s)<section class="cards">.*?</section>`).Find(page)
	if cards == nil {
		t.Fatal("could not find the cards section")
	}

	var titles []string
	for _, match := range regexp.MustCompile(`<h2>([^<]*)</h2>`).FindAllSubmatch(cards, -1) {
		titles = append(titles, string(match[1]))
	}
	want := []string{"Gluetun", "ProtonVPN", "qBittorrent"}
	if strings.Join(titles, "|") != strings.Join(want, "|") {
		t.Errorf("cards = %v, want %v", titles, want)
	}

	// Every integration answers "can we reach it" and "did the last exchange work" in
	// the same words, so the three cards can be read the same way.
	for _, id := range []string{
		"gluetun-reachable", "gluetun-outcome",
		"proton-login", "proton-outcome",
		"transfer-connected", "transfer-outcome",
	} {
		if !bytes.Contains(cards, []byte(`id="`+id+`"`)) {
			t.Errorf("the cards are missing %q, so the integrations are not consistent", id)
		}
	}
	for _, label := range []string{"<dt>Connected</dt>"} {
		if count := bytes.Count(cards, []byte(label)); count != 3 {
			t.Errorf("%q appears %d times, want once per integration (3)", label, count)
		}
	}

	// The prose paragraphs are gone. Only genuine error lines may remain, since those
	// report a failure rather than describing the UI.
	for _, gone := range []string{
		`class="card-note"></p>`, `class="reasoning"`, `class="panel-note"`,
	} {
		if bytes.Contains(page, []byte(gone)) {
			t.Errorf("a descriptive paragraph is back: %q", gone)
		}
	}
	if notes := bytes.Count(page, []byte(`class="card-note error"`)); notes == 0 {
		t.Error("the error lines were removed too; failures still need reporting")
	}
}

// Current, best and the decision between them are three columns of one card.
//
// The decision belongs beside the two servers rather than below them: it is the
// conclusion drawn from comparing them, not a footnote. And current and best carry
// identical row labels so the two still read across.
func TestSelectionIsThreeColumns(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	card := regexp.MustCompile(`(?s)<h2>Server selection</h2>.*?</article>`).Find(page)
	if card == nil {
		t.Fatal("could not find the server selection card")
	}
	// The three comparison columns, in order. A band across the bottom of the card is
	// not a column and must not be counted as one - the selection-column check below is
	// what keeps the comparison itself to three.
	var headings []string
	for _, match := range regexp.MustCompile(
		`(?s)<div class="selection-column">.*?<h3 class="card-section">([^<]*)</h3>`,
	).FindAllSubmatch(card, -1) {
		headings = append(headings, string(match[1]))
	}
	want := []string{"Current", "Best candidate", "Decision"}
	if strings.Join(headings, "|") != strings.Join(want, "|") {
		t.Errorf("columns = %v, want %v", headings, want)
	}
	if columns := bytes.Count(card, []byte(`class="selection-column"`)); columns != 3 {
		t.Errorf("found %d columns, want 3", columns)
	}

	// Identical labels in the current and best columns, so they read across.
	for _, label := range []string{"Load", "Latency", "Score", "Rank"} {
		if count := bytes.Count(card, []byte("<dt>"+label+"</dt>")); count != 2 {
			t.Errorf("%q appears %d times, want once in each server column", label, count)
		}
	}
	// The forwarded port is a property of the server in use, so it belongs there.
	current := regexp.MustCompile(`(?s)<h3 class="card-section">Current</h3>.*?</dl>\s*</div>`).Find(card)
	if current == nil {
		t.Fatal("could not find the current column")
	}
	if !bytes.Contains(current, []byte(`id="current-port"`)) {
		t.Error("the forwarded port is not in the current-server column")
	}

	if !bytes.Contains(styles, []byte(".selection {")) {
		t.Error("style.css has no .selection rule, so the columns will not line up")
	}
	// The old shared-label grid drew a header underline from an empty first cell, which
	// showed up as a rule starting mid-row.
	for _, gone := range []string{".compare {", ".compare-head {", ".card-split {"} {
		if bytes.Contains(styles, []byte(gone)) {
			t.Errorf("%q is back; its empty header cell drew a stray rule", gone)
		}
	}
}

// Tags are for servers, and for the status strip at the top. Everywhere else a value
// belongs in a labelled row: a row of tags inside a card is a second, inconsistent way
// of presenting the same kind of information.
func TestTagsAreOnlyUsedForServersAndTheStatusStrip(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}

	// Every tag container left in the markup describes a *server*, where features
	// genuinely are a set of flags: the two in the comparison, and the one in the
	// candidate detail panel, which is a server too.
	var containers []string
	for _, match := range regexp.MustCompile(`id="([a-z0-9-]+)" class="tags`).FindAllSubmatch(page, -1) {
		containers = append(containers, string(match[1]))
	}
	sort.Strings(containers)
	want := []string{"best-tags", "current-tags", "modal-tags"}
	if strings.Join(containers, ",") != strings.Join(want, ",") {
		t.Errorf("tag containers = %v, want %v", containers, want)
	}

	// What the qBittorrent tags used to say now has rows of its own.
	for _, id := range []string{"transfer-version", "transfer-listen"} {
		if !bytes.Contains(page, []byte(`id="`+id+`"`)) {
			t.Errorf("index.html has no %q row, so information was lost with the tags", id)
		}
	}

	// The status strip keeps its chips: there, a set of independent states is exactly
	// what is being shown, and each is one word.
	if !bytes.Contains(page, []byte(`id="status-strip"`)) {
		t.Error("the status strip is gone")
	}
}

// A heading has to visibly own the values under it. Two tall single-column lists with
// headings floating beside unrelated rows made it ambiguous which values belonged to
// which section - the rule now sits under the title, binding it downwards, and the
// values flow in columns so a section is a compact band rather than a long column.
func TestSectionsAreBandsThatOwnTheirValues(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	// Every band is a heading immediately followed by the values it owns.
	bands := regexp.MustCompile(`(?s)<div class="band">\s*<h3 class="card-section">([^<]*)</h3>\s*<dl class="kv">`).
		FindAllSubmatch(page, -1)
	if len(bands) < 5 {
		t.Errorf("found %d well-formed bands, want one per section of Gluetun and ProtonVPN", len(bands))
	}
	var titles []string
	for _, band := range bands {
		titles = append(titles, string(band[1]))
	}
	for _, want := range []string{"Tunnel", "Exit address", "Account and server list",
		"Latency to Proton entry nodes"} {
		if !slices.Contains(titles, want) {
			t.Errorf("no band titled %q; found %v", want, titles)
		}
	}

	// The rule belongs under the title, not above it.
	section := regexp.MustCompile(`(?s)\.card-section \{.*?\}`).Find(styles)
	if section == nil {
		t.Fatal("no .card-section rule")
	}
	if !bytes.Contains(section, []byte("border-bottom")) {
		t.Error("the band title has no rule beneath it, so it does not bind to its values")
	}
	if bytes.Contains(section, []byte("border-top")) {
		t.Error("the rule is above the title again, where it separates rather than binds")
	}
	// A band uses the full width, so its values flow rather than forming a long column.
	if bytes.Contains(page, []byte(`<div class="band">`)) && bytes.Contains(page, []byte(`class="kv one"`)) {
		banded := regexp.MustCompile(`(?s)<div class="band">.*?</dl>`).FindAll(page, -1)
		for _, band := range banded {
			if bytes.Contains(band, []byte(`class="kv one"`)) {
				t.Error("a band still uses the single-column list it was meant to replace")
			}
		}
	}
}

// One value, one place. The improvement verdict belongs in the Decision column; the
// Best-candidate column had it too, under a "Rank" label that was not showing a rank -
// so the same number appeared twice in one card, worded differently.
func TestTheImprovementVerdictAppearsOnlyOnce(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	best := regexp.MustCompile(`(?s)<h3 class="card-section">Best candidate</h3>.*?</dl>\s*</div>`).Find(page)
	if best == nil {
		t.Fatal("could not find the best-candidate column")
	}
	var rows []string
	for _, match := range regexp.MustCompile(`<dt>([^<]*)</dt>`).FindAllSubmatch(best, -1) {
		rows = append(rows, string(match[1]))
	}
	want := []string{"Load", "Latency", "Score", "Rank", "Transferred via this server"}
	if strings.Join(rows, "|") != strings.Join(want, "|") {
		t.Errorf("best column rows = %v, want %v", rows, want)
	}
	// The old element that carried both a rank and the verdict must be gone.
	for _, gone := range [][]byte{[]byte("improvement-cell")} {
		if bytes.Contains(page, gone) || bytes.Contains(script, gone) {
			t.Errorf("%q is back; it labelled the improvement as a rank", gone)
		}
	}
	// Rank shows a rank.
	if !bytes.Contains(script, []byte("text('best-rank', best ? `#1 of ${snapshot.candidates_total}`")) {
		t.Error("the Rank row does not show a rank")
	}
	// The verdict is *rendered* in exactly one place. Matching the markup rather than
	// the bare words, so a comment mentioning it does not count.
	if count := bytes.Count(script, []byte(`>too low</span>`)); count != 1 {
		t.Errorf(`the "too low" verdict is rendered %d times, want once (the Improvement row)`,
			count)
	}
}

// Every card groups its values into bands, qBittorrent included. It was the last flat
// list, and at eighteen rows it was the one that most needed grouping.
func TestTheQBittorrentCardIsBandedLikeTheOthers(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	card := regexp.MustCompile(`(?s)<h2>qBittorrent</h2>.*?</article>`).Find(page)
	if card == nil {
		t.Fatal("could not find the qBittorrent card")
	}

	var bands []string
	for _, match := range regexp.MustCompile(`<h3 class="card-section">([^<]*)</h3>`).FindAllSubmatch(card, -1) {
		bands = append(bands, string(match[1]))
	}
	want := []string{"Connection", "Incoming connections", "Throughput", "Effect on switching",
		"Controls"}
	if strings.Join(bands, "|") != strings.Join(want, "|") {
		t.Errorf("bands = %v, want %v", bands, want)
	}
	// No row may sit outside a band, or it belongs to nothing.
	if outside := regexp.MustCompile(`(?s)<h2>qBittorrent</h2>\s*<dl`).Find(card); outside != nil {
		t.Error("the card has rows before its first band")
	}

	// Every card in the section groups its rows the same way.
	cards := regexp.MustCompile(`(?s)<section class="cards">.*?</section>`).Find(page)
	for _, title := range []string{"Gluetun", "ProtonVPN", "qBittorrent"} {
		one := regexp.MustCompile(`(?s)<h2>` + title + `</h2>.*?</article>`).Find(cards)
		if one == nil {
			t.Errorf("could not find the %s card", title)
			continue
		}
		if !bytes.Contains(one, []byte(`<div class="band">`)) {
			t.Errorf("the %s card has no bands", title)
		}
	}
}

// One vocabulary per direction. "Down threshold" beside "Download now", and caps
// labelled with arrows while everything else used words, made the same direction read
// three different ways in one card.
func TestDirectionLabelsUseOneVocabulary(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	card := regexp.MustCompile(`(?s)<h2>qBittorrent</h2>.*?</article>`).Find(page)
	if card == nil {
		t.Fatal("could not find the qBittorrent card")
	}
	var rows []string
	for _, match := range regexp.MustCompile(`<dt>([^<]*)</dt>`).FindAllSubmatch(card, -1) {
		rows = append(rows, string(match[1]))
	}

	for _, row := range rows {
		if strings.HasPrefix(row, "Down ") || strings.HasPrefix(row, "Up ") {
			t.Errorf("%q abbreviates the direction; use Download/Upload throughout", row)
		}
		if strings.ContainsAny(row, "↓↑") {
			t.Errorf("%q uses an arrow for the direction; use the word", row)
		}
	}
	// Each directional measure exists for both directions.
	//
	// "all servers" rather than "this session": these are qBittorrent's own counters,
	// covering every server and resetting when it restarts, and they are not comparable
	// with the per-server totals in the Server selection card or the candidate list. Two
	// rows that both read "Measured throughput" invited exactly that comparison.
	for _, measure := range []string{"%s now", "%s average", "%s threshold", "%s cap",
		"%sed, all servers"} {
		down := fmt.Sprintf(measure, "Download")
		up := fmt.Sprintf(measure, "Upload")
		if !slices.Contains(rows, down) {
			t.Errorf("missing row %q", down)
		}
		if !slices.Contains(rows, up) {
			t.Errorf("missing row %q", up)
		}
	}
}

// Both address families are stated, so "IPv4 only" is a statement rather than something
// inferred from a blank row.
func TestBothTunnelAddressFamiliesAreShown(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"gluetun-ipv4", "gluetun-ipv6"} {
		if !bytes.Contains(page, []byte(`id="`+id+`"`)) {
			t.Errorf("index.html has no %q row", id)
		}
	}
	for _, field := range []string{"gluetun.tunnel_ipv4", "gluetun.tunnel_ipv6"} {
		if !bytes.Contains(script, []byte(field)) {
			t.Errorf("app.js never reads %q", field)
		}
	}
	// The Note row was empty in almost every state, so it only ever showed a dash.
	if bytes.Contains(page, []byte("exit-note")) || bytes.Contains(script, []byte("exit-note")) {
		t.Error("the empty Note row is back")
	}
}

// The coordinates link out rather than embedding a map: the page is deliberately
// self-contained, so map tiles are not an option. A malformed value must produce no link
// rather than one pointing nowhere.
func TestCoordinatesLinkOutAndAreValidated(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// The id now matches its label; it used to be exit-location holding Coordinates
	// while exit-where held Location.
	if !bytes.Contains(page, []byte(`<dt>Coordinates</dt><dd id="exit-coords">`)) {
		t.Error("the coordinates row is missing or misnamed")
	}
	for _, guard := range []string{
		"Math.abs(lat) > 90", "Math.abs(lon) > 180", "Number.isFinite(lat)",
	} {
		if !bytes.Contains(script, []byte(guard)) {
			t.Errorf("app.js does not validate coordinates with %q", guard)
		}
	}
	// A link, not a subresource: nothing may be fetched by the page itself.
	if !bytes.Contains(script, []byte(`rel="noreferrer noopener"`)) {
		t.Error("the outbound link is missing rel=noreferrer noopener")
	}
	if !bytes.Contains(script, []byte(`target="_blank"`)) {
		t.Error("the link should open in a new tab rather than navigating away")
	}
	// And the page must still make no external requests of its own.
	if regexp.MustCompile(`(?:src|href)="https?://`).Match(page) {
		t.Error("index.html references an external resource; the page must be self-contained")
	}
}

// The strip answers "is everything working?" without reading four cards. It must be
// derived from the same snapshot the cards use - a second source of truth that could
// disagree with the card below it would be worse than no strip at all.
func TestTheStatusStripSummarisesEverySubsystem(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(page, []byte(`id="status-strip"`)) {
		t.Fatal("index.html has no status strip")
	}
	// Above the cards, or it is not a summary of them.
	if bytes.Index(page, []byte(`id="status-strip"`)) > bytes.Index(page, []byte(`class="cards"`)) {
		t.Error("the strip should come before the cards")
	}

	for _, subject := range []string{"Tunnel", "ProtonVPN", "Server data", "qBittorrent",
		"Port forwarding", "Switching"} {
		if !bytes.Contains(script, []byte(`'`+subject+`'`)) {
			t.Errorf("the strip does not report %q", subject)
		}
	}
	// Read from the snapshot, not from the DOM the cards already rendered.
	for _, source := range []string{"snapshot.gluetun", "snapshot.proton",
		"snapshot.servers_file", "snapshot.transfer"} {
		if !bytes.Contains(script, []byte(source)) {
			t.Errorf("renderStatusStrip does not read %q", source)
		}
	}
	// Colour must not be the only carrier: each chip states its value in words.
	if !bytes.Contains(script, []byte("chip-label")) {
		t.Error("chips have no textual label")
	}
	for _, level := range []string{".chip-good", ".chip-warn", ".chip-bad"} {
		if !bytes.Contains(styles, []byte(level)) {
			t.Errorf("style.css has no %q rule", level)
		}
	}
}

// The candidate table is the tallest thing on the page and can be hidden. The choice has
// to survive a reload, or re-hiding it every time is worse than no toggle.
//
// Nothing else collapses any more: the reference panels were folded away behind
// summaries, and showing everything directly was the clearer default.
func TestTheCandidateTableCollapsesAndRemembersIt(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(page, []byte(`data-collapse="candidates-body"`)) {
		t.Error("the candidate table cannot be collapsed")
	}
	for _, fragment := range []string{"localStorage.getItem", "localStorage.setItem", "applyCollapse"} {
		if !bytes.Contains(script, []byte(fragment)) {
			t.Errorf("app.js does not use %q, so the choice is not remembered", fragment)
		}
	}
	// Storage can be unavailable; that must not break the toggle.
	if !bytes.Contains(script, []byte("} catch {")) {
		t.Error("localStorage access is not guarded")
	}
	// And nothing else hides itself behind a disclosure any more.
	if bytes.Contains(page, []byte("<details")) {
		t.Error("a folding panel is back; everything should be shown directly")
	}
}

// qBittorrent's own caps were fetched into the snapshot and rendered nowhere. They give
// the rates context, and must be clearly qBittorrent's rather than ours.
func TestQBittorrentsOwnCapsAreShown(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"transfer-down-cap", "transfer-up-cap"} {
		if !bytes.Contains(page, []byte(`id="`+id+`"`)) {
			t.Errorf("index.html has no %q row", id)
		}
	}
	for _, field := range []string{"transfer.download_limit", "transfer.upload_limit"} {
		if !bytes.Contains(script, []byte(field)) {
			t.Errorf("app.js never reads %q", field)
		}
	}
	// Zero means no cap, which is a different statement from "0 B/s".
	if !bytes.Contains(script, []byte("'unlimited'")) {
		t.Error("an absent cap should read as unlimited, not as a zero rate")
	}
	// And they must not be confused with this tool's thresholds.
	if !bytes.Contains(script, []byte("Independent of the thresholds")) {
		t.Error("nothing distinguishes qBittorrent's caps from our busy thresholds")
	}
}

// Reading order: what you came to do, then what you came to read, then reference.
//
// The page order, and the rule that replaced a shared Controls panel: every control lives
// in the card for the thing it acts on.
//
// The panel was itself a fix for controls sitting *below* the cards, so acting on what a
// card told you meant scrolling back past it. Putting them in the cards goes further - it
// also makes it obvious which integration each button talks to, which a single row of eight
// buttons never did.
func TestThePageIsOrderedDoThenRead(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}

	// The strip sits in the sticky top bar now, so it precedes everything in main - being
	// visible while scrolling is worth more than being the second thing on the page.
	order := []string{
		`id="status-strip"`,
		`id="alerts"`,
		`data-panel="servers"`,
		`<h2>Server selection</h2>`,
		`id="candidates-body"`,
		`data-panel="services"`,
		`<h2>Gluetun</h2>`,
		`<h2>ProtonVPN</h2>`,
		`<h2>qBittorrent</h2>`,
		`data-panel="activity"`,
		`<h2>Switch history</h2>`,
		`<h2>Recent activity</h2>`,
		`data-panel="settings"`,
		`Updater settings`,
	}
	previous := -1
	for _, marker := range order {
		at := bytes.Index(page, []byte(marker))
		if at < 0 {
			t.Errorf("%q is missing from the page", marker)
			continue
		}
		if at < previous {
			t.Errorf("%q appears out of order", marker)
		}
		previous = at
	}

	// History and activity are full-width panels now, not a two-up split.
	if bytes.Contains(page, []byte(`<div class="split">`)) {
		t.Error("switch history and recent activity are back in a two-column split")
	}
	// The reference settings are shown, not folded away, and named for what they are.
	if bytes.Contains(page, []byte("Effective settings")) {
		t.Error(`"Effective settings" did not say whose settings they are`)
	}

	// No shared Controls panel: a control belongs to the card for what it acts on.
	if bytes.Contains(page, []byte(`<h2>Controls</h2>`)) {
		t.Error("the shared Controls panel is back; controls belong in their own cards")
	}

	// Every control that acts on something is inside a card, and every card that has any
	// puts them in a band called Controls.
	for _, card := range []struct{ name, action string }{
		{"Server selection", "/api/reconnect"},
		{"Gluetun", "/api/gluetun/refresh"},
		{"ProtonVPN", "/api/refresh"},
		{"qBittorrent", "/api/qbittorrent/refresh"},
	} {
		pattern := regexp.MustCompile(`(?s)<h2>` + card.name + `</h2>.*?</article>`)
		body := pattern.Find(page)
		if body == nil {
			t.Errorf("could not find the %s card", card.name)
			continue
		}
		if !bytes.Contains(body, []byte(card.action)) {
			t.Errorf("the %s card does not own %s", card.name, card.action)
		}
		if !bytes.Contains(body, []byte(`<h3 class="card-section">Controls</h3>`)) {
			t.Errorf("the %s card has controls but no Controls band", card.name)
		}
	}
}

// Every snapshot field the page reads must exist as a JSON tag on the Go side.
//
// This is the class of bug that shipped: the page read latency.last_run, the Go summary
// had no such field, so it silently rendered "never" for ever - and the next-sweep
// countdown was computed from a different clock. Nothing else catches it: the field
// simply arrives as undefined.
func TestEverySnapshotFieldReadByTheScriptExists(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// Collect every json tag the snapshot and its nested types can produce.
	tags := map[string]bool{}
	for _, file := range []string{
		"../engine/snapshot.go", "../engine/state.go",
		"../catalog/catalog.go", "../latency/latency.go", "../logbuf/logbuf.go",
		// config.Variable is serialised into the settings panel, so its tags are part of
		// the wire format the script reads. Without this file the scan would accept
		// variable.whatever, because a same-named tag elsewhere would satisfy it.
		"../config/env.go",
	} {
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("reading %s: %v", file, err)
		}
		for _, match := range regexp.MustCompile(`json:"([a-z0-9_]+)`).FindAllSubmatch(source, -1) {
			tags[string(match[1])] = true
		}
	}
	if len(tags) < 60 {
		t.Fatalf("only found %d json tags; the scan is wrong", len(tags))
	}

	// Strip strings and comments so prose cannot look like a field access.
	source := regexp.MustCompile("(?s)`(?:\\\\.|[^`\\\\])*`").ReplaceAll(script, []byte("``"))
	source = regexp.MustCompile(`'(?:\\.|[^'\\\n])*'`).ReplaceAll(source, []byte(`''`))
	source = regexp.MustCompile(`"(?:\\.|[^"\\\n])*"`).ReplaceAll(source, []byte(`""`))
	source = regexp.MustCompile(`(?m)//.*$`).ReplaceAll(source, nil)

	// Properties that are DOM or JavaScript, not snapshot data.
	ambient := map[string]bool{
		"length": true, "innerHTML": true, "textContent": true, "title": true,
		"hidden": true, "checked": true, "value": true, "classList": true,
		"dataset": true, "style": true, "disabled": true, "tBodies": true,
		"then": true, "catch": true, "ok": true, "headers": true, "body": true,
		"json": true, "text": true, "map": true, "filter": true, "join": true,
		"push": true, "forEach": true, "toFixed": true, "includes": true,
		"split": true, "replace": true, "startsWith": true, "endsWith": true,
		"trim": true, "slice": true, "sort": true, "scrollTop": true,
		"scrollHeight": true, "querySelectorAll": true, "getElementById": true,
		"addEventListener": true, "removeAttribute": true, "setAttribute": true,
		"appendChild": true, "closest": true, "toLowerCase": true, "toUpperCase": true,
		"matchAll": true, "repeat": true, "toLocaleTimeString": true, "getTime": true,
	}

	// Every local name a piece of snapshot data is read through. Missing one silently
	// exempts a whole family of reads: "variable" and "measured" were absent, which left the
	// settings panel and every statistic in the candidate panel unchecked.
	roots := `snapshot|gluetun|proton|servers|transfer|selection|latency|stats|exit|` +
		`current|best|candidate|record|settings|variable|measured`
	seen := map[string]bool{}
	var missing []string
	for _, match := range regexp.MustCompile(`\b(`+roots+`)\.([a-z][a-z0-9_]*)\b`).
		FindAllSubmatch(source, -1) {
		root, field := string(match[1]), string(match[2])
		key := root + "." + field
		if tags[field] || ambient[field] || seen[key] {
			continue
		}
		seen[key] = true
		missing = append(missing, key)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("app.js reads snapshot fields that no Go json tag produces: %v\n"+
			"they arrive as undefined and render as a blank or a wrong default", missing)
	}
}

// The Updater settings panel shows every variable, generated rather than hand-written.
//
// It used to be a list of about twenty labels maintained by hand, which answered "how is
// this configured" with the subset somebody had remembered to add - and drifted every time a
// variable was renamed. Now the engine sends what it actually parsed.
func TestUpdaterSettingsAreGeneratedFromTheParsedConfiguration(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}

	renderer := regexp.MustCompile(`(?s)function renderSettings.*?\n\}`).Find(script)
	if renderer == nil {
		t.Fatal("could not find renderSettings")
	}
	// Driven by the engine's list, not by names written here.
	if !bytes.Contains(renderer, []byte(".variables")) {
		t.Error("the settings panel does not render the variables the engine reports")
	}
	// No hand-written label list may come back: that is what drifted.
	if bytes.Contains(renderer, []byte("'Filter: ")) {
		t.Error("hand-written setting labels are back; they drift when a variable is renamed")
	}
	// A default in effect is shown, and marked as a default rather than as a choice.
	for _, want := range []string{"variable.configured", "this is the default"} {
		if !bytes.Contains(renderer, []byte(want)) {
			t.Errorf("the panel does not distinguish a configured value from a default (%q)", want)
		}
	}
	// Secrets are labelled as such where they are displayed.
	if !bytes.Contains(renderer, []byte("never sent to this page")) {
		t.Error("the panel does not say that credential values are withheld")
	}

	// Grouped by the prefix the variables are named after, so no mapping table can fall
	// out of date.
	for _, group := range []string{"PROTON_", "GLUETUN_", "FILTER_", "SCORING_", "LATENCY_",
		"SWITCHING_", "QBITTORRENT_", "DASHBOARD_", "LOG_"} {
		if !bytes.Contains(script, []byte("['"+group+"'")) {
			t.Errorf("no settings group for %s", group)
		}
	}

	// And the old collision stays gone: "Protocol" belongs to the Gluetun card alone.
	if count := bytes.Count(page, []byte("<dt>Protocol</dt>")); count != 1 {
		t.Errorf(`"Protocol" appears %d times as a row label, want once`, count)
	}
}

// "On this server" must admit when it does not know, rather than attributing a reconnect
// this tool did not make.
func TestTimeOnCurrentServerAdmitsWhenUnknown(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(page, []byte(`id="current-since"`)) {
		t.Error("there is no On this server row")
	}
	if !bytes.Contains(script, []byte("selection.on_current_since")) {
		t.Error("app.js never reads on_current_since")
	}
	// A zero time is Go's 0001-01-01, which must not render as a duration.
	if !bytes.Contains(script, []byte(`since.startsWith('0001-01-01')`)) {
		t.Error("a zero timestamp is not guarded, so it would render as ~2000 years")
	}
	if !bytes.Contains(script, []byte("'unknown'")) {
		t.Error("an unknown arrival time should say unknown")
	}
}

// Lifecycle words are coloured the same way wherever they appear. The DNS row was plain
// text beside a coloured VPN row, which made two facts of the same kind look like
// different kinds of fact.
func TestLifecycleStatesAreColouredConsistently(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(script, []byte("function stateSpan(state)")) {
		t.Fatal("there is no shared helper for lifecycle states")
	}
	// Both rows go through it, rather than one being plain text.
	for _, id := range []string{"gluetun-status", "gluetun-dns"} {
		if !bytes.Contains(script, []byte("el('"+id+"').innerHTML = stateSpan(")) {
			t.Errorf("%s is not rendered through stateSpan", id)
		}
	}
	// And the state is in words as well as colour.
	helper := regexp.MustCompile(`(?s)function stateSpan\(state\) \{.*?\n\}`).Find(script)
	if helper == nil {
		t.Fatal("could not find stateSpan")
	}
	for _, fragment := range []string{"'running'", "'crashed'", "escapeHTML(value)"} {
		if !bytes.Contains(helper, []byte(fragment)) {
			t.Errorf("stateSpan does not handle %s", fragment)
		}
	}
}

// The Gluetun card can drive Gluetun's own loops. The status comes from the body so the
// two directions share one route, and it is validated here as well as in the engine: an
// unknown value should be a bad request, not something Gluetun has to reject.
func TestGluetunLifecycleEndpoints(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name     string
		path     string
		body     string
		wantCode int
		wantCall string
	}{
		{"start the vpn", "/api/gluetun/vpn", `{"status":"running"}`, http.StatusOK, "set-vpn:running"},
		{"stop the vpn", "/api/gluetun/vpn", `{"status":"stopped"}`, http.StatusOK, "set-vpn:stopped"},
		{"start dns", "/api/gluetun/dns", `{"status":"running"}`, http.StatusOK, "set-dns:running"},
		{"stop dns", "/api/gluetun/dns", `{"status":"stopped"}`, http.StatusOK, "set-dns:stopped"},
		{"run the updater", "/api/gluetun/updater", `{}`, http.StatusAccepted, "run-updater"},
		// A status Gluetun would refuse must not reach it.
		{"a status that is neither", "/api/gluetun/vpn", `{"status":"paused"}`, http.StatusBadRequest, ""},
		{"no status at all", "/api/gluetun/dns", `{}`, http.StatusBadRequest, ""},
		// An unknown field is a client bug, not an intention.
		{"an unknown field", "/api/gluetun/vpn", `{"state":"running"}`, http.StatusBadRequest, ""},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			stub := newStub()
			server := newTestServer(t, stub, Options{})

			response, err := server.Client().Post(server.URL+testCase.path,
				"application/json", strings.NewReader(testCase.body))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()

			if response.StatusCode != testCase.wantCode {
				t.Errorf("status = %d, want %d", response.StatusCode, testCase.wantCode)
			}
			if testCase.wantCall == "" {
				if calls := stub.recorded(); len(calls) != 0 {
					t.Errorf("the engine was called with %v for a rejected request", calls)
				}
				return
			}
			if !containsString(stub.recorded(), testCase.wantCall) {
				t.Errorf("calls = %v, want %q", stub.recorded(), testCase.wantCall)
			}
		})
	}
}

// The buttons live in the Gluetun card, next to the state they change, and the
// destructive one asks first.
func TestTheGluetunCardHasItsOwnControls(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	card := regexp.MustCompile(`(?s)<h2>Gluetun</h2>.*?</article>`).Find(page)
	if card == nil {
		t.Fatal("could not find the Gluetun card")
	}
	for _, want := range []string{
		`data-lifecycle="/api/gluetun/vpn" data-status="running"`,
		`data-lifecycle="/api/gluetun/vpn" data-status="stopped"`,
		`data-lifecycle="/api/gluetun/dns" data-status="running"`,
		`data-lifecycle="/api/gluetun/dns" data-status="stopped"`,
		`data-action="/api/gluetun/updater"`,
	} {
		if !bytes.Contains(card, []byte(want)) {
			t.Errorf("the card is missing a control: %s", want)
		}
	}

	// Stopping the VPN drops every connection through it, so it confirms first.
	stopVPN := regexp.MustCompile(`(?s)data-lifecycle="/api/gluetun/vpn" data-status="stopped".*?>`).Find(card)
	if stopVPN == nil || !bytes.Contains(stopVPN, []byte("data-confirm=")) {
		t.Error("stopping the VPN does not ask for confirmation")
	}
	if !bytes.Contains(script, []byte("if (confirmation && !confirm(confirmation)) return;")) {
		t.Error("the confirmation is not honoured")
	}
	// And the updater's tooltip has to say what it actually does, since the natural
	// assumption is the opposite.
	if !bytes.Contains(card, []byte("does not read the list written here")) {
		t.Error("the Run updater button does not explain that it fetches Gluetun's own list")
	}
}

// A click on a row opens a panel; a click on the Use button inside that row switches the
// tunnel. Both firing from one click would be indefensible, so the ordering and the
// control guard are pinned here.
func TestARowClickCannotAlsoSwitchTheTunnel(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// The switch branch must return, so it cannot fall through to the row branch.
	switchBranch := regexp.MustCompile(`(?s)const use = event\.target\.closest\('button\[data-switch\]'\);.*?\n  \}`).Find(script)
	if switchBranch == nil {
		t.Fatal("could not find the switch branch")
	}
	if !bytes.Contains(switchBranch, []byte("return;")) {
		t.Error("the switch branch does not return, so a Use click would also open the panel")
	}

	// And the row branch must ignore clicks that landed on any control.
	rowBranch := regexp.MustCompile(`(?s)const row = event\.target\.closest\('tr\[data-hostname\]'\);.*?\n  \}`).Find(script)
	if rowBranch == nil {
		t.Fatal("could not find the row branch")
	}
	if !bytes.Contains(rowBranch, []byte("!event.target.closest('button, a, input')")) {
		t.Error("the row branch does not exclude controls")
	}
	// The panel is read-only: it must not contain a way to move the tunnel.
	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	modal := regexp.MustCompile(`(?s)<dialog id="candidate-modal">.*?</dialog>`).Find(page)
	if modal == nil {
		t.Fatal("could not find the candidate modal")
	}
	for _, forbidden := range []string{"data-switch", "data-action", "data-lifecycle"} {
		if bytes.Contains(modal, []byte(forbidden)) {
			t.Errorf("the detail panel contains %q; it is meant to be read-only", forbidden)
		}
	}
}

// The panel exists to give the facts that had nowhere to live. If a section is dropped,
// the data goes back to being invisible.
func TestTheCandidatePanelShowsWhatTheTableCannot(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	modal := regexp.MustCompile(`(?s)<dialog id="candidate-modal">.*?</dialog>`).Find(page)
	if modal == nil {
		t.Fatal("could not find the candidate modal")
	}

	// Every field that had no home before must have one now.
	for _, id := range []string{
		"modal-logical-id", "modal-tier", "modal-region", "modal-entry-ipv6",
		"modal-proton-score", "modal-score-load", "modal-score-latency", "modal-score-proton",
		"modal-stat-load-lowest", "modal-stat-load-highest",
		"modal-stat-rtt-lowest", "modal-stat-rtt-highest",
		"modal-stat-downloaded", "modal-stat-uploaded",
		"modal-stat-max-down", "modal-stat-max-up",
		"modal-stat-samples", "modal-stat-visits",
	} {
		if !bytes.Contains(modal, []byte(`id="`+id+`"`)) {
			t.Errorf("the panel has no %q row", id)
		}
		if !bytes.Contains(script, []byte(`'`+id+`'`)) {
			t.Errorf("%q is in the markup but never filled in", id)
		}
	}

	// Absent figures must read as absent. A zero here would be a claim about the server
	// rather than an admission about us.
	if !bytes.Contains(script, []byte("'not probed'")) {
		t.Error("a server never probed for latency is not distinguished from a fast one")
	}
	if !bytes.Contains(script, []byte("'needs qBittorrent'")) {
		t.Error("transfer figures do not say when nothing is measuring them")
	}
	if !bytes.Contains(script, []byte("'nothing yet'")) {
		t.Error("a server that carried nothing is not distinguished from an unmeasured one")
	}

	// Lowest is best for load and latency, so the rows say best and worst rather than
	// leaving the reader to work out the polarity.
	for _, label := range []string{"Load best", "Load worst", "Latency best", "Latency worst"} {
		if !bytes.Contains(modal, []byte("<dt>"+label+"</dt>")) {
			t.Errorf("the panel has no %q row", label)
		}
	}

	// And nothing may reintroduce a stored series behind a graph.
	for _, gone := range []string{"seriesGraph", "sparkline", "throughputGraphs"} {
		if bytes.Contains(script, []byte(gone)) {
			t.Errorf("%s is back; the history was reduced to fixed statistics on purpose", gone)
		}
	}
}

// The column is cumulative volume rather than a peak rate, because that is the figure that
// means anything cumulatively - and the two must not be confused, since they differ only
// in their unit.
func TestTheCandidateColumnShowsTransferredVolume(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}

	// The cell in the row template must be the volume one.
	row := regexp.MustCompile(`(?s)return \x60<tr class=.*?</tr>\x60;`).Find(script)
	if row == nil {
		t.Fatal("could not find the candidate row template")
	}
	if !bytes.Contains(row, []byte("transferredCell(candidate.stats)")) {
		t.Error("the candidate row does not render transferred volume")
	}

	// A volume must be formatted as a volume. "12 MB/s" for a total states a rate that was
	// never measured.
	transferred := regexp.MustCompile(`(?s)function transferredCell.*?\n\}`).Find(script)
	if transferred == nil {
		t.Fatal("could not find transferredCell")
	}
	if bytes.Contains(transferred, []byte("rate(")) {
		t.Error("transferredCell formats a volume with the rate formatter")
	}
	if !bytes.Contains(transferred, []byte("bytes(")) {
		t.Error("transferredCell does not use the byte formatter")
	}
	// "not used" rather than "0 B": a server that carried nothing and a server never tried
	// are different claims.
	if !bytes.Contains(transferred, []byte("not used")) {
		t.Error("an unused server is not distinguished from one that moved nothing")
	}

	// And the panel keeps both volume and rate, under names that say which is which.
	modal := regexp.MustCompile(`(?s)<dialog id="candidate-modal">.*?</dialog>`).Find(page)
	for _, label := range []string{
		"Downloaded", "Uploaded", "Fastest download", "Fastest upload",
	} {
		if !bytes.Contains(modal, []byte("<dt>"+label+"</dt>")) {
			t.Errorf("the panel has no %q row", label)
		}
	}
	// "not measured" is for a deployment with nothing measuring; "not used" is for a
	// server that carried nothing. Collapsing the two would blame the server for our
	// missing integration.
	for _, phrase := range []string{"not measured", "not used"} {
		if !bytes.Contains(transferred, []byte(phrase)) {
			t.Errorf("transferredCell does not distinguish %q", phrase)
		}
	}
}

// Two figures that are not the same quantity must not carry the same label.
//
// This shipped wrong: the Server selection card and the qBittorrent card both showed a
// transferred figure, one attributed per server and one qBittorrent's own session counter
// across every server, and the naming invited them to be read as the same number and
// compared. They can legitimately differ in both directions.
func TestPerServerAndSessionTotalsAreNotPresentedAsTheSameFigure(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// The per-server rows say whose figure it is.
	if count := bytes.Count(page, []byte("<dt>Transferred via this server</dt>")); count != 2 {
		t.Errorf("found %d per-server transferred rows, want one in each comparison column",
			count)
	}
	// The qBittorrent card says its figure spans every server.
	for _, label := range []string{"Downloaded, all servers", "Uploaded, all servers"} {
		if !bytes.Contains(page, []byte("<dt>"+label+"</dt>")) {
			t.Errorf("the qBittorrent card has no %q row", label)
		}
	}
	// And the old ambiguous label is gone from both.
	if bytes.Contains(page, []byte("Measured throughput")) {
		t.Error(`"Measured throughput" is back; it named two different quantities`)
	}

	// The reason they differ is attached where the confusion happens, not only in the
	// README.
	if !bytes.Contains(script, []byte("since qBittorrent last started")) {
		t.Error("the session totals do not explain that they reset with qBittorrent")
	}
	if !bytes.Contains(script, []byte("intervals that span a")) {
		t.Error("the session totals do not explain why the per-server figures are lower")
	}
}

// A figure without its direction is ambiguous, and most so when it is zero: a server that
// only ever seeded showed a bare "0 B" on the download line, which reads as a total rather
// than as one direction of two.
func TestBothDirectionsOfATransferredCellAreLabelled(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	cell := regexp.MustCompile(`(?s)function transferredCell.*?\n\}`).Find(script)
	if cell == nil {
		t.Fatal("could not find transferredCell")
	}

	for _, direction := range []string{"} down<", "} up<"} {
		if !bytes.Contains(cell, []byte(direction)) {
			t.Errorf("a rendered line is missing its direction word (%q)", direction)
		}
	}
}

// Three reasons a transfer figure can be missing, which must not be conflated: nothing is
// measuring, this server has never been measured, or it was measured as zero. Only the
// first is about the deployment.
//
// This shipped wrong: the panel inferred "needs qBittorrent" from a per-server field, so a
// candidate with no record yet blamed the integration on a deployment where qBittorrent was
// working fine.
func TestAMissingTransferFigureBlamesTheRightThing(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stats := regexp.MustCompile(`(?s)function renderCandidateStats.*?\n\}`).Find(script)
	if stats == nil {
		t.Fatal("could not find renderCandidateStats")
	}

	// Whether anything is measuring is a property of the deployment, so it must come from
	// the snapshot rather than from the per-server record.
	if !bytes.Contains(stats, []byte("(snapshot.transfer || {}).configured")) {
		t.Error("the panel does not read whether qBittorrent is configured from the snapshot")
	}
	// The three messages all exist, and the deployment-level one is guarded by the
	// deployment-level check.
	for _, message := range []string{"needs qBittorrent", "not measured", "nothing yet"} {
		if !bytes.Contains(stats, []byte(message)) {
			t.Errorf("the panel never says %q", message)
		}
	}
	// "needs qBittorrent" must appear only inside the not-configured branch, which is the
	// one that ends before transfer_known is consulted.
	notConfigured := regexp.MustCompile(
		`(?s)if \(!\(snapshot\.transfer \|\| \{\}\)\.configured\) \{.*?\n  \}`).Find(stats)
	if notConfigured == nil {
		t.Fatal("could not find the not-configured branch")
	}
	if !bytes.Contains(notConfigured, []byte("needs qBittorrent")) {
		t.Error("the not-configured branch does not carry the message about configuring it")
	}
	// The rendered literal, not the phrase: prose about the bug mentions it too.
	if count := bytes.Count(stats, []byte("'needs qBittorrent'")); count != 1 {
		t.Errorf(`"needs qBittorrent" is rendered in %d places; it belongs only where `+
			`nothing is measuring at all`, count)
	}
}

// One appearance for every control, and one refresh per integration.
//
// The buttons used to differ - a single accent-filled "primary" among plain ones - which
// read as a ranking of importance that does not exist: reconnecting is not more significant
// than stopping the VPN. And a shared row of eight buttons gave no clue which external
// service each one talked to.
func TestControlsLookAlikeAndSayWhichIntegrationTheyDrive(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	// Every control button carries the shared class, so none of them can drift.
	actions := regexp.MustCompile(`<button [^>]*data-(?:action|lifecycle)="[^"]+"[^>]*>`).
		FindAll(page, -1)
	if len(actions) < 10 {
		t.Fatalf("found only %d control buttons; the page has more than that", len(actions))
	}
	for _, button := range actions {
		if !bytes.Contains(button, []byte(`class="control"`)) {
			t.Errorf("a control has no shared class: %s", button)
		}
	}
	if !bytes.Contains(styles, []byte("button.control {")) {
		t.Error("the shared control appearance is not defined")
	}
	// And the old ranked look is gone from the controls.
	if bytes.Contains(page, []byte(`class="primary"`)) {
		t.Error(`a control still uses "primary", which ranked buttons that are not ranked`)
	}

	// One refresh per integration, so a refresh is always attributable to one service.
	for _, refresh := range []string{
		"/api/gluetun/refresh", "/api/qbittorrent/refresh", "/api/refresh", "/api/loads",
	} {
		if !bytes.Contains(page, []byte(`data-action="`+refresh+`"`)) {
			t.Errorf("no control for %s", refresh)
		}
	}
	// Proton keeps two, because the two calls cost very different amounts and collapsing
	// them would make the expensive one happen every time the cheap one was wanted.
	proton := regexp.MustCompile(`(?s)<h2>ProtonVPN</h2>.*?</article>`).Find(page)
	for _, action := range []string{"/api/refresh", "/api/loads"} {
		if !bytes.Contains(proton, []byte(action)) {
			t.Errorf("the ProtonVPN card is missing %s", action)
		}
	}
}

// The per-integration refresh endpoints.
func TestTheRefreshEndpoints(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct{ path, want string }{
		{"/api/gluetun/refresh", "check-gluetun"},
		{"/api/qbittorrent/refresh", "read-transfer"},
	} {
		t.Run(testCase.path, func(t *testing.T) {
			stub := newStub()
			server := newTestServer(t, stub, Options{})

			response, err := server.Client().Post(server.URL+testCase.path, "application/json",
				strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()

			if response.StatusCode != http.StatusAccepted {
				t.Errorf("status = %d, want 202", response.StatusCode)
			}
			if !containsString(stub.recorded(), testCase.want) {
				t.Errorf("calls = %v, want %q", stub.recorded(), testCase.want)
			}
		})
	}
}

// One colour vocabulary across the whole page: green means true, red means false, and body
// text means everything else.
//
// The settings panel broke it twice over - it greyed out every default, which is most of the
// panel, and grey already means "absent" elsewhere rather than "in effect".
func TestTheSettingsPanelUsesThePageColourVocabulary(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	renderer := regexp.MustCompile(`(?s)function renderSettings.*?\n\}`).Find(script)
	if renderer == nil {
		t.Fatal("could not find renderSettings")
	}

	// The same two classes the rest of the page uses for booleans.
	for _, want := range []string{`'<span class="ok">true</span>'`, `'<span class="no">false</span>'`} {
		if !bytes.Contains(renderer, []byte(want)) {
			t.Errorf("booleans are not coloured like the rest of the page (%s)", want)
		}
	}
	// And a value is never dimmed for being a default.
	if bytes.Contains(renderer, []byte(`<span class="muted">${value}`)) {
		t.Error("default values are greyed out again; grey means absent elsewhere on the page")
	}
	// Whether a variable was set is still visible, without using colour to say it.
	if !bytes.Contains(renderer, []byte(`class="configured"`)) {
		t.Error("nothing distinguishes a configured variable from a default")
	}
	if !bytes.Contains(styles, []byte(".settings-group .configured")) {
		t.Error("the configured marker has no styling")
	}
}

// A "fastest" figure means nothing without saying what period it covers, and this one covers
// a single stay on the server rather than all time.
func TestTheMeasuredRateSaysWhichStayItDescribes(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// The card's row names the period rather than implying an all-time best.
	if !bytes.Contains(page, []byte("<dt>Fastest this stay</dt>")) {
		t.Error("the card does not say the rate covers one stay")
	}
	if bytes.Contains(page, []byte("<dt>Fastest measured rate</dt>")) {
		t.Error(`"Fastest measured rate" is back; it reads as an all-time best`)
	}
	// The panel states which stay, since for a server not in use it is the previous one.
	if !bytes.Contains(page, []byte(`id="modal-stat-stay"`)) {
		t.Error("the panel does not say which stay the rates describe")
	}
	for _, want := range []string{"this stay, in progress", "the most recent of"} {
		if !bytes.Contains(script, []byte(want)) {
			t.Errorf("the panel cannot distinguish an in-progress stay from a past one (%q)", want)
		}
	}
	// And the explanation of why it is not all-time is where it is read, not only in the
	// README.
	if !bytes.Contains(script, []byte("Not all-time")) {
		t.Error("nothing explains why the rate is not an all-time figure")
	}
}

// "Which row am I on" is what the candidate table is scanned for most, so the current tag is
// filled rather than outlined like the rest: a green outline among a dozen outlined tags is
// barely easier to find than a grey one.
func TestTheCurrentServerTagStandsOut(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(script, []byte(`class="tag tag-current"`)) {
		t.Error("the current tag has no class of its own, so it cannot be styled apart")
	}
	rule := regexp.MustCompile(`(?s)\.tag-current \{.*?\}`).Find(styles)
	if rule == nil {
		t.Fatal("no .tag-current rule")
	}
	// Filled with the same green the page uses for a good state, not merely coloured text.
	if !bytes.Contains(rule, []byte("background: var(--good)")) {
		t.Error("the current tag is not filled with the page's green")
	}
	// The row tint stays: the tag answers the question at a glance, the tint holds while
	// reading across a wide row.
	if !bytes.Contains(styles, []byte("tr.is-current {")) {
		t.Error("the current row lost its tint")
	}
}

// The live rates belong in the status strip, next to the switching verdict they explain.
//
// They are also the one thing in the strip that is a measurement rather than a state, and the
// distinction has to survive: colouring a rate against its threshold would make it disagree
// with the verdict beside it every time traffic dips between pieces, because the verdict is
// decided on the windowed average.
func TestTheStatusStripShowsTheLiveRatesNextToTheVerdict(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	strip := regexp.MustCompile(`(?s)function renderStatusStrip.*?\n\}`).Find(script)
	if strip == nil {
		t.Fatal("could not find renderStatusStrip")
	}

	// One chip for both directions, each named in words rather than left to a slash and the
	// reader's assumption about which comes first.
	if !bytes.Contains(strip, []byte(`>Transfer</span>`)) {
		t.Error("the strip has no transfer chip")
	}
	for _, direction := range []string{"down ·", "} up`"} {
		if !bytes.Contains(strip, []byte(direction)) {
			t.Errorf("the transfer chip does not name a direction in words (%q)", direction)
		}
	}
	// "Bandwidth" would be wrong: that is capacity, not what is flowing. The rendered label,
	// not the word - the comment explaining the choice mentions it too.
	if bytes.Contains(strip, []byte("chip('Bandwidth'")) {
		t.Error(`the chip is labelled "Bandwidth", which means capacity rather than the current rate`)
	}
	// Only when there is something measuring them.
	guard := bytes.Index(strip, []byte("if (transfer.configured)"))
	if guard < 0 || guard > bytes.Index(strip, []byte(`>Transfer</span>`)) {
		t.Error("the transfer chip is not behind the qBittorrent-configured check")
	}
	// Before the switching verdict: cause, then effect.
	if bytes.Index(strip, []byte(`>Transfer</span>`)) > bytes.Index(strip, []byte("'Switching'")) {
		t.Error("the rates come after the switching verdict they explain")
	}
	// Idle says so, rather than spending thirty characters on two zeroes.
	if !bytes.Contains(strip, []byte("'idle'")) {
		t.Error("an idle tunnel is rendered as a pair of zeroes")
	}

	// Coloured by whether anything is flowing - a state - and never against the threshold,
	// which is a verdict decided on the average and would contradict an instantaneous value
	// every time traffic dipped between pieces.
	if !bytes.Contains(strip, []byte("flowing ? 'active' : 'idle'")) {
		t.Error("the transfer chip is not coloured by whether traffic is flowing")
	}
	for _, rule := range []string{".chip-active", ".chip-idle b", ".rate-down", ".rate-up"} {
		if !bytes.Contains(styles, []byte(rule)) {
			t.Errorf("%s has no styling", rule)
		}
	}
	// The two directions are told apart by hue, not by two shades of one colour.
	if !bytes.Contains(styles, []byte(".rate-down { color: var(--good); }")) ||
		!bytes.Contains(styles, []byte(".rate-up { color: var(--accent); }")) {
		t.Error("the two directions are not given distinct colours")
	}
	// A stale reading still overrides both: it is the more important thing to know.
	if !bytes.Contains(strip, []byte("!transfer.reachable ? 'warn'")) {
		t.Error("a stale reading is not marked, so it would look like a live one")
	}
	// The average that actually decides is one hover away, since the number shown is not it.
	if !bytes.Contains(strip, []byte("Switching is decided on the")) {
		t.Error("nothing explains that the verdict uses the average rather than this number")
	}
	// A stale reading says so, because it is still what defers switches.
	if !bytes.Contains(strip, []byte("last reading taken")) {
		t.Error("a stale rate does not say it is stale")
	}
}

// One fact, one wording. A server outside the latency probe budget is "not probed" wherever it
// appears - the Server selection card called the same thing "unmeasured", which reads as a
// different fact and leaves the reader wondering which of the two they are looking at.
func TestOneWordingPerFact(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(script, []byte("'unmeasured'")) {
		t.Error(`"unmeasured" is back; unprobed latency is called "not probed" everywhere else`)
	}
	// Every place latency is absent says the same thing.
	if count := bytes.Count(script, []byte("'not probed'")); count < 5 {
		t.Errorf(`"not probed" appears %d times; the card, the table and the panel all need it`,
			count)
	}
	// And the words that mean genuinely different things stay distinct: nothing measuring at
	// all, versus measured and zero, versus Proton not supplying a value.
	for _, distinct := range []string{"'not measured'", "'nothing yet'", "'not given'"} {
		if !bytes.Contains(script, []byte(distinct)) {
			t.Errorf("%s is gone; it distinguishes a case the others do not cover", distinct)
		}
	}
}

// The status strip lives in the sticky top bar, so "is everything working?" stays answerable
// while reading anything further down the page.
func TestTheStatusStripStaysVisibleWhileScrolling(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	header := regexp.MustCompile(`(?s)<header.*?</header>`).Find(page)
	if header == nil {
		t.Fatal("could not find the top bar")
	}
	if !bytes.Contains(header, []byte(`id="status-strip"`)) {
		t.Error("the status strip is not in the top bar, so it scrolls out of view")
	}
	// Exactly once: two elements with the same id would leave the script writing to whichever
	// the browser picked.
	if count := bytes.Count(page, []byte(`id="status-strip"`)); count != 1 {
		t.Errorf("the status strip appears %d times, want once", count)
	}
	// The bar has to be sticky for any of this to matter.
	topbar := regexp.MustCompile(`(?s)\.topbar \{.*?\}`).Find(styles)
	if topbar == nil || !bytes.Contains(topbar, []byte("position: sticky")) {
		t.Error("the top bar is not sticky, so putting the strip in it achieves nothing")
	}
	// Centred, and scrolling sideways rather than wrapping: a wrapping strip would grow a
	// sticky bar into the page and eat the viewport.
	strip := regexp.MustCompile(`(?s)^\.strip \{.*?\}`).Find(
		regexp.MustCompile(`(?ms)^\.strip \{.*?\}`).Find(styles))
	if strip == nil {
		t.Fatal("could not find the .strip rule")
	}
	for _, want := range []string{"justify-content: center", "flex-wrap: nowrap", "overflow-x: auto"} {
		if !bytes.Contains(strip, []byte(want)) {
			t.Errorf("the strip rule is missing %q", want)
		}
	}
}

// Rates are displayed in bits per second and volumes in bytes, and the two must not drift into
// each other: they differ by a factor of eight and by what they mean.
func TestRatesAreShownInBitsAndVolumesInBytes(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	// The value arrives in bits, so this function scales and nothing else. A conversion here
	// would mean the unit is being carried around with the value rather than normalised where
	// it is read.
	rate := regexp.MustCompile(`(?ms)^function rate\(bitsPerSecond\) \{.*?^\}`).Find(script)
	if rate == nil {
		t.Fatal("could not find rate(bitsPerSecond) - the value should arrive already in bits")
	}
	if bytes.Contains(rate, []byte("* 8")) {
		t.Error("rate() converts units; sources are supposed to normalise at their boundary")
	}
	for _, unit := range []string{"bit/s", "kbit/s", "Mbit/s", "Gbit/s"} {
		if !bytes.Contains(rate, []byte(unit)) {
			t.Errorf("rate() cannot render %s", unit)
		}
	}

	// Volumes stay in bytes: nobody measures downloaded data in bits.
	volume := regexp.MustCompile(`(?ms)^function bytes\(total\) \{.*?^\}`).Find(script)
	if volume == nil {
		t.Fatal("could not find bytes()")
	}
	if bytes.Contains(volume, []byte("* 8")) || bytes.Contains(volume, []byte("bit")) {
		t.Error("bytes() renders a volume in bits")
	}

	// And no second rate formatter: one unit end to end means there is nothing to show
	// alongside. A byte formatter for rates would be the unit creeping back in.
	if bytes.Contains(script, []byte("function byteRate(")) {
		t.Error("a byte rate formatter is back; rates are bits everywhere now")
	}
	if bytes.Contains(script, []byte("byteRate(")) {
		t.Error("something still renders a rate in bytes")
	}
}

// The top bar has three things to fit and a phone has room for about one and a half, so the
// narrow layout is a real layout rather than the wide one squeezed.
func TestTheTopBarIsUsableOnANarrowScreen(t *testing.T) {
	t.Parallel()

	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	narrow := regexp.MustCompile(`(?s)@media \(max-width: 700px\) \{.*?\n\}`).Find(styles)
	if narrow == nil {
		t.Fatal("there is no narrow-screen layout for the top bar")
	}

	// The strip gets its own row. Sharing the first one, it shrinks to whatever the title
	// leaves - forty or fifty pixels, scrolling one chip at a time.
	if !bytes.Contains(narrow, []byte("flex: 1 0 100%")) {
		t.Error("the status strip does not get its own row on a narrow screen")
	}
	// And starts at the beginning: centring a row that overflows starts it mid-scroll, hiding
	// the first chip, which is the tunnel.
	if !bytes.Contains(narrow, []byte("justify-content: flex-start")) {
		t.Error("the strip is still centred when it overflows, hiding the first chip")
	}
	// The subtitle is a description, not a status; in a sticky bar its vertical cost outweighs
	// the sentence.
	if !bytes.Contains(narrow, []byte(".subtitle { display: none; }")) {
		t.Error("the subtitle still takes vertical space in a sticky bar on a phone")
	}

	// The wide layout keeps centring, so this is a narrow-screen change rather than a
	// regression for everyone.
	wide := regexp.MustCompile(`(?ms)^\.strip \{.*?^\}`).Find(styles)
	if wide == nil || !bytes.Contains(wide, []byte("justify-content: center")) {
		t.Error("the wide layout lost its centred strip")
	}
	// Horizontal scrolling, not wrapping: a wrapping strip grows a sticky bar into the page.
	if !bytes.Contains(wide, []byte("overflow-x: auto")) || !bytes.Contains(wide, []byte("flex-wrap: nowrap")) {
		t.Error("the strip wraps instead of scrolling")
	}
}

// Nothing may make the page scroll sideways on a phone.
//
// Vertical scrolling is how a page works; horizontal scrolling on a narrow screen means
// something overflowed, and the usual culprit is one long unbreakable token - a hostname, a
// path, or a URL inside an error message - in a container that does not clip.
func TestNothingForcesHorizontalScrollingOnANarrowScreen(t *testing.T) {
	t.Parallel()

	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	// Every place a long, unbreakable value is rendered has to wrap, truncate or scroll. Cards
	// have no overflow of their own, so a value that cannot break pushes the whole page wide.
	for _, holder := range []struct{ selector, why string }{
		{".card-note", "error messages, which contain URLs"},
		{".explain-reasons, .explain-physical", "hostnames and filter reasons"},
		{".explain-note", "lookup failures, which quote the query"},
		{".settings dd", "paths and configured values"},
		{".hostname", "hostnames"},
		{".logs .msg", "log lines"},
	} {
		// The negative lookahead matters: without it ".explain-note" also matches
		// ".explain-notes li", which is a different rule and would make this pass or fail for
		// the wrong reason.
		rule := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(holder.selector) +
			`(?:[^\w-][^{]*)?\{[^}]*\}`).Find(styles)
		if rule == nil {
			t.Errorf("no rule for %s (%s)", holder.selector, holder.why)
			continue
		}
		if !bytes.Contains(rule, []byte("overflow-wrap")) &&
			!bytes.Contains(rule, []byte("word-break")) &&
			!bytes.Contains(rule, []byte("text-overflow")) &&
			!bytes.Contains(rule, []byte("nowrap")) {
			t.Errorf("%s holds %s with no way to wrap, truncate or scroll", holder.selector, holder.why)
		}
	}

	// Text inputs must be able to shrink. A fixed minimum plus a button beside it overflowed a
	// phone-width card.
	input := regexp.MustCompile(`(?s)input\[type="search"\][^{]*\{[^}]*\}`).Find(styles)
	if input == nil {
		t.Fatal("could not find the text input rule")
	}
	if !bytes.Contains(input, []byte("min-width: 0")) {
		t.Error("text inputs cannot shrink below their content width")
	}
	// And 16px, or mobile Safari zooms the viewport on focus and does not zoom back.
	if !bytes.Contains(input, []byte("font-size: 16px")) {
		t.Error("text inputs are under 16px, which makes mobile Safari zoom the page on focus")
	}

	// The wide table is the one thing that legitimately cannot fit, so it scrolls in its own
	// container rather than widening the page.
	if !bytes.Contains(styles, []byte(".table-scroll { overflow: auto")) {
		t.Error("the candidate table does not scroll inside its own container")
	}
}

// Touch targets have to be reachable with a fingertip, which is about 44px - and the small
// buttons were 12px text with 3px of padding, about 22px tall.
func TestTouchTargetsAreLargerOnTouchDevices(t *testing.T) {
	t.Parallel()

	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	coarse := regexp.MustCompile(`(?s)@media \(pointer: coarse\) \{.*?\n\}`).Find(styles)
	if coarse == nil {
		t.Fatal("there is no touch-pointer layout")
	}
	// Keyed on the pointer, not the width: a tablet has room and still cannot hit 22px, and a
	// narrow desktop window has a mouse and does not need 44px.
	if !bytes.Contains(coarse, []byte("button.small")) {
		t.Error("the small buttons keep their mouse-sized targets on a touch screen")
	}
}

// SettingsView carries what the dashboard reads from it and nothing else.
//
// It used to carry twenty-five fields - every filter, weight and interval - read by a
// hand-written settings panel. Replacing that panel with the generated variables list orphaned
// twenty-three of them: still populated on every publish, read by nothing, and duplicating
// values that Variables already carries under the name of the variable that set them.
func TestTheSettingsViewCarriesOnlyWhatIsRead(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("../engine/snapshot.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)type SettingsView struct \{(.*?)\n\}`).FindSubmatch(source)
	if body == nil {
		t.Fatal("could not find SettingsView")
	}

	// Comments and string literals stripped, so prose mentioning a field name does not count as
	// reading it.
	readable := regexp.MustCompile(`(?m)//.*$`).ReplaceAll(script, nil)

	var unread []string
	for _, field := range regexp.MustCompile(`\n\s*([A-Z]\w*)\s+[\[\]\*\w\.]+\s+`+"`"+`json:"([a-z0-9_]+)`).
		FindAllSubmatch(body[1], -1) {
		name, tag := string(field[1]), string(field[2])
		// Read through the settings object specifically: a bare tag would also match
		// candidate.tor or transfer.p2p, which are different objects entirely.
		if regexp.MustCompile(`settings(?: \|\| \{\})?\)?\.` + tag + `\b`).Match(readable) {
			continue
		}
		unread = append(unread, name+" (json:"+tag+")")
	}
	if len(unread) > 0 {
		t.Errorf("SettingsView publishes fields the dashboard never reads: %s\n"+
			"every configured value is already in Variables, so these are duplicates on the wire",
			strings.Join(unread, ", "))
	}
}

// The README says the Server selection card shows how the current server was identified, and
// for a long time it did not: the field was published and rendered nowhere.
//
// It matters more than most rows, because only one of the three sources is exact - restarting
// Gluetun discards the pin, and what remains is an inference or an unverified memory.
func TestHowTheCurrentServerWasIdentifiedIsShown(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Contains(page, []byte(`id="current-source"`)) {
		t.Error("there is no row for how the current server was identified")
	}
	if !bytes.Contains(script, []byte("snapshot.selection.current_source")) {
		t.Error("the row does not read the published source")
	}
	// All three, each explained: the difference between them is the whole point.
	for _, source := range []string{"pinned", "public-ip", "remembered"} {
		if !bytes.Contains(script, []byte(source)) {
			t.Errorf("the %q source is not explained", source)
		}
	}
	// The row answers how the server was identified, not who chose it. The old wording said the
	// second while meaning the first, which reads as Gluetun having picked the server - the
	// opposite of what happens.
	if bytes.Contains(withoutComments(script), []byte("own selection")) {
		t.Error(`"Gluetun's own selection" reads as Gluetun having chosen the server`)
	}
	if !bytes.Contains(script, []byte("confirmed by Gluetun")) {
		t.Error("the exact case does not describe itself as a confirmation")
	}
	if !bytes.Contains(script, []byte("who chose it")) {
		t.Error("nothing distinguishes how the server was identified from who selected it")
	}
	// And an unidentifiable server says so rather than falling back to a blank.
	if !bytes.Contains(script, []byte("cannot identify")) {
		t.Error("an unidentifiable current server has no explanation")
	}
}

// withoutComments strips // comments from a script before it is searched.
//
// Three separate assertions have now failed against a comment that quoted the very wording it
// was explaining the removal of. Prose about the code is not the code, and a check that cannot
// tell them apart reports the opposite of the truth.
func withoutComments(script []byte) []byte {
	return regexp.MustCompile(`(?m)//.*$`).ReplaceAll(script, nil)
}

// discardLogger keeps test output to failures.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

// Stopping the container must not take five seconds and end in a warning.
//
// http.Server.Shutdown waits for active handlers but does not cancel their request contexts,
// and the event stream waits on exactly that - so it sat there until the client disconnected
// while Shutdown counted down to its deadline. Every container stop logged "dashboard shutdown
// was not clean: context deadline exceeded" for as long as a browser tab was open.
func TestShutdownDoesNotWaitForAnOpenEventStream(t *testing.T) {
	stub := newStub()
	server := New(stub, Options{Address: "127.0.0.1:0", Logger: discardLogger()})

	// A request whose context stays open, which is the case that hung: the client has not gone
	// away, so nothing else will end this handler.
	request := httptest.NewRequest(http.MethodGet, "/api/events", nil)
	recorder := httptest.NewRecorder()

	returned := make(chan struct{})
	go func() {
		server.handleEvents(recorder, request)
		close(returned)
	}()

	// Let the handler reach its loop, then shut down.
	time.Sleep(50 * time.Millisecond)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := server.http.Shutdown(shutdownCtx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("the event stream is still open a second after shutdown began; " +
			"this is what made every container stop log an unclean shutdown")
	}
}

// And the stream still ends when the client goes away, which is the other way it must finish.
func TestTheEventStreamEndsWhenTheClientDisconnects(t *testing.T) {
	stub := newStub()
	server := New(stub, Options{Address: "127.0.0.1:0", Logger: discardLogger()})

	ctx, disconnect := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "/api/events", nil).WithContext(ctx)

	returned := make(chan struct{})
	go func() {
		server.handleEvents(httptest.NewRecorder(), request)
		close(returned)
	}()

	time.Sleep(50 * time.Millisecond)
	disconnect()

	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("the event stream outlived its client")
	}
}

// The hidden attribute must beat any author rule that sets display.
//
// Browsers hide [hidden] through their own stylesheet, which any author `display` overrides -
// so `.activity { display: inline-flex }` silently cancelled it, and the spinner in the top bar
// span permanently on an idle tool. The element was correctly marked hidden the whole time.
func TestTheHiddenAttributeActuallyHides(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}

	// One rule covers every element that uses the attribute, including ones added later.
	if !regexp.MustCompile(`\[hidden\]\s*\{[^}]*display:\s*none\s*!important`).Match(styles) {
		t.Error("nothing forces [hidden] to win over an author display rule")
	}

	// And the attribute is still how these are controlled, rather than a class that would need
	// its own rule.
	for _, id := range []string{"activity", "transfer-card", "toast", "modal-blocked"} {
		element := regexp.MustCompile(`<[a-z]+ id="` + id + `"[^>]*>`).Find(page)
		if element == nil {
			t.Errorf("could not find #%s", id)
			continue
		}
		if !bytes.Contains(element, []byte("hidden")) {
			t.Errorf("#%s no longer starts hidden", id)
		}
	}

	// The spinner is only shown when the engine reports doing something.
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(script, []byte("activity.hidden = !snapshot.activity")) {
		t.Error("the activity indicator is not tied to there being an activity")
	}
}

// Command endpoints must not be reachable from another site: a plain HTML
// form can POST without CORS, and the browser replays cached basic auth.
func TestCommandsRejectCrossSiteRequests(t *testing.T) {
	t.Parallel()
	stub := newStub()
	server := newTestServer(t, stub, Options{})

	post := func(contentType string, headers map[string]string, body string) int {
		request, err := http.NewRequest(http.MethodPost, server.URL+"/api/reconnect", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			request.Header.Set("Content-Type", contentType)
		}
		for key, value := range headers {
			request.Header.Set(key, value)
		}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}

	if got := post("application/x-www-form-urlencoded", nil, ""); got != http.StatusUnsupportedMediaType {
		t.Errorf("form POST status = %d, want 415", got)
	}
	if got := post("text/plain", nil, `{"x":1}=`); got != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain POST status = %d, want 415", got)
	}
	if got := post("application/json", map[string]string{"Origin": "https://evil.example"}, "{}"); got != http.StatusForbidden {
		t.Errorf("foreign Origin status = %d, want 403", got)
	}
	if got := post("application/json", map[string]string{"Sec-Fetch-Site": "cross-site"}, "{}"); got != http.StatusForbidden {
		t.Errorf("cross-site status = %d, want 403", got)
	}
	if containsString(stub.recorded(), "switch-best") {
		t.Error("a rejected request still reached the controller")
	}
	if got := post("application/json", map[string]string{"Origin": server.URL, "Sec-Fetch-Site": "same-origin"}, "{}"); got != http.StatusAccepted {
		t.Errorf("same-origin status = %d, want 202", got)
	}
}

func TestJSONBodyRejectsTrailingData(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Post(server.URL+"/api/switch", "application/json",
		strings.NewReader(`{"hostname":"se-1.protonvpn.net"}garbage`))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", response.StatusCode)
	}
}

func TestDashboardSetsSecurityHeaders(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, newStub(), Options{})
	response, err := server.Client().Get(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	for _, header := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		if response.Header.Get(header) == "" {
			t.Errorf("%s not set", header)
		}
	}
}

// Every view has a link and every link a view, and a link anywhere else on the page - the
// status chips - leads to one that exists. Only the first is visible before the script runs.
func TestEveryViewIsReachable(t *testing.T) {
	t.Parallel()

	page, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	names := func(pattern string, source []byte) (found []string) {
		for _, match := range regexp.MustCompile(pattern).FindAllSubmatch(source, -1) {
			found = append(found, string(match[1]))
		}
		return found
	}

	want := []string{"servers", "services", "activity", "settings"}
	if got := names(`<a href="#/([a-z]+)" data-view="[a-z]+"`, page); !slices.Equal(got, want) {
		t.Errorf("links = %v, want %v", got, want)
	}
	if got := names(`data-view="([a-z]+)"`, page); !slices.Equal(got, want) {
		t.Errorf("link targets = %v, want %v", got, want)
	}
	if got := names(`data-panel="([a-z]+)"`, page); !slices.Equal(got, want) {
		t.Errorf("views = %v, want %v", got, want)
	}
	if got := names(`data-panel="([a-z]+)" hidden`, page); !slices.Equal(got, want[1:]) {
		t.Errorf("initially hidden views = %v, want %v", got, want[1:])
	}
	for _, target := range names(`href="#/([a-z]+)"`, script) {
		if !slices.Contains(want, target) {
			t.Errorf("a chip links to %q, which is not a view", target)
		}
	}
	// A problem has to be visible whichever view is open.
	if bytes.Index(page, []byte(`id="alerts"`)) > bytes.Index(page, []byte(`data-panel=`)) {
		t.Error("the alerts are inside a view, so they are hidden in the others")
	}
}

// A stray fragment left by an earlier edit made browsers discard the rule after it. Braces
// still balanced overall in some of those cases, so what is checked is that no declaration
// sits outside a rule.
func TestTheStylesheetHasNoDeclarationsOutsideARule(t *testing.T) {
	t.Parallel()

	styles, err := assetsFS.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	styles = regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAll(styles, nil)
	depth := 0
	for number, line := range strings.Split(string(styles), "\n") {
		if depth == 0 && strings.Contains(line, ";") && !strings.Contains(line, "{") {
			t.Errorf("declaration outside a rule (line %d without comments): %q", number+1, line)
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth < 0 {
			t.Fatalf("unmatched closing brace: %q", line)
		}
	}
	if depth != 0 {
		t.Errorf("%d rules are never closed", depth)
	}
}

// The redraw must not discard what somebody is doing: content is only replaced when it
// changed, and a two-factor code being typed is carried over.
func TestARedrawKeepsWhatTheOperatorIsDoing(t *testing.T) {
	t.Parallel()

	script, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, fragment := range []string{
		"if (written.get(node) === markup) return false;",
		"setHTML(el('alerts')",
		"el('totp-code').value = typed;",
		"setHTML(body, markup)",
	} {
		if !bytes.Contains(script, []byte(fragment)) {
			t.Errorf("app.js does not contain %q", fragment)
		}
	}
}
