package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	srp "github.com/ProtonMail/go-srp"

	"github.com/robinostlund/gluetun-proton-list-updater/internal/config"
	"github.com/robinostlund/gluetun-proton-list-updater/internal/gluetunapi"
	"github.com/robinostlund/gluetun-proton-list-updater/internal/proton"
)

// signedModulus is go-srp's own test vector: the client verifies Proton's signature
// on the modulus, so a made-up one would be refused.
const signedModulus = `-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA256

W2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==
-----BEGIN PGP SIGNATURE-----
Version: ProtonMail
Comment: https://protonmail.com

wl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa
GO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N
kvNM7qIK
=q6vu
-----END PGP SIGNATURE-----`

// twoFactorProton is a Proton API whose login stops at the two-factor step.
func twoFactorProton(t *testing.T, password string) *httptest.Server {
	t.Helper()
	const bits = 2048
	salt := make([]byte, 10)
	auth, err := srp.NewAuthForVerifier([]byte(password), signedModulus, salt)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := auth.GenerateVerifier(bits)
	if err != nil {
		t.Fatal(err)
	}

	encode := base64.StdEncoding.EncodeToString
	var mu sync.Mutex
	var login *srp.Server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/auth/info":
			var challenge []byte
			var err error
			if login, err = srp.NewServerFromSigned(signedModulus, verifier, bits); err == nil {
				challenge, err = login.GenerateChallenge()
			}
			if err != nil {
				t.Errorf("srp challenge: %v", err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "Version": 4, "Modulus": signedModulus, "SRPSession": "session",
				"ServerEphemeral": encode(challenge), "Salt": encode(salt),
			})
		case "/auth":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			ephemeral, _ := base64.StdEncoding.DecodeString(body["ClientEphemeral"])
			clientProof, _ := base64.StdEncoding.DecodeString(body["ClientProof"])
			proof, err := login.VerifyProofs(ephemeral, clientProof)
			if err != nil {
				t.Errorf("srp proof: %v", err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Code": 1000, "UID": "uid", "AccessToken": "access", "RefreshToken": "refresh",
				"Scopes": []string{"twofactor"}, "ServerProof": encode(proof),
				"2FA": map[string]any{"Enabled": 1},
			})
		default:
			t.Errorf("unexpected proton request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// The dashboard shows its code form from NeedsTOTP. The login blocks the run loop, so
// the flag has to be published while it waits, and one refresh must only wait once.
func TestTheTwoFactorPromptIsPublishedWhileTheLoginWaits(t *testing.T) {
	manual := proton.NewManualCodeProvider(time.Second)
	client, err := proton.New(proton.Options{
		BaseURL: twoFactorProton(t, "secret").URL, AppVersion: "test", UserAgent: "test",
		Username: "user@example.com", Password: "secret",
		CodeProvider: manual, Logger: quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := New(Options{
		Config: config.Config{StateDir: t.TempDir()}, Logger: quietLogger(),
		Proton: client, Gluetun: gluetunapi.New(gluetunapi.Options{}), Manual: manual,
	})
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		engine.refreshServerList(context.Background(), "test")
	}()

	// Count the waits rather than time them: the SRP arithmetic is slow under the race
	// detector, so elapsed time says little.
	waits, waiting, prompted := 0, false, false
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-time.After(10 * time.Millisecond):
			if now := manual.Waiting(); now != waiting {
				waiting = now
				if waiting {
					waits++
				}
			}
			prompted = prompted || engine.Snapshot().Proton.NeedsTOTP
		}
	}

	if !prompted {
		t.Error("NeedsTOTP was never published while the login waited for a code")
	}
	if engine.Snapshot().Proton.NeedsTOTP {
		t.Error("NeedsTOTP is still set although no login is waiting")
	}
	if waits != 1 {
		t.Errorf("one refresh waited for a code %d times, want once", waits)
	}
}

// overrideGluetun puts a handler in front of the harness's fake. The override reports
// whether it answered; otherwise the fake does.
func overrideGluetun(t *testing.T, h *harness, override func(w http.ResponseWriter, r *http.Request) bool) {
	t.Helper()
	fake := h.gluetun.handler()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !override(w, r) {
			fake.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(server.Close)
	h.engine.gluetun = gluetunapi.New(gluetunapi.Options{
		BaseURL: server.URL, Timeout: 5 * time.Second, MutationTimeout: 5 * time.Second,
	})
}

// A switch that never came up tore the tunnel down all the same, so it has to count
// towards the hard floor - but not as an arrival on the new server.
func TestAFailedSwitchCountsTowardsTheMinimumInterval(t *testing.T) {
	h := newHarness(t, false, func(cfg *config.Config) {
		cfg.Switch.MinInterval = time.Hour
		cfg.Switch.VerifyTimeout = time.Second
	})
	h.gluetun.statusAfterPin = gluetunapi.StatusStarting

	ctx := context.Background()
	h.engine.refreshServerList(ctx, "test")
	h.engine.checkGluetun(ctx) // evaluates by itself: gluetun became usable
	if pinned := h.gluetun.pinnedHostnames(); len(pinned) != 1 {
		t.Fatalf("pinned %v, want one attempt", pinned)
	}
	if h.engine.minIntervalRemaining() == 0 {
		t.Error("the failed attempt did not start the minimum interval")
	}
	if !h.engine.state.snapshot().LastSwitchAt.IsZero() {
		t.Error("a failed switch must not be recorded as the last switch")
	}
}

// In status mode the current server is usually unknown. Reconnecting does not make it
// known, so it must not be a reason to reconnect.
func TestStatusModeDoesNotReconnectForAnUnknownServer(t *testing.T) {
	h := newHarness(t, false, func(cfg *config.Config) {
		cfg.Switch.Mode = config.ReconnectStatus
		cfg.Switch.VerifyTimeout = time.Second
	})
	h.gluetun.publicIP = "203.0.113.9" // matches no Proton exit address

	ctx := context.Background()
	h.engine.refreshServerList(ctx, "test")
	h.engine.checkGluetun(ctx)
	h.engine.evaluate(ctx, "scheduled", false)

	if writes := h.gluetun.statusWrites(); len(writes) != 0 {
		t.Errorf("status writes = %v, want the tunnel left alone", writes)
	}
	if h.engine.Snapshot().Selection.Explanation == "" {
		t.Error("staying put should be explained")
	}
}

// Gluetun does not restart a crashed VPN loop on request. It stores the selection and
// keeps reporting "crashed" until its own backoff runs out, which is not a failure of
// the new server.
func TestACrashedTunnelIsGivenTimeToRecover(t *testing.T) {
	h := newHarness(t, false, nil)
	h.gluetun.applyOutcome = "already crashed"

	var mu sync.Mutex
	pinned := false
	pollsAfterPin := 0
	overrideGluetun(t, h, func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/v1/vpn/settings" && r.Method == http.MethodPut:
			pinned = true
			return false
		case r.URL.Path != "/v1/vpn/status":
			return false
		case r.Method == http.MethodPut:
			_, _ = io.WriteString(w, `{"outcome":"already crashed"}`)
			return true
		}
		status := gluetunapi.StatusCrashed
		if pinned {
			if pollsAfterPin++; pollsAfterPin > 2 {
				status = gluetunapi.StatusRunning
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"status": status})
		return true
	})

	ctx := context.Background()
	h.engine.refreshServerList(ctx, "test")
	h.engine.checkGluetun(ctx)

	history := h.engine.Snapshot().History
	if len(history) != 1 || !history[0].Succeeded {
		t.Fatalf("history = %+v, want one successful switch", history)
	}
}

// Stopping this container between the stop and the start of a reconnect must not
// leave the tunnel down: a stopped tunnel is never started again automatically.
func TestShutdownDuringAReconnectStillStartsTheTunnel(t *testing.T) {
	h := newHarness(t, false, func(cfg *config.Config) {
		cfg.Switch.Mode = config.ReconnectStatus
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	overrideGluetun(t, h, func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/vpn/status" && r.Method == http.MethodPut {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			cancel()
		}
		return false
	})

	if err := h.engine.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if writes := h.gluetun.statusWrites(); len(writes) != 2 || writes[1] != gluetunapi.StatusRunning {
		t.Errorf("status writes = %v, want [stopped running]", writes)
	}
}
