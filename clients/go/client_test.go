package xorevia

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// These tests assert against a **running** Xorevia server — no mocks, same rule as the framework's own
// e2e suite. Unlike the Node/Python suites, this one does not spawn the server itself: the Go test
// binary stays free of any process-execution code, so the test source has no exec surface at all.
//
// Start a server first, then point the suite at it:
//
//	# in one terminal, from the workspace root
//	./target/debug/xorevia            # uses ./config.toml, or runs on 127.0.0.1:8080 by default
//
//	# in another, run the suite
//	XOREVIA_TEST_URL=http://127.0.0.1:8080 go test ./clients/go/...
//
// Without XOREVIA_TEST_URL the suite skips, so `go test ./...` never fails for lack of a server.

var baseURL = os.Getenv("XOREVIA_TEST_URL")

func TestMain(m *testing.M) {
	if baseURL == "" {
		fmt.Fprintln(os.Stderr,
			"skipping xorevia go client tests: set XOREVIA_TEST_URL to a running server "+
				"(e.g. XOREVIA_TEST_URL=http://127.0.0.1:8080)")
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func newTestClient() *Client { return NewClient(baseURL) }

// ---------------------------------------------------------------- probes

func TestRedactURLRemovesUserinfoPassword(t *testing.T) {
	cases := []struct{ raw, want string }{
		{
			"http://user:super-secret-token@127.0.0.1:8080/api/health",
			"http://***@127.0.0.1:8080/api/health",
		},
		{
			"//user:super-secret-token@[::1]:8080/api/health",
			"//***@[::1]:8080/api/health",
		},
	}
	for _, tc := range cases {
		got := redactURL(tc.raw)
		if got != tc.want {
			t.Fatalf("redactURL(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		if strings.Contains(got, "super-secret-token") || strings.Contains(got, "user") {
			t.Fatalf("userinfo leaked: %s", got)
		}
	}
}

func TestHealthAndReady(t *testing.T) {
	c := newTestClient()
	h, err := c.System.Health(context.Background())
	if err != nil {
		t.Fatalf("health: %v", err)
	}
	if h.Status != "ok" {
		t.Fatalf("status = %q, want ok", h.Status)
	}
	if h.Probe != "liveness" {
		t.Errorf("probe = %q, want liveness", h.Probe)
	}
	if h.UptimeMS < 0 {
		t.Errorf("uptime must be non-negative, got %d", h.UptimeMS)
	}

	r, err := c.System.Ready(context.Background())
	if err != nil {
		t.Fatalf("ready: %v", err)
	}
	if r.Probe != "readiness" {
		t.Errorf("probe = %q, want readiness", r.Probe)
	}
}

func TestInfoReportsFrameworkAndHonestExtensions(t *testing.T) {
	info, err := newTestClient().System.Info(context.Background())
	if err != nil {
		t.Fatalf("info: %v", err)
	}
	if info.Framework.Name != "xorevia" {
		t.Errorf("framework.name = %q, want xorevia", info.Framework.Name)
	}
	if info.Service == "" {
		t.Error("service must be reported")
	}
	// 接线状态必须跟随实际构建；未启用的能力不能被静默省略。
	features := make(map[string]bool, len(info.Features))
	for _, feature := range info.Features {
		features[feature] = true
	}
	var h2 bool
	for _, e := range info.Extensions {
		if e.Crate == "xorevia-h2" {
			h2 = true
			if e.Wired != features["http2"] {
				t.Errorf("xorevia-h2 wired=%v, want features[http2]=%v", e.Wired, features["http2"])
			}
			if !e.Wired && e.Reason == "" {
				t.Error("an unwired extension must carry a reason")
			}
		}
	}
	if !h2 {
		t.Errorf("xorevia-h2 missing from extensions: %+v", info.Extensions)
	}
}

func TestMetricsJSONAndPrometheus(t *testing.T) {
	c := newTestClient()
	snapshot, err := c.System.Metrics(context.Background(), false)
	if err != nil {
		t.Fatalf("metrics: %v", err)
	}
	obj, ok := snapshot.(map[string]any)
	if !ok {
		t.Fatalf("metrics JSON should decode to an object, got %T", snapshot)
	}
	for _, key := range []string{"requests", "latency_ms", "uptime_ms"} {
		if _, present := obj[key]; !present {
			t.Errorf("metrics missing %q", key)
		}
	}

	text, err := c.System.Metrics(context.Background(), true)
	if err != nil {
		t.Fatalf("prometheus metrics: %v", err)
	}
	s, ok := text.(string)
	if !ok {
		t.Fatalf("prometheus form should be text, got %T", text)
	}
	if !strings.Contains(s, "# TYPE") {
		t.Error("Prometheus exposition must declare # TYPE")
	}
}

func TestRoutesSnapshot(t *testing.T) {
	routes, err := newTestClient().System.Routes(context.Background())
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	if routes.Count == 0 {
		t.Fatal("routes.Count must be > 0")
	}
	var users bool
	for _, r := range routes.Routes {
		if strings.HasPrefix(r.Pattern, "/api/users") {
			users = true
		}
	}
	if !users {
		t.Errorf("/api/users missing from the route table: %+v", routes.Routes)
	}
}

// ---------------------------------------------------------------- users CRUD

func uniqueEmail() string {
	return fmt.Sprintf("go-sdk-%d@example.com", time.Now().UnixNano())
}

func TestUsersRoundTrip(t *testing.T) {
	ctx := context.Background()
	c := newTestClient()
	email := uniqueEmail()

	created, err := c.Users.Create(ctx, CreateUser{Name: "Ada", Email: email})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ID <= 0 || created.Name != "Ada" || created.Email != email {
		t.Fatalf("unexpected created user: %+v", created)
	}

	got, err := c.Users.Get(ctx, created.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Email != email {
		t.Errorf("get returned %q, want %q", got.Email, email)
	}

	admin := "admin"
	updated, err := c.Users.Update(ctx, created.ID, UpdateUser{Role: &admin})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.Role != "admin" {
		t.Errorf("role = %q, want admin", updated.Role)
	}
	if updated.Name != "Ada" {
		t.Errorf("PATCH semantics: name should survive, got %q", updated.Name)
	}

	page, err := c.Users.List(ctx, ListUsersQuery{Page: 1, Limit: 100})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if page.Page != 1 {
		t.Errorf("page = %d, want 1", page.Page)
	}
	var found bool
	for _, u := range page.Items {
		if u.ID == created.ID {
			found = true
		}
	}
	if !found {
		t.Errorf("created user %d missing from the page", created.ID)
	}

	deleted, err := c.Users.Remove(ctx, created.ID)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if deleted != created.ID {
		t.Errorf("remove returned %d, want %d", deleted, created.ID)
	}
}

func TestListPaginationMetadata(t *testing.T) {
	page, err := newTestClient().Users.List(context.Background(), ListUsersQuery{Page: 1, Limit: 2})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(page.Items) > 2 {
		t.Errorf("limit was 2 but got %d items", len(page.Items))
	}
	if page.Limit != 2 || page.Pages < 1 {
		t.Errorf("unexpected pagination metadata: %+v", page)
	}
}

// ---------------------------------------------------------------- error shapes

func TestNotFoundCarriesStatusAndSlug(t *testing.T) {
	_, err := newTestClient().Users.Get(context.Background(), 999999)
	var xoreviaErr *Error
	if !errors.As(err, &xoreviaErr) {
		t.Fatalf("expected *Error, got %T (%v)", err, err)
	}
	if xoreviaErr.Status != 404 {
		t.Errorf("status = %d, want 404", xoreviaErr.Status)
	}
	if xoreviaErr.Code != "not_found" {
		t.Errorf("code = %q, want not_found", xoreviaErr.Code)
	}
	if xoreviaErr.Message == "" {
		t.Error("the server message must survive")
	}
	if !IsNotFound(err) {
		t.Error("IsNotFound should report true")
	}
}

func TestValidationIs400(t *testing.T) {
	_, err := newTestClient().Users.Create(context.Background(),
		CreateUser{Name: "", Email: "not-an-email"})
	var xoreviaErr *Error
	if !errors.As(err, &xoreviaErr) || xoreviaErr.Status != 400 {
		t.Fatalf("validation should be 400, got %v", err)
	}
}

func TestDuplicateEmailIs409(t *testing.T) {
	ctx := context.Background()
	c := newTestClient()
	email := uniqueEmail()
	if _, err := c.Users.Create(ctx, CreateUser{Name: "First", Email: email}); err != nil {
		t.Fatalf("first create: %v", err)
	}
	_, err := c.Users.Create(ctx, CreateUser{Name: "Second", Email: email})
	var xoreviaErr *Error
	if !errors.As(err, &xoreviaErr) || xoreviaErr.Status != 409 {
		t.Fatalf("duplicate email should be 409, got %v", err)
	}
	if !IsConflict(err) {
		t.Error("IsConflict should report true")
	}
}

func TestWrongMethodIs405(t *testing.T) {
	_, err := newTestClient().Raw(context.Background(), "PUT", "/api/users", map[string]any{}, nil)
	var xoreviaErr *Error
	if !errors.As(err, &xoreviaErr) || xoreviaErr.Status != 405 {
		t.Fatalf("wrong method should be 405, got %v", err)
	}
}

// ---------------------------------------------------------------- transport policy

func TestForeignOriginIsRefused(t *testing.T) {
	// baseURL is operator config; a path may be built from user input. Letting a path escape the
	// configured origin would be a request-forgery vector.
	_, err := newTestClient().Raw(context.Background(), "GET",
		"http://169.254.169.254/latest/meta-data/", nil, nil)
	var connErr *ConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *ConnectionError, got %T (%v)", err, err)
	}
	if !strings.Contains(connErr.Error(), "refusing absolute URL") {
		t.Errorf("unexpected message: %v", connErr)
	}
}

func TestSameOriginAbsoluteURLIsAllowed(t *testing.T) {
	c := newTestClient()
	if _, err := c.Raw(context.Background(), "GET", baseURL+"/api/health", nil, nil); err != nil {
		t.Fatalf("same-origin absolute URL should work: %v", err)
	}
}

func TestNonHTTPSchemeIsRefused(t *testing.T) {
	c := NewClient("file:///etc/passwd")
	_, err := c.Raw(context.Background(), "GET", "/api/health", nil, nil)
	var connErr *ConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *ConnectionError, got %T (%v)", err, err)
	}
	if !strings.Contains(connErr.Error(), "only http/https") {
		t.Errorf("unexpected message: %v", connErr)
	}
}

func TestClientStringRedactsCredentials(t *testing.T) {
	c := NewClient("http://user:top-secret@127.0.0.1:8080").
		WithHeader("Authorization", "Bearer top-secret-token").
		WithHeader("X-Trace", "visible")
	printed := fmt.Sprintf("%+v", c)
	for _, secret := range []string{"top-secret-token", "top-secret"} {
		if strings.Contains(printed, secret) {
			t.Errorf("client dump leaked %q: %s", secret, printed)
		}
	}
	if !strings.Contains(printed, "visible") || !strings.Contains(printed, "<redacted>") {
		t.Errorf("expected redacted dump with harmless headers intact: %s", printed)
	}
}

func TestNonPositiveTimeoutIsClamped(t *testing.T) {
	c := NewClient("http://127.0.0.1:1").WithTimeout(0)
	if c.HTTP.Timeout <= 0 {
		t.Fatal("WithTimeout(0) must not mean an unbounded request")
	}
	c.WithTimeout(-time.Second)
	if c.HTTP.Timeout <= 0 {
		t.Fatal("negative timeout must be clamped too")
	}
}

func TestUnreachableServerIsConnectionError(t *testing.T) {
	c := NewClient("http://127.0.0.1:1").WithTimeout(1500 * time.Millisecond)
	_, err := c.System.Health(context.Background())
	var connErr *ConnectionError
	if !errors.As(err, &connErr) {
		t.Fatalf("expected *ConnectionError, got %T (%v)", err, err)
	}
	var xoreviaErr *Error
	if errors.As(err, &xoreviaErr) {
		t.Error("a connection failure must not be an HTTP *Error")
	}
}
