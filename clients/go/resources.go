package xorevia

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
)

// HealthStatus is the liveness/readiness payload (GET /api/health, GET /api/ready).
type HealthStatus struct {
	Status            string `json:"status"`
	Probe             string `json:"probe"`
	UptimeMS          int64  `json:"uptime_ms"`
	ActiveConnections int64  `json:"active_connections"`
	InFlight          int64  `json:"in_flight"`
	Served            int64  `json:"served"`
}

// ExtensionInfo is one capability package and whether it is wired into the facade (/api/info).
type ExtensionInfo struct {
	Crate      string `json:"crate"`
	Capability string `json:"capability"`
	Wired      bool   `json:"wired"`
	Reason     string `json:"reason"`
}

// Framework describes the server build (/api/info).
type Framework struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// InfoResponse is the framework self-description (GET /api/info).
type InfoResponse struct {
	Service    string          `json:"service"`
	Framework  Framework       `json:"framework"`
	Features   []string        `json:"features"`
	Extensions []ExtensionInfo `json:"extensions"`
	UptimeMS   int64           `json:"uptime_ms"`
	Users      int64           `json:"users"`
	Endpoints  []string        `json:"endpoints"`
	Raw        map[string]any  `json:"-"`
}

// RouteInfo is one entry of GET /api/routes.
type RouteInfo struct {
	Pattern string   `json:"pattern"`
	Methods []string `json:"methods"`
}

// RoutesResponse is GET /api/routes.
type RoutesResponse struct {
	Count  int         `json:"count"`
	Routes []RouteInfo `json:"routes"`
}

// Page is a paginated business payload: the "data" half of a list response.
type Page[T any] struct {
	Items []T `json:"items"`
	Page  int `json:"page"`
	Limit int `json:"limit"`
	Total int `json:"total"`
	Pages int `json:"pages"`
}

// User is the demo User resource.
type User struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	Role        string `json:"role"`
	CreatedAtMS int64  `json:"created_at_ms"`
}

// CreateUser is the POST /api/user body.
type CreateUser struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role,omitempty"`
}

// UpdateUser has PATCH semantics: only non-nil fields change.
type UpdateUser struct {
	Name  *string `json:"name,omitempty"`
	Email *string `json:"email,omitempty"`
	Role  *string `json:"role,omitempty"`
}

// ListUsersQuery is the GET /api/users query.
type ListUsersQuery struct {
	Page    int
	Limit   int
	Keyword string
}

// SystemResource wraps the built-in probing endpoints (no {ok,data} envelope).
type SystemResource struct{ c *Client }

// Health calls GET /api/health.
func (r *SystemResource) Health(ctx context.Context) (*HealthStatus, error) {
	v, err := r.c.Raw(ctx, "GET", "/api/health", nil, nil)
	if err != nil {
		return nil, err
	}
	return into[HealthStatus](v)
}

// Ready calls GET /api/ready; it returns an *Error with Status 503 while the server drains.
func (r *SystemResource) Ready(ctx context.Context) (*HealthStatus, error) {
	v, err := r.c.Raw(ctx, "GET", "/api/ready", nil, nil)
	if err != nil {
		return nil, err
	}
	return into[HealthStatus](v)
}

// Info calls GET /api/info.
func (r *SystemResource) Info(ctx context.Context) (*InfoResponse, error) {
	v, err := r.c.Raw(ctx, "GET", "/api/info", nil, nil)
	if err != nil {
		return nil, err
	}
	return into[InfoResponse](v)
}

// Metrics calls GET /api/_metrics; pass prometheus=true for the text exposition.
func (r *SystemResource) Metrics(ctx context.Context, prometheus bool) (any, error) {
	var q url.Values
	if prometheus {
		q = url.Values{"format": {"prometheus"}}
	}
	return r.c.Raw(ctx, "GET", "/api/_metrics", nil, q)
}

// Routes calls GET /api/routes.
func (r *SystemResource) Routes(ctx context.Context) (*RoutesResponse, error) {
	v, err := r.c.Raw(ctx, "GET", "/api/routes", nil, nil)
	if err != nil {
		return nil, err
	}
	return into[RoutesResponse](v)
}

// UsersResource wraps the demo User resource — the template for your own resources.
type UsersResource struct{ c *Client }

// List calls GET /api/users.
func (r *UsersResource) List(ctx context.Context, q ListUsersQuery) (*Page[User], error) {
	values := url.Values{}
	if q.Page > 0 {
		values.Set("page", strconv.Itoa(q.Page))
	}
	if q.Limit > 0 {
		values.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Keyword != "" {
		values.Set("keyword", q.Keyword)
	}
	v, err := r.c.Envelope(ctx, "GET", "/api/users", nil, values)
	if err != nil {
		return nil, err
	}
	return into[Page[User]](v)
}

// Get calls GET /api/user/{id}.
func (r *UsersResource) Get(ctx context.Context, id int64) (*User, error) {
	v, err := r.c.Envelope(ctx, "GET", "/api/user/"+strconv.FormatInt(id, 10), nil, nil)
	if err != nil {
		return nil, err
	}
	return into[User](v)
}

// Create calls POST /api/user (409 on duplicate email).
func (r *UsersResource) Create(ctx context.Context, in CreateUser) (*User, error) {
	v, err := r.c.Envelope(ctx, "POST", "/api/user", in, nil)
	if err != nil {
		return nil, err
	}
	return into[User](v)
}

// Update calls PUT /api/user/{id} (PATCH semantics).
func (r *UsersResource) Update(ctx context.Context, id int64, patch UpdateUser) (*User, error) {
	v, err := r.c.Envelope(ctx, "PUT", "/api/user/"+strconv.FormatInt(id, 10), patch, nil)
	if err != nil {
		return nil, err
	}
	return into[User](v)
}

// Remove calls DELETE /api/user/{id} and returns the deleted id.
func (r *UsersResource) Remove(ctx context.Context, id int64) (int64, error) {
	v, err := r.c.Envelope(ctx, "DELETE", "/api/user/"+strconv.FormatInt(id, 10), nil, nil)
	if err != nil {
		return 0, err
	}
	switch n := v.(type) {
	case float64:
		return int64(n), nil
	default:
		return 0, nil
	}
}

// into re-decodes a generic decoded value into a typed struct. Going through JSON once more keeps a
// single decoding path (no hand-written field mapping to drift out of sync with the struct tags).
func into[T any](v any) (*T, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, &ConnectionError{Err: err}
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, &ConnectionError{Err: err}
	}
	return &out, nil
}
