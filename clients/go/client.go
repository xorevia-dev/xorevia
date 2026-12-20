// Package xorevia is the official Go client for the Xorevia web framework.
//
// Zero third-party dependencies: only the standard library (net/http, encoding/json). The server
// contract this implements is documented in clients/CONTRACT.md.
//
// Quick start:
//
//	c := xorevia.NewClient("")                 // defaults to http://127.0.0.1:8080
//	h, err := c.System.Health(ctx)           // {"status":"ok", ...}
//	page, err := c.Users.List(ctx, xorevia.ListUsersQuery{Page: 1, Limit: 10})
//	user, err := c.Users.Create(ctx, xorevia.CreateUser{Name: "Ada", Email: "ada@example.com"})
package xorevia

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DefaultBaseURL matches xorevia_app_shared::LISTEN_ADDR.
const DefaultBaseURL = "http://127.0.0.1:8080"

// Version is the SDK version.
const Version = "0.0.1-alpha.3"

// maxResponseBytes matches the C++ SDK's read cap: a hostile endpoint cannot
// stream unlimited bytes into the caller within the request timeout window.
const maxResponseBytes = 64 << 20

// Error is a non-2xx response from the server.
//
// It carries the HTTP status, the server's error slug (bad_request, not_found, ...), the message it
// sent, and the headers (so callers can read Retry-After off a 429).
type Error struct {
	Status  int
	Code    string
	Message string
	Header  http.Header
	Body    any
}

func (e *Error) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("xorevia: %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("xorevia: HTTP %d", e.Status)
}

// ConnectionError means the request never completed: transport failure, rejected scheme, or timeout.
type ConnectionError struct {
	Err error
}

func (e *ConnectionError) Error() string { return "xorevia: " + e.Err.Error() }
func (e *ConnectionError) Unwrap() error { return e.Err }

// Client talks to one Xorevia server.
//
// Two layers:
//   - Raw returns the body as-is (probe endpoints have no envelope).
//   - Envelope unwraps {"ok":true,"data":...} and returns an *Error on {"error":...}.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Header  http.Header

	System *SystemResource
	Users  *UsersResource
}

// NewClient builds a client. An empty baseURL means DefaultBaseURL.
func NewClient(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	c := &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP: &http.Client{
			Timeout: 30 * time.Second,
			// Never follow redirects: a 3xx must surface as an error rather than silently moving
			// the request to a host the caller did not configure. The Node and Python SDKs enforce
			// the same rule; see clients/CONTRACT.md.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Header: http.Header{},
	}
	c.Header.Set("Accept", "application/json")
	c.System = &SystemResource{c}
	c.Users = &UsersResource{c}
	return c
}

// String keeps configured credentials out of `%v` / `%+v` logs: Header is exported so callers
// can mutate it, but a client object itself must never print an Authorization token.
func (c *Client) String() string {
	if c == nil {
		return "<nil>"
	}
	headers := make(http.Header, len(c.Header))
	for name, values := range c.Header {
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") ||
			strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "X-Api-Key") {
			headers.Set(name, "<redacted>")
			continue
		}
		headers[name] = append([]string(nil), values...)
	}
	return fmt.Sprintf("xorevia.Client{BaseURL:%q, Header:%v}", redactURL(c.BaseURL), headers)
}

// WithTimeout replaces the underlying http.Client timeout. A non-positive duration would mean
// "no timeout at all" in net/http — never let a misconfigured or attacker-influenced value do that.
func (c *Client) WithTimeout(d time.Duration) *Client {
	if d <= 0 {
		d = time.Millisecond
	}
	c.HTTP.Timeout = d
	return c
}

// WithHeader adds a header sent on every request (e.g. an auth token).
func (c *Client) WithHeader(key, value string) *Client {
	c.Header.Set(key, value)
	return c
}

// Raw performs a request and returns the decoded body without unwrapping any envelope.
func (c *Client) Raw(ctx context.Context, method, path string, body any, query url.Values) (any, error) {
	u, err := c.buildURL(ctx, path, query)
	if err != nil {
		return nil, err
	}

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("xorevia: encode body: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, u, reader)
	if err != nil {
		return nil, &ConnectionError{Err: err}
	}
	for k, vs := range c.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, &ConnectionError{Err: err}
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, &ConnectionError{Err: err}
	}
	if len(data) > maxResponseBytes {
		return nil, &ConnectionError{Err: fmt.Errorf("response exceeds %d bytes", maxResponseBytes)}
	}

	decoded := decode(data)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, toError(resp, decoded)
	}
	return decoded, nil
}

// Envelope performs a request and unwraps {"ok":true,"data":...}.
func (c *Client) Envelope(ctx context.Context, method, path string, body any, query url.Values) (any, error) {
	v, err := c.Raw(ctx, method, path, body, query)
	if err != nil {
		return nil, err
	}
	if m, ok := v.(map[string]any); ok {
		if okFlag, has := m["ok"]; has {
			if b, _ := okFlag.(bool); !b {
				msg, _ := m["error"].(string)
				return nil, &Error{Status: 200, Code: "business_error", Message: msg, Body: v}
			}
			return m["data"], nil
		}
	}
	return v, nil
}

// buildURL enforces the shared transport policy: http/https only, and an absolute path must match
// the configured origin (baseURL is operator config while a path may be built from user input).
func (c *Client) buildURL(_ context.Context, path string, query url.Values) (string, error) {
	raw := path
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = c.BaseURL + path
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", &ConnectionError{Err: fmt.Errorf("invalid URL %q: %w", redactURL(raw), err)}
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", &ConnectionError{
			Err: fmt.Errorf("refusing scheme %q: only http/https are allowed", parsed.Scheme),
		}
	}
	base, err := url.Parse(c.BaseURL)
	if err != nil {
		return "", &ConnectionError{Err: fmt.Errorf("invalid base URL %q: %w", redactURL(c.BaseURL), err)}
	}
	if parsed.Scheme != base.Scheme || parsed.Host != base.Host {
		return "", &ConnectionError{
			Err: fmt.Errorf(
				"refusing absolute URL for %s://%s: client is bound to %s://%s",
				parsed.Scheme, parsed.Host, base.Scheme, base.Host),
		}
	}
	if query != nil {
		parsed.RawQuery = mergeQuery(parsed.RawQuery, query)
	}
	return parsed.String(), nil
}

// redactURL removes userinfo before an address is included in an error.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid URL>"
	}
	if u.User != nil {
		u.User = url.User("***")
		// String 会把占位符编码成 %2A%2A%2A；只还原 userinfo 结尾的这一段，
		// 不处理路径/查询中可能出现的相同转义。
		return strings.Replace(u.Redacted(), "%2A%2A%2A@", "***@", 1)
	}
	return u.Redacted()
}

func mergeQuery(existing string, extra url.Values) string {
	if existing == "" {
		return extra.Encode()
	}
	merged, err := url.ParseQuery(existing)
	if err != nil {
		return existing + "&" + extra.Encode()
	}
	for k, vs := range extra {
		for _, v := range vs {
			merged.Add(k, v)
		}
	}
	return merged.Encode()
}

func decode(data []byte) any {
	if len(data) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return string(data) // non-JSON body (e.g. the Prometheus text form)
	}
	return v
}

func toError(resp *http.Response, body any) *Error {
	e := &Error{Status: resp.StatusCode, Header: resp.Header, Body: body}
	if m, ok := body.(map[string]any); ok {
		if s, ok := m["error"].(string); ok {
			e.Code = s
		}
		if s, ok := m["message"].(string); ok {
			e.Message = s
		}
	}
	return e
}

// IsNotFound reports whether err is an *Error with status 404.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// IsConflict reports whether err is an *Error with status 409.
func IsConflict(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusConflict
}
