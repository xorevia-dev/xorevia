<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

English | [简体中文](README_ZH.md)

# xorevia-client (Go)

Official Go client for the **Xorevia** web framework.

**Zero third-party dependencies** — standard library only (`net/http`, `encoding/json`). Go 1.21+.

```bash
go get xorevia.net/clients/go
```

The module path is `xorevia.net/clients/go`.

## Usage

```go
package main

import (
	"context"
	"fmt"
	"log"

	xorevia "xorevia.net/clients/go"
)

func main() {
	ctx := context.Background()
	c := xorevia.NewClient("") // "" -> http://127.0.0.1:8080
	// c := xorevia.NewClient("https://api.example.com").WithTimeout(5 * time.Second)

	health, err := c.System.Health(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(health.Status, health.UptimeMS)

	// the demo User resource (your template for real ones)
	page, err := c.Users.List(ctx, xorevia.ListUsersQuery{Page: 1, Limit: 20})
	if err != nil {
		log.Fatal(err)
	}
	for _, u := range page.Items {
		fmt.Println(u.ID, u.Name, u.Email)
	}

	created, err := c.Users.Create(ctx, xorevia.CreateUser{Name: "Ada", Email: "ada@example.com"})
	if err != nil {
		log.Fatal(err)
	}

	admin := "admin"
	if _, err := c.Users.Update(ctx, created.ID, xorevia.UpdateUser{Role: &admin}); err != nil {
		log.Fatal(err)
	}

	if _, err := c.Users.Remove(ctx, created.ID); err != nil {
		log.Fatal(err)
	}
}
```

## Errors

Non-2xx responses return `*xorevia.Error`, carrying the status, the server's error slug, its message and
the headers:

```go
_, err := c.Users.Get(ctx, 999999)
var xoreviaErr *xorevia.Error
if errors.As(err, &xoreviaErr) {
	fmt.Println(xoreviaErr.Status, xoreviaErr.Code, xoreviaErr.Message) // 404 not_found 用户 999999 不存在
}
if xorevia.IsNotFound(err) { /* ... */ }
if xorevia.IsConflict(err) { /* ... */ }
```

`*xorevia.ConnectionError` means the request never completed (transport failure, rejected scheme, timeout) —
deliberately distinct from an HTTP error.

## Two envelopes

Business endpoints answer `{"ok": true, "data": ...}`; errors answer
`{"error": "...", "message": "...", "status": 400}`. `Envelope()` unwraps the first and returns a
`*xorevia.Error` for the second; `Raw()` returns the body untouched (used by the probing endpoints, which
have no envelope). The full captured contract is in [`../CONTRACT.md`](../CONTRACT.md).

## Transport policy

Identical to the other SDKs:

- only `http`/`https` schemes;
- **redirects are never followed** — `CheckRedirect` returns `http.ErrUseLastResponse`, so a 3xx
  surfaces to the caller instead of being chased to another host;
- an **absolute path must match the configured origin**, so a user-derived path cannot become a
  request to another host.

## Testing

Unlike the Node/Python suites, the Go suite **does not spawn a server** — the test binary contains no
process-execution code. Start a server yourself and point the suite at it:

```bash
# terminal 1, from the workspace root
./target/debug/xorevia --config config.toml

# terminal 2
XOREVIA_TEST_URL=http://127.0.0.1:8080 go test ./...
```

Without `XOREVIA_TEST_URL` the suite skips, so `go test ./...` never fails for lack of a server.

## License

MIT
