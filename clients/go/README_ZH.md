<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

[English](README.md) | 简体中文

# xorevia-client (Go)

**Xorevia** Web 框架的官方 Go 客户端。

**零第三方依赖** —— 只用标准库（`net/http`、`encoding/json`）。Go 1.21+。

```bash
go get xorevia.net/clients/go
```

模块路径为 `xorevia.net/clients/go`。

## 用法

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

	// 演示用的 User 资源（真实资源照此仿写）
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

## 错误

非 2xx 响应返回 `*xorevia.Error`，携带状态码、服务端的错误 slug、消息与响应头：

```go
_, err := c.Users.Get(ctx, 999999)
var xoreviaErr *xorevia.Error
if errors.As(err, &xoreviaErr) {
	fmt.Println(xoreviaErr.Status, xoreviaErr.Code, xoreviaErr.Message) // 404 not_found 用户 999999 不存在
}
if xorevia.IsNotFound(err) { /* ... */ }
if xorevia.IsConflict(err) { /* ... */ }
```

`*xorevia.ConnectionError` 表示请求根本没完成（传输失败、scheme 被拒、超时）——刻意与 HTTP 错误区分。

## 两种信封

业务端点应答 `{"ok": true, "data": ...}`；错误应答 `{"error": "...", "message": "...", "status": 400}`。`Envelope()` 解开前者，对后者返回 `*xorevia.Error`；`Raw()` 原样返回响应体（用于没有信封的探活端点）。完整抓取的契约见 [`../CONTRACT.md`](../CONTRACT.md)。

## 传输策略

与其它 SDK 一致：

- 只允许 `http`/`https` scheme；
- **绝不跟随重定向** —— `CheckRedirect` 返回 `http.ErrUseLastResponse`，3xx 直接交给调用方，而不是追到别的主机；
- **绝对路径必须匹配已配置的 origin**，这样用户派生出的路径不会变成发往其它主机的请求。

## 测试

与 Node/Python 套件不同，Go 套件**不会拉起服务端** —— 测试二进制里没有任何进程执行代码。自行启动服务端并让套件指向它：

```bash
# 终端 1，在工作区根
./target/debug/xorevia --config config.toml

# 终端 2
XOREVIA_TEST_URL=http://127.0.0.1:8080 go test ./...
```

不设 `XOREVIA_TEST_URL` 时套件会跳过，因此 `go test ./...` 不会因为缺少服务端而失败。

## 许可证

MIT
