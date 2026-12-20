// Minimal HTTP/1.1 client transport for the Xorevia C++ SDK.
//
// Hand-written because the SDK is **zero third-party dependencies** - no libcurl, no Boost.Asio. The
// framework itself takes the same stance (its HTTP kernel is self-built), so a self-built client is
// consistent rather than a compromise.
//
// Scope: a single request/response exchange over a fresh TCP connection, which is all a synchronous
// SDK needs. Deliberately NOT implemented: keep-alive pooling, chunked transfer decoding, TLS. The
// first two are performance features, not correctness ones for this client; TLS is called out as a
// registered gap in the README because it needs a crypto backend.
//
// Socket layer: Winsock on Windows, BSD sockets elsewhere. The `#ifdef` is the only platform split.
#pragma once

#include <chrono>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace xorevia {

/// The result of one HTTP exchange.
struct HttpResponse {
    int status = 0;                  ///< HTTP status code (0 when the request never completed).
    std::string body;                ///< Response body (Content-Length delimited).
    std::string raw_headers;         ///< Header block as received (for Retry-After etc.).
    std::string error;               ///< Non-empty when the exchange failed at the transport level.
};

/// Options for one request.
struct HttpRequest {
    std::string method = "GET";
    std::string url;                              ///< Absolute http:// URL.
    std::string body;                             ///< Request body (empty for GET/DELETE).
    std::string content_type;                     ///< Content-Type when a body is present.
    std::vector<std::pair<std::string, std::string>> headers;
    int timeout_ms = 30'000;
};

namespace detail {

/// One-time process-wide socket init (Winsock needs WSAStartup).
inline bool ensure_net_init() {
#ifdef _WIN32
    static const bool ok = [] {
        WSADATA data;
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    return ok;
#else
    return true;
#endif
}

inline void close_socket(int fd) {
#ifdef _WIN32
    closesocket(static_cast<SOCKET>(fd));
#else
    ::close(fd);
#endif
}

inline bool set_socket_timeouts(int fd, int timeout_ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(timeout_ms > 0 ? timeout_ms : 1);
    return setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_RCVTIMEO,
                      reinterpret_cast<const char*>(&tv), sizeof(tv)) == 0
        && setsockopt(static_cast<SOCKET>(fd), SOL_SOCKET, SO_SNDTIMEO,
                      reinterpret_cast<const char*>(&tv), sizeof(tv)) == 0;
#else
    // POSIX 上 tv_sec=tv_usec=0 表示"无限等待"而非"立即超时"，因此和 Windows
    // 分支一样把 0 夹到 1ms；否则调用方 expired() 与 setsockopt 之间的极小
    // 竞态会让 deadline 失效，recv 可被对端无限挂住。
    const int ms = timeout_ms > 0 ? timeout_ms : 1;
    timeval tv{};
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0
        && setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
#endif
}

/// True when `s` contains a C0 control byte or DEL.
///
/// These bytes have no business in a request line or a header: CR/LF written straight onto the
/// wire would upgrade request input into HTTP request splitting (smuggled headers or a second
/// request). The Node/Python/Go SDKs get the same rejection from their URL/HTTP layers, which
/// refuse control characters; this hand-written transport must enforce it itself.
inline bool contains_ctl(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

/// Split an http(s) URL into scheme, host, port and path.
///
/// Hand-written rather than regex-based (std::regex is both heavy and easy to get wrong for URLs).
struct ParsedUrl {
    std::string scheme;
    std::string host;
    std::string port;
    std::string path;  ///< Path plus query, always starting with '/'.
    bool valid = false;
    std::string error;
};

/// 删除 authority 中的 userinfo，避免连接异常回显密码/token。
inline std::string redact_url(const std::string& url) {
    const std::string sep = "://";
    auto scheme_end = url.find(sep);
    if (scheme_end == std::string::npos) return "<invalid URL>";
    auto rest = scheme_end + sep.size();
    auto path_start = url.find('/', rest);
    auto authority_end = path_start == std::string::npos ? url.size() : path_start;
    auto at = url.rfind('@', authority_end);
    if (at == std::string::npos || at < rest) return url;
    return url.substr(0, rest) + "***@" + url.substr(at + 1);
}

inline ParsedUrl parse_url(const std::string& url) {
    ParsedUrl out;
    if (contains_ctl(url)) {
        out.error = "control character in URL (request-line/header injection)";
        return out;
    }
    const std::string sep = "://";
    auto scheme_end = url.find(sep);
    if (scheme_end == std::string::npos) {
        out.error = "missing scheme (expected http:// or https://)";
        return out;
    }
    out.scheme = url.substr(0, scheme_end);
    if (out.scheme != "http" && out.scheme != "https") {
        out.error = "refusing scheme '" + out.scheme + "': only http/https are allowed";
        return out;
    }

    std::string rest = url.substr(scheme_end + sep.size());
    auto path_start = rest.find('/');
    std::string authority = path_start == std::string::npos ? rest : rest.substr(0, path_start);
    out.path = path_start == std::string::npos ? "/" : rest.substr(path_start);
    if (out.path.empty()) out.path = "/";

    if (authority.empty()) {
        out.error = "missing host";
        return out;
    }
    // IPv6 literal: [::1]:8080 - the colons inside brackets are not port separators.
    if (authority.front() == '[') {
        auto close = authority.find(']');
        if (close == std::string::npos) {
            out.error = "unterminated IPv6 literal";
            return out;
        }
        out.host = authority.substr(0, close + 1);
        std::string tail = authority.substr(close + 1);
        if (!tail.empty()) {
            if (tail.front() != ':') {
                out.error = "unexpected text after the IPv6 literal";
                return out;
            }
            out.port = tail.substr(1);
        }
    } else {
        auto colon = authority.rfind(':');
        if (colon == std::string::npos) {
            out.host = authority;
        } else {
            out.host = authority.substr(0, colon);
            out.port = authority.substr(colon + 1);
        }
    }
    if (out.host.empty()) {
        out.error = "missing host";
        return out;
    }
    if (out.port.empty()) out.port = out.scheme == "https" ? "443" : "80";
    out.valid = true;
    return out;
}

/// Send one request and read the response. Blocking; the caller sets the timeout in `req`.
inline HttpResponse exchange(const HttpRequest& req) {
    HttpResponse res;
    if (!ensure_net_init()) {
        res.error = "socket library initialization failed";
        return res;
    }
    ParsedUrl url = parse_url(req.url);
    if (!url.valid) {
        res.error = url.error;
        return res;
    }
    // Method and headers land on the wire verbatim, so they carry the same request-splitting
    // surface as the URL (parse_url already rejected control characters there).
    if (contains_ctl(req.method)) {
        res.error = "control character in HTTP method";
        return res;
    }
    for (const auto& h : req.headers) {
        if (contains_ctl(h.first) || contains_ctl(h.second)) {
            res.error = "control character in header '" + h.first + "' (header injection)";
            return res;
        }
    }
    // content_type 同样原样拼进请求头行（见下方 Content-Type 构造），不能漏检。
    if (contains_ctl(req.content_type)) {
        res.error = "control character in content type (header injection)";
        return res;
    }
    if (url.scheme == "https") {
        // No TLS backend is linked in (zero-dependency rule). Fail loudly instead of silently
        // sending plaintext to a TLS port, which would look like a server error.
        res.error = "https is not supported by this build (no TLS backend linked); use http:// or a proxy";
        return res;
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(req.timeout_ms);
    auto remaining_ms = [&deadline]() -> int {
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        return left > 0 ? static_cast<int>(left) : 0;
    };
    auto expired = [&remaining_ms]() { return remaining_ms() == 0; };

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* resolved = nullptr;
    if (getaddrinfo(url.host.c_str(), url.port.c_str(), &hints, &resolved) != 0 || resolved == nullptr) {
        res.error = "cannot resolve host";
        return res;
    }

    int fd = -1;
    for (addrinfo* ai = resolved; ai != nullptr; ai = ai->ai_next) {
#ifdef _WIN32
        SOCKET s = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        fd = static_cast<int>(s);
#else
        fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
#endif
        if (expired()) break;
        set_socket_timeouts(fd, remaining_ms());
        if (::connect(fd, ai->ai_addr, static_cast<int>(ai->ai_addrlen)) == 0) break;
        close_socket(fd);
        fd = -1;
    }
    freeaddrinfo(resolved);
    if (fd < 0) {
        res.error = "connection failed";
        return res;
    }

    // ---- request ----
    std::string out;
    out += req.method + " " + url.path + " HTTP/1.1\r\n";
    out += "Host: " + url.host + (url.port == "80" ? "" : ":" + url.port) + "\r\n";
    out += "Accept: application/json\r\n";
    out += "Connection: close\r\n";  // one exchange per connection
    if (!req.body.empty()) {
        out += "Content-Type: " + (req.content_type.empty() ? "application/json" : req.content_type) + "\r\n";
        out += "Content-Length: " + std::to_string(req.body.size()) + "\r\n";
    }
    for (const auto& h : req.headers) {
        out += h.first + ": " + h.second + "\r\n";
    }
    out += "\r\n";
    out += req.body;

    std::size_t sent = 0;
    while (sent < out.size()) {
        if (expired()) {
            close_socket(fd);
            res.error = "request deadline exceeded";
            return res;
        }
        set_socket_timeouts(fd, remaining_ms());
        int n = ::send(fd, out.data() + sent, static_cast<int>(out.size() - sent), 0);
        if (n <= 0) {
            close_socket(fd);
            res.error = "send failed";
            return res;
        }
        sent += static_cast<std::size_t>(n);
    }

    // ---- response ----
    // The whole exchange is accumulated in memory; without a cap, a hostile or broken server
    // (or a man on the wire) can feed bytes until the client OOMs. Fail loudly at a generous
    // limit instead - this SDK is for JSON APIs, not bulk downloads.
    constexpr std::size_t kMaxResponseBytes = 64u * 1024u * 1024u;
    constexpr std::size_t kMaxHeaderBytes = 64u * 1024u;
    std::string incoming;
    char buf[8192];
    while (true) {
        if (expired()) {
            close_socket(fd);
            res.error = "request deadline exceeded";
            return res;
        }
        set_socket_timeouts(fd, remaining_ms());
        int n = ::recv(fd, buf, sizeof(buf), 0);
        if (n == 0) break;
        if (n < 0) {
            close_socket(fd);
            if (incoming.empty()) {
                res.error = "receive failed (timeout or reset)";
                return res;
            }
            break;  // partial read after a header/body start: use what we have
        }
        incoming.append(buf, static_cast<std::size_t>(n));
        const auto header_end = incoming.find("\r\n\r\n");
        if (header_end != std::string::npos && header_end > kMaxHeaderBytes) {
            close_socket(fd);
            res.error = "response headers exceed 65536 bytes";
            return res;
        }
        if (header_end == std::string::npos && incoming.size() > kMaxHeaderBytes) {
            close_socket(fd);
            res.error = "response headers exceed 65536 bytes";
            return res;
        }
        if (incoming.size() > kMaxResponseBytes) {
            close_socket(fd);
            res.error = "response exceeds " + std::to_string(kMaxResponseBytes) + " bytes";
            return res;
        }
        // We asked for Connection: close, so end-of-stream terminates the body.
    }
    close_socket(fd);

    auto header_end = incoming.find("\r\n\r\n");
    if (header_end == std::string::npos) {
        res.error = "malformed response (no header terminator)";
        return res;
    }
    res.raw_headers = incoming.substr(0, header_end);
    res.body = incoming.substr(header_end + 4);

    // Status line: "HTTP/1.1 200 OK"
    auto first_space = res.raw_headers.find(' ');
    if (first_space == std::string::npos) {
        res.error = "malformed status line";
        return res;
    }
    try {
        res.status = std::stoi(res.raw_headers.substr(first_space + 1, 3));
    } catch (...) {
        res.error = "malformed status code";
        return res;
    }
    return res;
}

}  // namespace detail
}  // namespace xorevia
