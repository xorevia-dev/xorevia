// Xorevia client for C++17.
//
// Zero third-party dependencies: the JSON codec (json.hpp) and the HTTP/1.1 transport (http.hpp) are
// both in this package. The server contract is documented in clients/CONTRACT.md.
//
// ```cpp
// #include <xorevia/client.hpp>
//
// xorevia::Client c;                                  // defaults to http://127.0.0.1:8080
// auto health = c.system().health();               // xorevia::HealthStatus
// auto page   = c.users().list({.page = 1, .limit = 20});
// auto user   = c.users().create({"Ada", "ada@example.com"});
// ```
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "xorevia/http.hpp"
#include "xorevia/json.hpp"

namespace xorevia {

/// The SDK version.
inline constexpr const char* kVersion = "0.1.0";

/// The default server address, matching xorevia_app_shared::LISTEN_ADDR.
inline constexpr const char* kDefaultBaseUrl = "http://127.0.0.1:8080";

/// A non-2xx response. Carries the status, the server's error slug, its message and the headers.
class Error : public std::runtime_error {
public:
    Error(int status, std::string code, std::string message, std::string headers, Json body)
        : std::runtime_error("xorevia: HTTP " + std::to_string(status) +
                             (message.empty() ? "" : ": " + message)),
          status_(status),
          code_(std::move(code)),
          message_(std::move(message)),
          headers_(std::move(headers)),
          body_(std::move(body)) {}

    int status() const { return status_; }
    const std::string& code() const { return code_; }
    const std::string& message() const { return message_; }
    /// Raw header block, so callers can read Retry-After off a 429.
    const std::string& headers() const { return headers_; }
    const Json& body() const { return body_; }

private:
    int status_;
    std::string code_;
    std::string message_;
    std::string headers_;
    Json body_;
};

/// The request never completed: transport failure, rejected scheme, or timeout.
class ConnectionError : public std::runtime_error {
public:
    explicit ConnectionError(const std::string& what)
        : std::runtime_error("xorevia: " + what) {}
};

// ---------------------------------------------------------------- resource shapes

/// GET /api/health and GET /api/ready.
struct HealthStatus {
    std::string status;
    std::string probe;
    std::int64_t uptime_ms = 0;
    std::int64_t active_connections = 0;
    std::int64_t in_flight = 0;
    std::int64_t served = 0;
};

/// One capability package and whether it is wired into the facade (GET /api/info).
struct ExtensionInfo {
    std::string crate_name;
    std::string capability;
    bool wired = false;
    std::string reason;
};

/// GET /api/info.
struct InfoResponse {
    std::string service;
    std::string framework_name;
    std::string framework_version;
    std::vector<std::string> features;
    std::vector<ExtensionInfo> extensions;
    std::int64_t uptime_ms = 0;
    std::int64_t users = 0;
    std::vector<std::string> endpoints;
};

/// One entry of GET /api/routes.
struct RouteInfo {
    std::string pattern;
    std::vector<std::string> methods;
};

/// The demo User resource.
struct User {
    std::int64_t id = 0;
    std::string name;
    std::string email;
    std::string role;
    std::int64_t created_at_ms = 0;
};

/// POST /api/user body.
struct CreateUser {
    std::string name;
    std::string email;
    std::string role;  ///< empty means "omit"
};

/// PUT /api/user/{id} body - PATCH semantics: only set fields change.
struct UpdateUser {
    std::optional<std::string> name;
    std::optional<std::string> email;
    std::optional<std::string> role;
};

/// GET /api/users query.
struct ListUsersQuery {
    int page = 0;       ///< 0 means "let the server default"
    int limit = 0;
    std::string keyword;
};

/// A paginated payload.
template <typename T>
struct Page {
    std::vector<T> items;
    int page = 0;
    int limit = 0;
    int total = 0;
    int pages = 0;
};

// ---------------------------------------------------------------- client

/// Talks to one Xorevia server.
///
/// Two layers: `raw()` returns the body untouched (the probe endpoints have no envelope), and
/// `envelope()` unwraps `{"ok":true,"data":...}` while turning `{"error":...}` into an `Error`.
class Client {
public:
    explicit Client(std::string base_url = kDefaultBaseUrl, int timeout_ms = 30'000)
        : base_url_(strip_slash(std::move(base_url))), timeout_ms_(timeout_ms) {
        // Only http/https ever reach the network; validate once here so a misconfigured base URL
        // fails at construction rather than on the first call.
        detail::ParsedUrl parsed = detail::parse_url(base_url_ + "/");
        if (!parsed.valid) {
            throw ConnectionError("invalid baseUrl: " + parsed.error);
        }
        origin_scheme_ = parsed.scheme;
        origin_authority_ = parsed.host;
        if (!parsed.port.empty()) origin_authority_ += ":" + parsed.port;
    }

    const std::string& base_url() const { return base_url_; }

    /// Add a header sent on every request (e.g. an auth token).
    Client& with_header(std::string key, std::string value) {
        default_headers_.emplace_back(std::move(key), std::move(value));
        return *this;
    }

    /// A JSON body / probe endpoint, without envelope unwrapping.
    Json raw(const std::string& method, const std::string& path, const std::string& body = {},
             const std::string& query = {}) {
        std::string url = resolve(path, query);
        HttpRequest req;
        req.method = method;
        req.url = url;
        req.body = body;
        req.timeout_ms = timeout_ms_;
        req.headers = default_headers_;

        HttpResponse res = detail::exchange(req);
        if (!res.error.empty()) {
            throw ConnectionError(res.error + " (" + url + ")");
        }
        Json parsed = res.body.empty() ? Json() : Json::parse(res.body);
        if (res.status < 200 || res.status >= 300) {
            throw to_error(res, parsed);
        }
        return parsed;
    }

    /// Unwraps the business envelope `{"ok":true,"data":...}`.
    Json envelope(const std::string& method, const std::string& path, const std::string& body = {},
                  const std::string& query = {}) {
        Json value = raw(method, path, body, query);
        if (value.is_object() && value.has("ok")) {
            if (!value["ok"].as_bool()) {
                const Json& err = value["error"];
                throw Error(200, "business_error", err.is_string() ? err.as_string() : "request failed",
                            {}, value);
            }
            return value["data"];
        }
        return value;
    }

    // ---- resources ----

    /// GET /api/health.
    HealthStatus health() {
        Json v = raw("GET", "/api/health");
        HealthStatus h;
        h.status = v["status"].as_string_or();
        h.probe = v["probe"].as_string_or();
        h.uptime_ms = v["uptime_ms"].as_int64_or();
        h.active_connections = v["active_connections"].as_int64_or();
        h.in_flight = v["in_flight"].as_int64_or();
        h.served = v["served"].as_int64_or();
        return h;
    }

    /// GET /api/ready - throws `Error` with status 503 while the server drains.
    HealthStatus ready() {
        Json v = raw("GET", "/api/ready");
        HealthStatus h;
        h.status = v["status"].as_string_or();
        h.probe = v["probe"].as_string_or();
        h.uptime_ms = v["uptime_ms"].as_int64_or();
        return h;
    }

    /// GET /api/info.
    InfoResponse info() {
        Json v = raw("GET", "/api/info");
        InfoResponse out;
        out.service = v["service"].as_string_or();
        const Json& fw = v["framework"];
        out.framework_name = fw["name"].as_string_or();
        out.framework_version = fw["version"].as_string_or();
        out.uptime_ms = v["uptime_ms"].as_int64_or();
        out.users = v["users"].as_int64_or();
        if (v["features"].is_array()) {
            for (const Json& f : v["features"].items()) {
                if (f.is_string()) out.features.push_back(f.as_string());
            }
        }
        if (v["extensions"].is_array()) {
            for (const Json& e : v["extensions"].items()) {
                ExtensionInfo ext;
                ext.crate_name = e["crate"].as_string_or();
                ext.capability = e["capability"].as_string_or();
                ext.wired = e["wired"].is_bool() && e["wired"].as_bool();
                ext.reason = e["reason"].as_string_or();
                out.extensions.push_back(std::move(ext));
            }
        }
        if (v["endpoints"].is_array()) {
            for (const Json& e : v["endpoints"].items()) {
                if (e.is_string()) out.endpoints.push_back(e.as_string());
            }
        }
        return out;
    }

    /// GET /api/_metrics - the JSON snapshot, or the Prometheus text when `prometheus` is true.
    std::string metrics_text() {
        // The text form is not JSON, so it bypasses `raw()`'s JSON parse.
        HttpRequest req;
        req.method = "GET";
        req.url = resolve("/api/_metrics", "format=prometheus");
        req.timeout_ms = timeout_ms_;
        req.headers = default_headers_;
        HttpResponse res = detail::exchange(req);
        if (!res.error.empty()) throw ConnectionError(res.error);
        if (res.status < 200 || res.status >= 300) throw to_error(res, Json());
        return res.body;
    }

    /// GET /api/_metrics as JSON.
    Json metrics() { return raw("GET", "/api/_metrics"); }

    /// GET /api/routes.
    std::vector<RouteInfo> routes() {
        Json v = raw("GET", "/api/routes");
        std::vector<RouteInfo> out;
        const Json& list = v["routes"];
        if (list.is_array()) {
            for (const Json& r : list.items()) {
                RouteInfo info;
                info.pattern = r["pattern"].as_string_or();
                if (r["methods"].is_array()) {
                    for (const Json& m : r["methods"].items()) {
                        if (m.is_string()) info.methods.push_back(m.as_string());
                    }
                }
                out.push_back(std::move(info));
            }
        }
        return out;
    }

    // ---- users CRUD ----

    Page<User> list_users(const ListUsersQuery& q = {}) {
        std::string query;
        if (q.page > 0) query += "page=" + std::to_string(q.page) + "&";
        if (q.limit > 0) query += "limit=" + std::to_string(q.limit) + "&";
        if (!q.keyword.empty()) query += "keyword=" + url_encode(q.keyword) + "&";
        Json data = envelope("GET", "/api/users", {}, query);

        Page<User> page;
        page.page = static_cast<int>(data["page"].as_int64_or());
        page.limit = static_cast<int>(data["limit"].as_int64_or());
        page.total = static_cast<int>(data["total"].as_int64_or());
        page.pages = static_cast<int>(data["pages"].as_int64_or());
        if (data["items"].is_array()) {
            for (const Json& u : data["items"].items()) {
                page.items.push_back(parse_user(u));
            }
        }
        return page;
    }

    User get_user(std::int64_t id) {
        return parse_user(envelope("GET", "/api/user/" + std::to_string(id)));
    }

    User create_user(const CreateUser& in) {
        Json body = Json::object();
        body.set("name", Json(in.name));
        body.set("email", Json(in.email));
        if (!in.role.empty()) body.set("role", Json(in.role));
        return parse_user(envelope("POST", "/api/user", body.dump()));
    }

    User update_user(std::int64_t id, const UpdateUser& patch) {
        Json body = Json::object();
        if (patch.name) body.set("name", Json(*patch.name));
        if (patch.email) body.set("email", Json(*patch.email));
        if (patch.role) body.set("role", Json(*patch.role));
        return parse_user(envelope("PUT", "/api/user/" + std::to_string(id), body.dump()));
    }

    /// DELETE /api/user/{id} - returns the deleted id.
    std::int64_t remove_user(std::int64_t id) {
        return envelope("DELETE", "/api/user/" + std::to_string(id)).as_int64();
    }

private:
    std::string base_url_;
    int timeout_ms_;
    std::string origin_scheme_;
    std::string origin_authority_;
    std::vector<std::pair<std::string, std::string>> default_headers_;

    static std::string strip_slash(std::string s) {
        while (!s.empty() && s.back() == '/') s.pop_back();
        return s;
    }

    /// Enforce the shared transport policy: http/https only, and an absolute path must match the
    /// configured origin (baseUrl is operator config while a path may be built from user input).
    std::string resolve(const std::string& path, const std::string& query) const {
        std::string url;
        const bool absolute = path.rfind("http://", 0) == 0 || path.rfind("https://", 0) == 0;
        if (absolute) {
            detail::ParsedUrl parsed = detail::parse_url(path);
            if (!parsed.valid) throw ConnectionError("invalid URL: " + parsed.error);
            std::string authority = parsed.host;
            if (parsed.port != "80" && parsed.port != "443") authority += ":" + parsed.port;
            if (parsed.scheme != origin_scheme_ || authority != origin_authority_) {
                throw ConnectionError("refusing absolute URL for " + parsed.scheme + "://" + authority +
                                      ": client is bound to " + origin_scheme_ + "://" + origin_authority_);
            }
            url = path;
        } else {
            url = base_url_ + path;
        }
        if (!query.empty()) {
            url += (url.find('?') == std::string::npos ? "?" : "&") + query;
        }
        return url;
    }

    static Error to_error(const HttpResponse& res, const Json& body) {
        std::string code;
        std::string message;
        if (body.is_object()) {
            if (body["error"].is_string()) code = body["error"].as_string();
            if (body["message"].is_string()) message = body["message"].as_string();
        }
        return Error(res.status, std::move(code), std::move(message), res.raw_headers, body);
    }

    static User parse_user(const Json& v) {
        User u;
        u.id = v["id"].as_int64_or();
        u.name = v["name"].as_string_or();
        u.email = v["email"].as_string_or();
        u.role = v["role"].as_string_or();
        u.created_at_ms = v["created_at_ms"].as_int64_or();
        return u;
    }

    /// Percent-encode a query value (RFC 3986 unreserved characters pass through).
    static std::string url_encode(const std::string& s) {
        static const char* hex = "0123456789ABCDEF";
        std::string out;
        for (unsigned char c : s) {
            const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                                    (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
            if (unreserved) {
                out += static_cast<char>(c);
            } else {
                out += '%';
                out += hex[(c >> 4) & 0xF];
                out += hex[c & 0xF];
            }
        }
        return out;
    }
};

}  // namespace xorevia
