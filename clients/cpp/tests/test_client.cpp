// Xorevia C++ client tests.
//
// Asserts against a **running** Xorevia server (no mocks), like the other SDK suites. The test binary
// contains no process-execution code: start a server yourself and point the suite at it.
//
//     # terminal 1, from the workspace root
//     ./target/debug/xorevia --config config.toml
//
//     # terminal 2
//     cmake -S clients/cpp -B build/cpp && cmake --build build/cpp
//     XOREVIA_TEST_URL=http://127.0.0.1:8080 ./build/cpp/xorevia_cpp_tests
//
// Without XOREVIA_TEST_URL (or with `--offline`) only the offline transport tests run.
#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <string>
#include <vector>

#include "xorevia/client.hpp"

namespace {

int failures = 0;
int checks = 0;

void check(bool ok, const std::string& what) {
    ++checks;
    if (!ok) {
        ++failures;
        std::cout << "  FAIL: " << what << "\n";
    }
}

template <typename Fn>
void check_throws(Fn fn, const std::string& what) {
    ++checks;
    try {
        fn();
        ++failures;
        std::cout << "  FAIL: " << what << " (no exception thrown)\n";
    } catch (const std::exception&) {
        // expected
    }
}

// A bare exception is not enough for transport-policy checks: an unreachable
// port also throws. Assert the *reason* so removing the validation makes the
// test fail instead of passing on "connection failed".
template <typename Fn>
void check_throws_containing(Fn fn, const std::string& needle, const std::string& what) {
    ++checks;
    try {
        fn();
        ++failures;
        std::cout << "  FAIL: " << what << " (no exception thrown)\n";
    } catch (const std::exception& e) {
        if (std::string(e.what()).find(needle) == std::string::npos) {
            ++failures;
            std::cout << "  FAIL: " << what << " (wrong reason: " << e.what() << ")\n";
        }
    }
}

// Reads XOREVIA_TEST_URL. This is test configuration supplied by whoever runs the suite - not request
// input - and it is only used to pick a server address.
std::string live_base() {
    const char* url = nullptr;
#ifdef _WIN32
    std::size_t len = 0;
    if (_dupenv_s(const_cast<char**>(&url), &len, "XOREVIA_TEST_URL") != 0 || url == nullptr) {
        return {};
    }
    std::string out(url, len > 0 ? len - 1 : 0);  // len includes the trailing NUL
    std::free(const_cast<char*>(url));
    return out;
#else
    url = std::getenv("XOREVIA_TEST_URL");
    return url == nullptr ? std::string() : std::string(url);
#endif
}

std::string unique_email() {
    return "cpp-sdk-" + std::to_string(static_cast<long long>(std::time(nullptr))) +
           std::to_string(rand()) + "@example.com";
}

// ---------------------------------------------------------------- offline tests

void test_url_parsing_and_scheme_policy() {
    std::cout << "offline: transport policy\n";

    // Non-http schemes must be refused before any socket work.
    check_throws([] { xorevia::Client c("file:///etc/passwd"); }, "file:// base url is refused");
    check_throws([] { xorevia::Client c("ftp://example.com"); }, "ftp:// base url is refused");

    // A foreign-origin absolute path must be refused.
    xorevia::Client c("http://127.0.0.1:18080");
    check_throws([&] { c.raw("GET", "http://169.254.169.254/latest/meta-data/"); },
                 "foreign-origin absolute URL is refused");

    // The origin check must run on the FINAL URL, not just on absolute paths:
    // "1/x" pivots the port to :180801 and "@evil.com/x" confuses userinfo.
    // Without this check `Authorization` from with_header() would be shipped
    // to a different listener (CONTRACT.md: every request lands on the base origin).
    check_throws_containing([&] { c.raw("GET", "1/x"); }, "cross-origin URL",
                            "relative path cannot pivot the configured port");
    check_throws_containing([&] { c.raw("GET", "@evil.com/x"); }, "cross-origin URL",
                            "relative path cannot pivot the configured host");

    // An unreachable port is a transport failure, not an HTTP error.
    check_throws([] {
        xorevia::Client unreachable("http://127.0.0.1:18080");
        unreachable.raw("GET", "/api/health");
    }, "unreachable port raises ConnectionError");
}

void test_request_input_rejects_control_characters() {
    std::cout << "offline: control characters in request input\n";
    xorevia::Client c("http://127.0.0.1:18080");

    // CR/LF in the path/query is written straight into the request line, upgrading a query
    // parameter into a smuggled header (HTTP request splitting). Rejected before any socket
    // work, so this runs offline like the other transport-policy tests.
    // Assert the specific rejection reason: an unreachable port also throws, so a
    // bare check_throws would pass even with every validation below removed.
    check_throws_containing([&] { c.raw("GET", "/api/search?q=x\r\nX-Injected: 1"); },
                            "control character", "CRLF in path/query is refused");
    check_throws_containing([&] { c.raw("GET", "/api/next\r\nHost: evil.com"); },
                            "control character", "CRLF in a bare path is refused");
    check_throws_containing([&] { c.raw("GET\r\nX-Injected: 1", "/api/health"); },
                            "control character", "CRLF in the method is refused");

    xorevia::Client hdr("http://127.0.0.1:18080");
    hdr.with_header("X-Test", "value\r\nX-Injected: 1");
    check_throws_containing([&] { hdr.raw("GET", "/api/health"); },
                            "control character", "CRLF in a header value is refused");

    xorevia::Client hdr_name("http://127.0.0.1:18080");
    hdr_name.with_header("X-Test\r\nX-Injected", "1");
    check_throws_containing([&] { hdr_name.raw("GET", "/api/health"); },
                            "control character", "CRLF in a header name is refused");

    // content_type is also spliced into the request head verbatim. High-level Client
    // never sets it, but detail::exchange is public in this header-only SDK, so direct
    // callers must not be able to smuggle a header through it.
    xorevia::HttpRequest raw;
    raw.url = "http://127.0.0.1:18080/api/health";
    raw.method = "POST";
    raw.body = "{}";
    raw.content_type = "application/json\r\nX-Injected: 1";
    const auto result = xorevia::detail::exchange(raw);
    check(result.error.find("control character") != std::string::npos,
          "CRLF in content_type is refused (specific reason)");
}

void test_json_roundtrip() {
    std::cout << "offline: json codec\n";
    using xorevia::Json;

    Json obj = Json::object();
    obj.set("name", Json(std::string("Ada")));
    obj.set("id", Json(static_cast<std::int64_t>(9007199254740993LL)));  // beyond f64 precision
    obj.set("ok", Json(true));
    Json arr = Json::array();
    arr.push(Json(1));
    arr.push(Json(std::string("two")));
    obj.set("items", arr);

    std::string text = obj.dump();
    Json back = Json::parse(text);

    check(back["name"].as_string() == "Ada", "string round-trips");
    check(back["ok"].as_bool(), "bool round-trips");
    // The raw number text is kept so 64-bit ids survive (a double cast would round this value).
    check(back["id"].as_int64() == 9007199254740993LL, "64-bit integer survives the round trip");
    check(back["items"].size() == 2, "array length round-trips");

    // Unicode escapes decode to UTF-8, including surrogate pairs.
    Json uni = Json::parse("\"\\u4e2d\\u6587\"");
    check(uni.as_string() == "\xe4\xb8\xad\xe6\x96\x87", "\\u escapes decode to UTF-8");
    Json emoji = Json::parse("\"\\ud83d\\ude00\"");
    check(emoji.as_string() == "\xf0\x9f\x98\x80", "surrogate pairs decode to UTF-8");

    // Out-of-range integer literals must throw rather than casting an out-of-range double (UB).
    check_throws([] { Json::parse("9999999999999999999999999999").as_int64(); },
                 "40-digit integer throws instead of invoking UB");
    check(Json::parse("1.0").as_int64() == 1, "decimal integer spelling still converts");

    // Malformed input must throw, never read past the end.
    check_throws([] { xorevia::Json::parse("{\"a\":"); }, "truncated object throws");
    check_throws([] { xorevia::Json::parse("[1,2"); }, "truncated array throws");
    check_throws([] { xorevia::Json::parse("{\"a\" 1}"); }, "missing colon throws");
    check_throws([] { xorevia::Json::parse("nul"); }, "bad literal throws");
}

// ---------------------------------------------------------------- live tests

void test_probes(const std::string& base) {
    std::cout << "live: probes\n";
    xorevia::Client c(base);

    auto h = c.health();
    check(h.status == "ok", "health status is ok");
    check(h.probe == "liveness", "health probe label");
    check(h.uptime_ms >= 0, "uptime is non-negative");

    auto r = c.ready();
    check(r.probe == "readiness", "ready probe label");

    auto info = c.info();
    check(info.framework_name == "xorevia", "framework name is xorevia");
    check(!info.service.empty(), "service is reported");
    const bool http2_feature =
        std::find(info.features.begin(), info.features.end(), "http2") != info.features.end();
    bool saw_h2 = false;
    for (const auto& e : info.extensions) {
        if (e.crate_name == "xorevia-h2") {
            saw_h2 = true;
            // 接线状态必须跟随实际构建；未启用时必须给出原因。
            check(e.wired == http2_feature, "xorevia-h2 wired follows features[http2]");
            check(e.wired || !e.reason.empty(), "unwired xorevia-h2 reports a reason");
        }
    }
    check(saw_h2, "xorevia-h2 is present in the extension list");

    auto routes = c.routes();
    check(!routes.empty(), "route table is non-empty");

    std::string text = c.metrics_text();
    check(text.find("# TYPE") != std::string::npos, "prometheus text declares # TYPE");
}

void test_users_crud(const std::string& base) {
    std::cout << "live: users CRUD\n";
    xorevia::Client c(base);
    const std::string email = unique_email();

    xorevia::CreateUser in;
    in.name = "Ada";
    in.email = email;
    auto created = c.create_user(in);
    check(created.id > 0, "created user has an id");
    check(created.name == "Ada", "created name matches");
    check(created.email == email, "created email matches");

    auto fetched = c.get_user(created.id);
    check(fetched.email == email, "get returns the same email");

    xorevia::UpdateUser patch;
    patch.role = std::string("admin");
    auto updated = c.update_user(created.id, patch);
    check(updated.role == "admin", "role updated");
    check(updated.name == "Ada", "PATCH semantics: name survives");

    xorevia::ListUsersQuery q;
    q.page = 1;
    q.limit = 100;
    auto page = c.list_users(q);
    check(page.page == 1, "page number echoed");
    bool found = false;
    for (const auto& u : page.items) {
        if (u.id == created.id) found = true;
    }
    check(found, "created user appears in the list");

    check(c.remove_user(created.id) == created.id, "remove returns the deleted id");
}

void test_errors(const std::string& base) {
    std::cout << "live: error shapes\n";
    xorevia::Client c(base);

    ++checks;
    try {
        c.get_user(999999);
        ++failures;
        std::cout << "  FAIL: missing user should throw\n";
    } catch (const xorevia::Error& e) {
        check(e.status() == 404, "missing user is 404");
        check(e.code() == "not_found", "error slug is not_found");
        check(!e.message().empty(), "server message survives");
    }

    ++checks;
    try {
        xorevia::CreateUser bad;
        bad.name = "";
        bad.email = "not-an-email";
        c.create_user(bad);
        ++failures;
        std::cout << "  FAIL: invalid input should throw\n";
    } catch (const xorevia::Error& e) {
        check(e.status() == 400, "validation failure is 400");
    }

    ++checks;
    try {
        c.raw("PUT", "/api/users", "{}");
        ++failures;
        std::cout << "  FAIL: wrong method should throw\n";
    } catch (const xorevia::Error& e) {
        check(e.status() == 405, "wrong method is 405");
    }
}

}  // namespace

int main() {
    std::cout << "xorevia c++ client tests\n";
    test_json_roundtrip();
    test_url_parsing_and_scheme_policy();
    test_request_input_rejects_control_characters();

    const std::string base = live_base();
    if (base.empty()) {
        std::cout << "live tests skipped: set XOREVIA_TEST_URL to a running server\n";
    } else {
        try {
            test_probes(base);
            test_users_crud(base);
            test_errors(base);
        } catch (const std::exception& e) {
            ++failures;
            std::cout << "  FATAL: " << e.what() << "\n";
        }
    }

    std::cout << "\n" << (checks - failures) << "/" << checks << " checks passed\n";
    return failures == 0 ? 0 : 1;
}
