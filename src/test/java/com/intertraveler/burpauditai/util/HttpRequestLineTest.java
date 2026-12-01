package com.intertraveler.burpauditai.util;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.intertraveler.burpauditai.http.MontoyaFakes;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * {@link HttpRequestLine} 单元测试。
 *
 * 守住核心：请求行必须是 origin-form（{@code GET /abc HTTP/1.1}），不能带协议 / 主机 / 端口
 * —— Montoya 的 {@code url()} 是绝对 URL，直接拼在 method 后会得到
 * {@code GET http://host:port/abc}，既非标准写法，也会误导模型对可替换路径参数的判断。
 */
class HttpRequestLineTest {

    /** 常规请求：origin-form + 查询串保留，且不得出现协议与主机端口。 */
    @Test
    void line_rendersOriginFormWithQuery() {
        HttpRequest request = MontoyaFakes.request("GET", "http://192.168.0.111:8080/abc?x=1",
                "/abc?x=1", List.of(), "", "HTTP/1.1");

        String line = HttpRequestLine.line(request);

        assertEquals("GET /abc?x=1 HTTP/1.1", line);
        assertFalse(line.contains("http://"), "请求行不应包含协议：actual=" + line);
        assertFalse(line.contains("192.168.0.111"), "请求行不应包含主机：actual=" + line);
    }

    /** path() 为空时从 URL 里截取路径（Burp 对畸形报文可能给出空 path）。 */
    @Test
    void target_fallsBackToUrlWhenPathEmpty() {
        HttpRequest request = MontoyaFakes.request("POST", "http://host:8080/api/login?a=1",
                "", List.of(), "", "HTTP/1.1");

        assertEquals("/api/login?a=1", HttpRequestLine.target(request));
        assertEquals("POST /api/login?a=1 HTTP/1.1", HttpRequestLine.line(request));
    }

    /** path() 本身是绝对形式时（部分代理场景），裁成 origin-form。 */
    @Test
    void target_stripsAbsoluteFormFromPath() {
        HttpRequest request = MontoyaFakes.request("GET", "http://host/abc",
                "http://host/abc", List.of(), "", "HTTP/1.1");

        assertEquals("/abc", HttpRequestLine.target(request));
    }

    /**
     * 查询参数值里带 "://" 时不能按绝对形式裁剪。
     *
     * 代理 / 跳转类接口的参数（?url=、?next=）经常带完整 URL，按绝对形式裁剪
     * 会把路径截成参数值里的一段，模型和规则引擎都会看到错误的请求目标。
     */
    @Test
    void target_keepsQueryContainingSchemeSeparator() {
        HttpRequest request = MontoyaFakes.request("GET", "http://host/proxy?url=http://internal:8080/admin",
                "/proxy?url=http://internal:8080/admin", List.of(), "", "HTTP/1.1");

        assertEquals("/proxy?url=http://internal:8080/admin", HttpRequestLine.target(request));
        assertEquals("GET /proxy?url=http://internal:8080/admin HTTP/1.1", HttpRequestLine.line(request));

        HttpRequest redirect = MontoyaFakes.request("GET", "http://host/redirect?next=https://evil.example/x",
                "/redirect?next=https://evil.example/x", List.of(), "", "HTTP/1.1");

        assertEquals("/redirect?next=https://evil.example/x", HttpRequestLine.target(redirect));
    }

    /** httpVersion() 为空时回退到 HTTP/1.1。 */
    @Test
    void line_fallsBackToHttp11WhenVersionMissing() {
        HttpRequest request = MontoyaFakes.request("GET", "http://host/abc",
                "/abc", List.of(), "", null);

        assertEquals("GET /abc HTTP/1.1", HttpRequestLine.line(request));
    }

    /** null 请求不抛异常，返回可用的兜底值。 */
    @Test
    void nullRequest_isHandled() {
        assertEquals("/", HttpRequestLine.target(null));
        assertEquals("GET / HTTP/1.1", HttpRequestLine.line(null));
        assertEquals("", HttpRequestLine.hostHeader(null));
    }

    /**
     * Host 头取值：从 URL 的 authority 截取，含端口、去掉凭据。
     *
     * authority 在第一个 "/" / "?" / "#" 处结束——URL 没有路径而只有查询串时
     * （{@code http://host?a=1}），查询串不能被算进 authority。
     */
    @Test
    void hostHeader_extractsAuthorityWithoutCredentials() {
        HttpRequest request = MontoyaFakes.request("GET", "http://user:pass@192.168.0.111:8080/abc",
                "/abc", List.of(), "", "HTTP/1.1");

        assertEquals("192.168.0.111:8080", HttpRequestLine.hostHeader(request));

        HttpRequest queryOnly = MontoyaFakes.request("GET", "http://host?a=1",
                "/?a=1", List.of(), "", "HTTP/1.1");

        assertEquals("host", HttpRequestLine.hostHeader(queryOnly));
    }
}
