package com.intertraveler.burpauditai.util;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.regex.Pattern;

/**
 * HTTP 请求行渲染工具：把 Montoya 请求还原成标准的 origin-form 请求行。
 *
 * <p>Montoya 的 {@code url()} 返回绝对 URL（{@code http://host:port/path}），而请求行里的
 * 请求目标应是 origin-form（{@code /path?query}）——绝对形式只在"客户端直接与正向代理
 * 对话"时才会出现在真实报文里。直接拼 {@code url()} 会得到 {@code GET http://host:8080/abc}：
 * 不是标准写法，又与 Host 头重复表达 authority，还会让模型以为路径段里混进了 scheme。
 *
 * <p>内部规则扫描与提示词共用本类，避免两处各写一份导致渲染结果漂移。
 */
public final class HttpRequestLine {

    /**
     * 绝对形式 URL（{@code scheme://…}）。
     *
     * scheme 必须在串首：查询参数值里出现 {@code "://"}（如 {@code /proxy?url=http://internal/admin}）
     * 不代表整个请求目标是绝对形式，按绝对形式裁剪会把路径截断。
     */
    private static final Pattern ABSOLUTE_URL = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*://");

    private HttpRequestLine() {
    }

    /**
     * 请求目标（origin-form）：{@code /path?query}。
     *
     * 取自 {@code path()}（Montoya 已含查询串）；为空时从 URL 截取；本身是绝对形式
     * （部分代理场景）时裁成 {@code /path}。
     *
     * @return 以 "/" 开头的请求目标；无法确定时返回 {@code "/"}。
     */
    public static String target(HttpRequest request) {
        if (request == null) {
            return "/";
        }
        String target = safe(request.path());
        if (target.isEmpty()) {
            target = split(safe(request.url())).path();
        } else if (ABSOLUTE_URL.matcher(target).find()) {
            target = split(target).path();
        }
        if (target.isEmpty()) {
            return "/";
        }
        return target.startsWith("/") ? target : "/" + target;
    }

    /**
     * 标准请求行：{@code METHOD SP request-target SP HTTP-version}。
     *
     * 版本取自 {@code httpVersion()}：HTTP/1.x 得到 {@code "HTTP/1.1"}，HTTP/2 消息得到
     * {@code "HTTP/2"}（h2 本身无请求行，渲染成等价形式以免把 h2 报文谎报成 HTTP/1.1
     * 而误导协议相关判断）。
     */
    public static String line(HttpRequest request) {
        if (request == null) {
            return "GET / HTTP/1.1";
        }
        String method = safe(request.method());
        String version = safe(request.httpVersion());
        return (method.isEmpty() ? "GET" : method)
                + " " + target(request)
                + " " + (version.isEmpty() ? "HTTP/1.1" : version);
    }

    /**
     * Host 头的取值（{@code host} 或 {@code host:port}）：从绝对 URL 的 authority 截取。
     *
     * 请求行改用 origin-form 后 authority 不再出现在请求行里，而 HTTP/2 请求没有
     * {@code Host} 头（用 {@code :authority} 伪头），不补回模型就看不到目标主机。
     *
     * @return authority 段（不含凭据）；无法确定时返回空串。
     */
    public static String hostHeader(HttpRequest request) {
        if (request == null) {
            return "";
        }
        String authority = split(safe(request.url())).authority();
        int at = authority.indexOf('@');
        return at >= 0 ? authority.substring(at + 1) : authority;
    }

    /**
     * 拆出 authority 与 path：{@code http://host:8080/p?x=1} → authority=host:8080、
     * path=/p?x=1；非绝对形式时 authority 为空、path 为整个串。
     */
    private static UrlParts split(String url) {
        if (!ABSOLUTE_URL.matcher(url).find()) {
            return new UrlParts("", url);
        }
        int authorityStart = url.indexOf("://") + 3;
        int pathStart = authorityStart;
        while (pathStart < url.length() && "/?#".indexOf(url.charAt(pathStart)) < 0) {
            pathStart++;
        }
        String authority = url.substring(authorityStart, pathStart);
        String path = pathStart < url.length() ? url.substring(pathStart) : "/";
        return new UrlParts(authority, path.startsWith("/") ? path : "/" + path);
    }

    /** authority 与 path 两段。 */
    private record UrlParts(String authority, String path) {
    }

    /** null 安全的字符串取值：null 视为空串。 */
    private static String safe(String value) {
        return value == null ? "" : value;
    }
}
