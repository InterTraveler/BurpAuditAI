package com.intertraveler.burpauditai.rules;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.intertraveler.burpauditai.util.HttpRequestLine;
import com.intertraveler.respcheck.RespCheck;
import com.intertraveler.respcheck.RespScanner;
import com.intertraveler.respcheck.ScanResult;

import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * 内部规则集扫描器：用 RespCheck SDK 对"请求 + 响应"报文做本地规则扫描。
 *
 * <p>模型对"框架指纹 + 特定 CVE"这类冷门特征常常认不出来，规则集先用确定性正则把
 * 这些特征钉住，再把命中描述作为提示塞进提示词，模型顺着线索深挖，而不是从零猜。
 * 命中只是提示——漏洞是否成立仍由模型结合报文判断，findings 的产出链路完全不变。
 *
 * <p>扫描用未脱敏报文：脱敏会把 Cookie、Authorization 换成掩码，而 rememberMe、
 * 鉴权头这类特征恰恰在敏感头里，脱敏后必然漏报。RespCheck 是纯本地库（正则 + YAML
 * 规则），报文不出本机。
 *
 * <p>扫描失败不抛异常，一律降级成"没有提示"，不影响分析主流程。
 */
public final class RespCheckScanner {

    /** 单个报文体参与扫描的最大字符数；超出部分丢弃（头尾各留一半）。 */
    private static final int MAX_BODY_CHARS = 256 * 1024;

    private static final String CRLF = "\r\n";

    /**
     * 全局共享的规则集扫描器。
     *
     * <p>{@code RespCheck.scan()} 每次调用都会重新读取规则文件、重新编译正则；这里持有
     * 构建好的 {@link RespScanner}，规则集只加载一次，之后每次扫描只做匹配。扫描器不可变
     * 且线程安全，手动分析 / 被动分析 / 多页签并发共用这一份。
     */
    private static final RespScanner SHARED;

    /** 扫描器构建失败的原因；构建成功时为 null。 */
    private static final String INIT_ERROR;

    static {
        RespScanner scanner = null;
        String error = null;
        try {
            // 无参 scanner() = 只用 SDK 内置规则（rules/*.yaml，随 JAR 一起分发）。
            scanner = RespCheck.scanner();
        } catch (Throwable t) {
            // Throwable 而非 Exception：SDK 缺依赖时抛的是 NoClassDefFoundError。
            error = "RespCheck 扫描器初始化失败：" + t;
        }
        SHARED = scanner;
        INIT_ERROR = error;
    }

    /**
     * 扫描报文并返回命中结果。
     *
     * @param request  待扫描的请求；null 时返回不可用结果。
     * @param response 待扫描的响应；null 表示"本请求暂无响应"，只扫请求部分。
     * @return 扫描结果，永远不为 null；扫描不可用时 findings 为空、errors 里带原因。
     */
    public ScanResult scan(HttpRequest request, HttpResponse response) {
        if (request == null) {
            return failure("请求为空，跳过内部规则扫描");
        }
        if (SHARED == null) {
            // 扫描器都没构建出来（SDK 缺失 / 规则集加载失败），没必要再走一次扫描。
            return failure(INIT_ERROR == null ? "RespCheck 扫描器不可用" : INIT_ERROR);
        }
        try {
            return SHARED.scan(toRawRequest(request), response == null ? null : toRawResponse(response));
        } catch (Throwable t) {
            // Throwable 而非 Exception：SDK 缺依赖时抛的是 NoClassDefFoundError。
            return failure("内部规则扫描失败：" + t);
        }
    }

    /** 造一个"扫描不可用"的结果。 */
    private static ScanResult failure(String message) {
        return new ScanResult(List.of(), List.of(new ScanResult.ScanError("scan", "-", null, message)));
    }

    /**
     * 把 Montoya 请求还原成原始 HTTP 报文文本（首行 + 头 + 空行 + 体）。
     *
     * 自己拼而不用 {@code request.toByteArray()}：后者是 Burp 内部 HTTP/2 帧形态，头与体
     * 的分隔方式不稳定；自己拼可以保证输出一定是"头段 + 空行 + 体段"，与 RespCheck 的
     * 解析约定严格对齐。
     */
    private static String toRawRequest(HttpRequest request) {
        StringBuilder sb = new StringBuilder(1024);
        sb.append(HttpRequestLine.line(request)).append(CRLF);
        appendHeaders(sb, request.headers());
        appendHostIfMissing(sb, request);
        sb.append(CRLF);
        sb.append(bodyText(request.body() == null ? null : request.body().getBytes()));
        return sb.toString();
    }

    /** 把 Montoya 响应还原成原始 HTTP 报文文本（状态行 + 头 + 空行 + 体）。 */
    private static String toRawResponse(HttpResponse response) {
        StringBuilder sb = new StringBuilder(1024);
        String version = response.httpVersion();
        if (version == null || version.isEmpty()) {
            version = "HTTP/1.1";
        }
        String reason = response.reasonPhrase();
        sb.append(version).append(' ').append(response.statusCode());
        if (reason != null && !reason.isEmpty()) {
            sb.append(' ').append(reason);
        }
        sb.append(CRLF);
        appendHeaders(sb, response.headers());
        sb.append(CRLF);
        sb.append(bodyText(response.body() == null ? null : response.body().getBytes()));
        return sb.toString();
    }

    /** 逐条追加头（"Name: value" 形式）。 */
    private static void appendHeaders(StringBuilder sb, List<HttpHeader> headers) {
        if (headers == null) {
            return;
        }
        for (HttpHeader h : headers) {
            if (h == null || h.name() == null || h.name().isEmpty()) {
                continue;
            }
            sb.append(h.name()).append(": ").append(h.value() == null ? "" : h.value()).append(CRLF);
        }
    }

    /** 请求里没有 Host 头时，从 URL 补一个。 */
    private static void appendHostIfMissing(StringBuilder sb, HttpRequest request) {
        List<HttpHeader> headers = request.headers();
        if (headers != null) {
            for (HttpHeader h : headers) {
                if (h != null && "host".equalsIgnoreCase(h.name())) {
                    return;
                }
            }
        }
        String host = HttpRequestLine.hostHeader(request);
        if (!host.isEmpty()) {
            sb.append("Host: ").append(host).append(CRLF);
        }
    }

    /**
     * 报文体转文本并按体积上限裁剪。
     *
     * 裁剪保留头尾两段：漏洞特征既可能出现在体开头（框架版本横幅），也可能出现在结尾
     * （错误堆栈），只留其中一段会漏报。
     */
    private static String bodyText(byte[] body) {
        if (body == null || body.length == 0) {
            return "";
        }
        String text = new String(body, StandardCharsets.UTF_8);
        if (text.length() <= MAX_BODY_CHARS) {
            return text;
        }
        int half = MAX_BODY_CHARS / 2;
        return text.substring(0, half)
                + "\n……（报文中间 " + (text.length() - MAX_BODY_CHARS) + " 字符未参与扫描）……\n"
                + text.substring(text.length() - half);
    }
}
