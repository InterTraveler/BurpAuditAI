package com.intertraveler.burpauditai.http;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.persistence.Preferences;

import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 测试替身：Montoya 报文 / 偏好对象的内存桩。
 *
 * 用动态代理是因为 {@code HttpRequest} / {@code HttpResponse} 是接口，真正的实现类
 * 只存在于 Burp 运行时里；桩只实现真正会被读到的几个方法，不必启动 Burp。
 */
public final class MontoyaFakes {

    private MontoyaFakes() {
    }

    /**
     * 构造一个请求桩。
     *
     * @param method  HTTP 方法。
     * @param url     完整 URL。
     * @param path    请求行里的目标路径。
     * @param headers 请求头；可为 null。
     * @param rawBody 请求体文本；null / 空串表示无体。
     */
    public static HttpRequest request(String method, String url, String path,
                                      List<HttpHeader> headers, String rawBody) {
        return request(method, url, path, headers, rawBody, null);
    }

    /**
     * 构造一个请求桩（可指定 HTTP 版本）。
     *
     * @param httpVersion HTTP 版本文本（如 "HTTP/1.1" / "HTTP/2"）；null 表示不提供，
     *                    用于验证调用方的空值兜底。
     */
    public static HttpRequest request(String method, String url, String path,
                                      List<HttpHeader> headers, String rawBody,
                                      String httpVersion) {
        Map<String, Object> values = new HashMap<>();
        values.put("method", method);
        values.put("url", url);
        values.put("path", path);
        values.put("headers", headers);
        values.put("body", bytes(rawBody.getBytes(StandardCharsets.UTF_8)));
        values.put("httpVersion", httpVersion);
        return stub(HttpRequest.class, values);
    }

    /** 构造一个响应桩。 */
    public static HttpResponse response(int statusCode, List<HttpHeader> headers, String rawBody) {
        Map<String, Object> values = new HashMap<>();
        values.put("statusCode", (short) statusCode);
        values.put("httpVersion", "HTTP/1.1");
        values.put("reasonPhrase", "OK");
        values.put("headers", headers);
        values.put("body", bytes(rawBody.getBytes(StandardCharsets.UTF_8)));
        return stub(HttpResponse.class, values);
    }

    /** 构造一个头（名称 + 值）。 */
    public static HttpHeader header(String name, String value) {
        return stub(HttpHeader.class, Map.of("name", name, "value", value));
    }

    /** 构造一个字节容器（{@code ByteArray} 是 Montoya 的字节包装类型）。 */
    public static ByteArray bytes(byte[] data) {
        return stub(ByteArray.class, Map.of("getBytes", data, "length", data.length));
    }

    /** 只有 {@code logging()} 可用的 MontoyaApi 桩：日志调用全部静默丢弃。 */
    public static MontoyaApi api() {
        return stub(MontoyaApi.class, Map.of("logging", stub(Logging.class, Map.of())));
    }

    /** 读什么都返回 null 的 Preferences 桩：模拟"没有任何持久化数据"。 */
    public static Preferences preferences() {
        return stub(Preferences.class, Map.of());
    }

    /**
     * 造一个接口桩：{@code values} 里列出的方法名按名字返回，其余方法走
     * {@link #defaultValue(Class)} 兜底。
     */
    @SuppressWarnings("unchecked")
    private static <T> T stub(Class<T> type, Map<String, Object> values) {
        return (T) Proxy.newProxyInstance(
                type.getClassLoader(),
                new Class<?>[]{type},
                (proxy, method, args) -> values.containsKey(method.getName())
                        ? values.get(method.getName())
                        : defaultValue(method.getReturnType()));
    }

    /** 基本类型返回值兜底：对象类型返回 null，数值 / 布尔返回 0 / false。 */
    private static Object defaultValue(Class<?> type) {
        if (!type.isPrimitive()) {
            return null;
        }
        if (type == boolean.class) return false;
        if (type == int.class) return 0;
        if (type == short.class) return (short) 0;
        if (type == long.class) return 0L;
        if (type == double.class) return 0d;
        if (type == float.class) return 0f;
        return null;
    }
}
