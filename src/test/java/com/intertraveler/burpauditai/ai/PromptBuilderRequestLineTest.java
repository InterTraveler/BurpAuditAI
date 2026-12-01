package com.intertraveler.burpauditai.ai;

import com.intertraveler.burpauditai.ai.PromptBuilder.Lang;
import com.intertraveler.burpauditai.http.MontoyaFakes;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@link PromptBuilder#buildUserPrompt} 的请求行渲染测试。
 *
 * 只守住"提示词里的请求行走的是 origin-form、缺 Host 头时补一行"这两处接线；
 * 渲染规则本身的边界用例在 {@code HttpRequestLineTest} 里。
 */
class PromptBuilderRequestLineTest {

    /** 请求行应为 origin-form + HTTP 版本，且不含协议与主机端口。 */
    @Test
    void userPrompt_requestLine_isStandardOriginForm() {
        PromptBuilder builder = new PromptBuilder(() -> Lang.ZH);

        String prompt = builder.buildUserPrompt(
                MontoyaFakes.request("GET", "http://192.168.0.111:8080/abc?id=1", "/abc?id=1",
                        List.of(MontoyaFakes.header("Host", "192.168.0.111:8080")), "",
                        "HTTP/1.1"),
                null);

        assertTrue(prompt.contains("GET /abc?id=1 HTTP/1.1"),
                "请求行应为标准 origin-form，实际：" + prompt);
        assertFalse(prompt.contains("GET http://"),
                "请求行不应拼接绝对 URL，实际：" + prompt);
    }

    /** HTTP/2 请求没有 Host 头 → 补一行，目标主机不能丢；已有 Host 头则不重复输出。 */
    @Test
    void userPrompt_hostHeader_addedOnlyWhenMissing() {
        PromptBuilder builder = new PromptBuilder(() -> Lang.ZH);

        String h2 = builder.buildUserPrompt(
                MontoyaFakes.request("GET", "http://host:8443/abc", "/abc",
                        List.of(), "", "HTTP/2"),
                null);
        assertTrue(h2.contains("Host: host:8443"),
                "缺 Host 头时应补出目标主机，实际：" + h2);

        String h1 = builder.buildUserPrompt(
                MontoyaFakes.request("GET", "http://host/abc", "/abc",
                        List.of(MontoyaFakes.header("Host", "host")), "", "HTTP/1.1"),
                null);
        assertFalse(h1.contains("Host: host\nHost: host"),
                "不应重复输出 Host 头，实际：" + h1);
    }
}
