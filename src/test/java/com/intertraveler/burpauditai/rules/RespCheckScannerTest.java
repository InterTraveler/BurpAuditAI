package com.intertraveler.burpauditai.rules;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.intertraveler.burpauditai.http.MontoyaFakes;
import com.intertraveler.respcheck.Finding;
import com.intertraveler.respcheck.ScanResult;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link RespCheckScanner} 单元测试。
 *
 * 守住三件事：
 *   真能扫出命中，并把 description / tags / targets 原样带出来（提示词就靠这些内容）；
 *   普通报文不误报（否则每次分析都塞一堆噪音提示）；
 *   扫描失败时降级而不是抛异常（内部规则集不能成为分析主链路的单点故障）。
 *
 * 注意：断言里的规则 id（{@code RC-JVM-SHIRO-REMEMBERME}）来自上游内置规则集，
 * 上游改 id 时这个用例需要同步更新。
 */
class RespCheckScannerTest {

    private final RespCheckScanner scanner = new RespCheckScanner();

    @Test
    void detectsShiroRememberMeFingerprintInResponseHeaders() {
        HttpRequest request = MontoyaFakes.request("GET", "http://app.test/admin", "/admin",
                List.of(MontoyaFakes.header("Host", "app.test")), "");
        HttpResponse response = MontoyaFakes.response(200,
                List.of(MontoyaFakes.header("Set-Cookie", "rememberMe=deleteMe; Path=/")), "");

        ScanResult result = scanner.scan(request, response);

        Finding shiro = result.getFindings().stream()
                .filter(h -> "RC-JVM-SHIRO-REMEMBERME".equals(h.getId()))
                .findFirst()
                .orElse(null);
        assertNotNull(shiro, "应命中 Shiro 指纹规则，实际命中：" + result.getFindings());
        assertFalse(shiro.getDescription().isBlank(), "命中必须带描述（提示词的主要内容）");
        assertTrue(shiro.getTags().contains("cve:CVE-2016-4437"), "标签应原样透传：" + shiro.getTags());
        assertTrue(shiro.getTargets().contains("response.headers"), "命中位置应保留：" + shiro.getTargets());
    }

    @Test
    void ordinaryMessageProducesNoHits() {
        HttpRequest request = MontoyaFakes.request("GET", "http://app.test/", "/",
                List.of(MontoyaFakes.header("Host", "app.test")), "");
        HttpResponse response = MontoyaFakes.response(200,
                List.of(MontoyaFakes.header("Content-Type", "text/html")), "<html>hello</html>");

        ScanResult result = scanner.scan(request, response);

        assertTrue(result.getFindings().isEmpty(),
                "普通报文不应命中任何规则，实际：" + result.getFindings());
    }

    @Test
    void nullRequestDegradesToUnavailable() {
        ScanResult result = scanner.scan(null, null);

        assertTrue(result.getFindings().isEmpty(), "没有请求时应降级，不产出命中");
        assertFalse(result.getErrors().isEmpty(), "应记录降级原因");
    }
}
