package com.intertraveler.burpauditai.http;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.intertraveler.burpauditai.ai.AiClient;
import com.intertraveler.burpauditai.ai.FakeAiClient;
import com.intertraveler.burpauditai.skills.SkillLoader;
import com.intertraveler.burpauditai.skills.SkillStateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 内部规则集（RespCheck）提示段的端到端注入测试（不联网，模型用 {@link FakeAiClient} 脚本）。
 *
 * 验证的是"提示真的进了模型的输入"——两阶段路径下，phase 1（技能选择）与 phase 2
 * （最终分析）都带上了命中提示：命中项往往直接指向某个漏洞方向，phase 1 拿不到提示
 * 就会选错技能。
 *
 * 内部规则集恒定启用（设置页不提供开关），因此没有"关闭后不提示"的用例。
 */
class RespCheckHintInjectionTest {

    @TempDir
    Path skillsDir;

    @Test
    void hintIsInjectedIntoBothPhase1AndPhase2() throws Exception {
        Path skillDir = skillsDir.resolve("deserialization");
        Files.createDirectories(skillDir);
        Files.writeString(skillDir.resolve("SKILL.md"),
                "---\nname: '反序列化'\nicon: '💥'\n---\n\n关注反序列化漏洞\n",
                StandardCharsets.UTF_8);

        FakeAiClient ai = new FakeAiClient(
                "{\"active_skill_ids\": [\"deserialization\"], \"analysis\": \"\", "
                        + "\"risk\": \"none\", \"findings\": []}",
                "{\"active_skill_ids\": [], \"analysis\": \"【风险点】Shiro 反序列化风险\", "
                        + "\"risk\": \"high\", \"findings\": []}");

        // 默认技能态 + 只装载一个技能的目录 → 候选技能里只有 deserialization。
        TrafficAnalyzer analyzer = new TrafficAnalyzer(MontoyaFakes.api(), ai, null,
                new SkillStateStore(MontoyaFakes.preferences()),
                SkillLoader.fromDirectory(skillsDir));
        AnalysisResult result = runAndAwait(analyzer,
                MontoyaFakes.request("GET", "http://app.test/admin", "/admin",
                        List.of(MontoyaFakes.header("Host", "app.test")), ""),
                MontoyaFakes.response(200,
                        List.of(MontoyaFakes.header("Set-Cookie", "rememberMe=deleteMe; Path=/")), ""));

        assertNull(result.getError());
        assertEquals(2, ai.callCount(), "两阶段应调用模型两次");
        String phase1User = userMessageOf(ai.callMessages().get(0));
        String phase2User = userMessageOf(ai.callMessages().get(1));
        assertTrue(phase1User.contains("【内部规则扫描命中】"),
                "阶段 1 user 段应含内部规则提示：" + phase1User);
        assertTrue(phase2User.contains("【内部规则扫描命中】"),
                "阶段 2 user 段应含内部规则提示：" + phase2User);
        assertTrue(phase2User.contains("RC-JVM-SHIRO-REMEMBERME"),
                "阶段 2 user 段应含命中规则 id：" + phase2User);
    }

    // ===== 测试工具 =====

    /** 取本次调用里的 user 消息内容（system 段在 index 0，user 段紧随其后）。 */
    private static String userMessageOf(List<AiClient.ChatMessage> messages) {
        for (AiClient.ChatMessage m : messages) {
            if ("user".equals(m.role())) {
                return m.content();
            }
        }
        return "";
    }

    private static AnalysisResult runAndAwait(TrafficAnalyzer analyzer, HttpRequest request,
                                              HttpResponse response) throws Exception {
        CompletableFuture<AnalysisResult> future = new CompletableFuture<>();
        analyzer.analyzeAsync(request, response, future::complete);
        AnalysisResult result = future.get(30, TimeUnit.SECONDS);
        assertNotNull(result);
        return result;
    }
}
