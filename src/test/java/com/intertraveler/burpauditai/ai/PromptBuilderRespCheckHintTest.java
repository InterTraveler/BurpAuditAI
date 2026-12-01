package com.intertraveler.burpauditai.ai;

import com.intertraveler.respcheck.Finding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * {@link PromptBuilder#buildRespCheckHint} 单元测试。
 *
 * 只守住两件核心的事：
 *   命中的 id / description / tags / 命中位置都要进提示段——id 给模型归类用，
 *   description 是提示主体，tags 提供 cve / cwe 线索；
 *   中英两版抬头分开——本插件的提示词是"中英成对"的，语言混用会让模型困惑。
 * （排版细节不在此断言——文案由产品侧随时调整，锁死会让每次改文案都要改测试。）
 */
class PromptBuilderRespCheckHintTest {

    private static final String DESCRIPTION = "rememberMe=deleteMe 响应头，Shiro 存在性指纹";

    @Test
    void hintContainsIdDescriptionLocationAndTags() {
        PromptBuilder builder = new PromptBuilder(() -> PromptBuilder.Lang.ZH);
        Finding hit = new Finding("RC-JVM-SHIRO-REMEMBERME", List.of("response.headers"),
                "rememberMe=deleteMe", List.of("cve:CVE-2016-4437", "cwe:CWE-502"), DESCRIPTION);

        String hint = builder.buildRespCheckHint(List.of(hit));

        assertTrue(hint.contains("【内部规则扫描命中】"), "提示段应有中文抬头：" + hint);
        assertTrue(hint.contains("RC-JVM-SHIRO-REMEMBERME"), "应带规则 id：" + hint);
        assertTrue(hint.contains(DESCRIPTION), "应带规则描述：" + hint);
        assertTrue(hint.contains("命中位置：response.headers"), "应带命中位置：" + hint);
        assertTrue(hint.contains("cve:CVE-2016-4437"), "应带标签：" + hint);
        assertTrue(hint.contains("cwe:CWE-502"), "应带标签：" + hint);
    }

    @Test
    void englishHintUsesEnglishHeaderButKeepsRuleText() {
        PromptBuilder builder = new PromptBuilder(() -> PromptBuilder.Lang.EN);
        Finding hit = new Finding("RC-JVM-SHIRO-REMEMBERME", List.of("response.headers"),
                "rememberMe=deleteMe", List.of("cve:CVE-2016-4437"), DESCRIPTION);

        String hint = builder.buildRespCheckHint(List.of(hit));

        assertTrue(hint.contains("[Internal rule scan hits]"), "提示段应有英文抬头：" + hint);
        assertFalse(hint.contains("【内部规则扫描命中】"), "英文提示段不应混入中文抬头：" + hint);
        assertTrue(hint.contains("RC-JVM-SHIRO-REMEMBERME"), "规则 id 应原样保留：" + hint);
        assertTrue(hint.contains(DESCRIPTION), "规则描述应原样保留：" + hint);
        assertTrue(hint.contains("hit location: response.headers"), "应带命中位置（英文）：" + hint);
    }
}
