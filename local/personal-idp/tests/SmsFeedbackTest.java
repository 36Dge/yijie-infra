package ai.yijie.identity;

import java.util.Map;
import org.keycloak.util.JsonSerialization;

public final class SmsFeedbackTest {
    public static void main(String[] args) {
        if (!"用户(138****0001)".equals(SmsAuthenticator.verifiedNickname("+8613800000001")) ||
                !"用户(159****8765)".equals(SmsAuthenticator.verifiedNickname("+8615900008765")))
            throw new AssertionError("verified account nickname format");
        var hints = Map.of(
                "daily_limit", "当日发送上限", "frequency_limit", "过于频繁",
                "recipient", "核对号码", "verification_failed", "最新短信",
                "service_not_enabled", "配置", "service_configuration", "配置",
                "service_billing", "额度", "operator_budget", "额度",
                "service_busy", "繁忙", "outcome_unknown", "暂未确认");
        for (var hint : hints.entrySet()) {
            var body = JsonSerialization.mapper.createObjectNode().put("reason", hint.getKey());
            var reply = new SmsBridge.Reply(400, body);
            for (boolean verifying : new boolean[]{false, true}) {
                if (!SmsAuthenticator.feedback(reply, verifying).contains(hint.getValue()))
                    throw new AssertionError(hint.getKey());
            }
        }
        var legacy = JsonSerialization.mapper.createObjectNode().put("code", "expired");
        if (!SmsAuthenticator.feedback(new SmsBridge.Reply(403, legacy), true).contains("重新获取"))
            throw new AssertionError("missing legacy recovery hint");
    }
}
