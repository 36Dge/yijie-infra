package ai.yijie.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.keycloak.authentication.*;
import org.keycloak.models.*;
import org.keycloak.sessions.AuthenticationSessionModel;

public final class SmsAuthenticator implements Authenticator {
    static final String NICKNAME_NOTE = "YIJIE_SMS_NICKNAME";

    static String verifiedNickname(String phone) {
        // The SMS flow verifies a canonical +86 number before issuing this name.
        return "用户(" + phone.substring(3, 6) + "****" + phone.substring(phone.length() - 4) + ")";
    }

    static String feedback(SmsBridge.Reply reply, boolean verifying) {
        return switch (reply.json().path("reason").asText()) {
            case "daily_limit" -> "该手机号已达到短信服务商当日发送上限，请明天再试。";
            case "frequency_limit" -> "短信服务商提示操作过于频繁，请稍后再试。";
            case "recipient" -> "短信服务商未能识别这个手机号，请核对号码。";
            case "verification_failed" -> "验证码未通过，请核对最新短信中的验证码；如已失效，请重新获取。";
            case "service_busy" -> "短信服务商当前繁忙，请稍后再试。";
            case "service_not_enabled", "service_configuration" -> "短信服务配置暂不可用，请联系易界维护人员。";
            case "service_billing", "operator_budget" -> "短信服务发送额度暂不可用，请联系易界维护人员。";
            case "outcome_unknown" -> verifying ? "短信服务商暂未确认核验结果，请重新获取验证码。" : "短信服务商暂未确认发送结果，请先查看手机短信。";
            default -> switch (reply.json().path("code").asText()) {
                case "rate_limited" -> "短信服务商提示操作过于频繁，请稍后再试。";
                case "expired" -> "本次验证码已失效，请重新获取。";
                case "invalid_request" -> "请检查手机号和验证码后再试。";
                case "result_unknown" -> verifying ? "核验结果尚未确认，请重新获取验证码。" : "发送结果尚未确认，请先查看手机短信。";
                default -> "短信服务暂不可用，请稍后再试。";
            };
        };
    }

    private static final String ATTEMPT="yj178-attempt", LIMIT="yj178-limit", CHALLENGE="yj178-challenge",
            INTENT="yj178-intent", DIGEST="yj178-phone-digest", KEY="yj178-form-key", RESEND_AT="yj178-resend-at";
    private static final int RESEND_SECONDS = 60;

    private static long resendRemaining(AuthenticationSessionModel session, long now) {
        String deadline = session.getAuthNote(RESEND_AT);
        return deadline == null ? 0 : Math.max(0, Long.parseLong(deadline) - now);
    }
    private static boolean permitted(AuthenticationFlowContext c) {
        return "yijie-178".equals(c.getRealm().getName()) &&
                "yijie-personal-desktop".equals(c.getAuthenticationSession().getClient().getClientId());
    }
    private static void page(AuthenticationFlowContext c,String phone,String notice,boolean agreed) {
        var session=c.getAuthenticationSession();
        long now=Instant.now().getEpochSecond();
        String limit=session.getAuthNote(LIMIT);
        long lifetime=limit==null?0:Math.max(0,Long.parseLong(limit)-now);
        boolean issued=false;
        if (session.getAuthNote(CHALLENGE)!=null && !phone.isEmpty()) {
            try { issued=digest(session,phone).equals(session.getAuthNote(DIGEST)); }
            catch (Exception ignored) { issued=false; }
        }
        c.challenge(c.form().setAttribute("phone",phone.startsWith("+86")?phone.substring(3):phone).setAttribute("notice",notice)
                .setAttribute("lifetimeSeconds",lifetime)
                .setAttribute("resendRemaining", issued ? resendRemaining(session, now) : 0)
                .setAttribute("issued",issued)
                .setAttribute("agreed",agreed)
                .createForm("personal-sms.ftl"));
    }
    public void authenticate(AuthenticationFlowContext c) {
        if(!permitted(c)){c.failure(AuthenticationFlowError.CLIENT_DISABLED);return;}
        var a=c.getAuthenticationSession();
        if(a.getAuthNote(ATTEMPT)==null){
            a.setAuthNote(ATTEMPT,UUID.randomUUID().toString());
            long now=Instant.now().getEpochSecond();
            a.setAuthNote(LIMIT,Long.toString(Math.min(now+295L,a.getParentSession().getTimestamp()+295L)));
            byte[] key=new byte[32];new SecureRandom().nextBytes(key);
            a.setAuthNote(KEY,HexFormat.of().formatHex(key));
        }
        page(c,"","",false);
    }
    private static String digest(AuthenticationSessionModel a,String phone) throws Exception {
        var mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(HexFormat.of().parseHex(a.getAuthNote(KEY)),"HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(phone.getBytes(StandardCharsets.UTF_8)));
    }
    public void action(AuthenticationFlowContext c) {
        if(!permitted(c)){c.failure(AuthenticationFlowError.CLIENT_DISABLED);return;}
        var a=c.getAuthenticationSession();
        var form=c.getHttpRequest().getDecodedFormParameters();
        String action=form.getFirst("action");
        if ("cancel".equals(action)) { c.cancelLogin(); return; }
        boolean agreed="yes".equals(form.getFirst("agreement"));
        String input=form.getFirst("phone");String phone=input==null?"":input.replace(" ","").replace("-","");
        if(!phone.startsWith("+"))phone="+86"+phone;
        if(!phone.matches("\\+861[0-9]{10}")){page(c,"","请输入有效的 +86 手机号。",agreed);return;}
        long now=Instant.now().getEpochSecond();
        if(a.getAuthNote(ATTEMPT)==null || Long.parseLong(a.getAuthNote(LIMIT))<=now){page(c,"","本次登录已过期，请回到易界 AI 重新发起登录。",agreed);return;}
        try {
            String binding=digest(a,phone);
            if("send".equals(action)){
                if (binding.equals(a.getAuthNote(DIGEST)) && resendRemaining(a, now) > 0) {
                    page(c,phone,"验证码已发送，请查看手机短信。",agreed);return;
                }
                String intent=a.getAuthNote(INTENT);
                if(intent==null){intent=UUID.randomUUID().toString();a.setAuthNote(INTENT,intent);}
                var reply=SmsBridge.post("",Map.of("attempt_id",a.getAuthNote(ATTEMPT),"send_intent_id",intent,"phone",phone,
                    "attempt_expires_at",Instant.ofEpochSecond(Long.parseLong(a.getAuthNote(LIMIT))).toString()));
                if(reply.status()!=200){
                    a.removeAuthNote(INTENT);
                    page(c,phone,feedback(reply,false),agreed);return;
                }
                a.setAuthNote(CHALLENGE,UUID.fromString(reply.json().required("challenge_id").asText()).toString());
                a.setAuthNote(RESEND_AT, Long.toString(Instant.now().getEpochSecond() + RESEND_SECONDS));
                a.setAuthNote(DIGEST,binding);a.removeAuthNote(INTENT);
                page(c,phone,"短信服务商已受理发送请求，请查看手机短信。",agreed);return;
            }
            String code=form.getFirst("code");String id=a.getAuthNote(CHALLENGE);
            if(!"login".equals(action)||code==null||!code.matches("[0-9]{6}")||id==null||!binding.equals(a.getAuthNote(DIGEST))){
                page(c,phone,"请先为当前号码获取验证码，再输入六位数字。",agreed);return;
            }
            if (!agreed) { page(c,phone,"请先阅读并勾选用户服务协议和隐私政策。",false); return; }
            var reply=SmsBridge.post("/"+UUID.fromString(id)+"/verify",Map.of("attempt_id",a.getAuthNote(ATTEMPT),"code",code));
            if(reply.status()!=200){
                page(c,phone,feedback(reply,true),agreed);return;
            }
            String subject=UUID.fromString(reply.json().required("subject").asText()).toString();
            var users=c.getSession().users();var realm=c.getRealm();UserModel user=users.getUserById(realm,subject);
            if(user==null){user=users.addUser(realm,subject,"phone-"+subject,true,false);user.setEnabled(true);}
            if(!user.isEnabled()){c.failure(AuthenticationFlowError.USER_DISABLED);return;}
            a.setUserSessionNote("YIJIE_SMS_ACR","urn:yijie:assurance:sms");
            a.setUserSessionNote(NICKNAME_NOTE, verifiedNickname(phone));
            a.removeAuthNote(CHALLENGE);a.removeAuthNote(DIGEST);a.removeAuthNote(KEY);a.removeAuthNote(RESEND_AT);
            c.setUser(user);c.success();
        } catch(Exception e) {
            a.removeAuthNote(INTENT);
            page(c,phone,"本次服务结果未确认，请稍后重新获取验证码。",agreed);
        }
    }
    public boolean requiresUser(){return false;}
    public boolean configuredFor(KeycloakSession s,RealmModel r,UserModel u){return true;}
    public void setRequiredActions(KeycloakSession s,RealmModel r,UserModel u){}
    public void close(){}
}
