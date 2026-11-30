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
    private static final String ATTEMPT="yj178-attempt", LIMIT="yj178-limit", CHALLENGE="yj178-challenge",
            INTENT="yj178-intent", DIGEST="yj178-phone-digest", KEY="yj178-form-key", RESEND="yj178-resend";
    private static boolean permitted(AuthenticationFlowContext c) {
        return "yijie-178".equals(c.getRealm().getName()) &&
                "yijie-personal-desktop".equals(c.getAuthenticationSession().getClient().getClientId());
    }
    private static void page(AuthenticationFlowContext c,String phone,String notice) {
        var session=c.getAuthenticationSession();
        String next=session.getAuthNote(RESEND);
        long now=Instant.now().getEpochSecond();
        long remaining=next==null?0:Math.max(0,Long.parseLong(next)-now);
        String limit=session.getAuthNote(LIMIT);
        long lifetime=limit==null?0:Math.max(0,Long.parseLong(limit)-now);
        c.challenge(c.form().setAttribute("phone",phone.startsWith("+86")?phone.substring(3):phone).setAttribute("notice",notice)
                .setAttribute("lifetimeSeconds",lifetime)
                .setAttribute("waitSeconds",remaining).setAttribute("issued",session.getAuthNote(CHALLENGE)!=null)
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
        page(c,"","");
    }
    private static String digest(AuthenticationSessionModel a,String phone) throws Exception {
        var mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(HexFormat.of().parseHex(a.getAuthNote(KEY)),"HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(phone.getBytes(StandardCharsets.UTF_8)));
    }
    public void action(AuthenticationFlowContext c) {
        if(!permitted(c)){c.failure(AuthenticationFlowError.CLIENT_DISABLED);return;}
        var a=c.getAuthenticationSession();
        var form=c.getHttpRequest().getDecodedFormParameters();
        String input=form.getFirst("phone");String phone=input==null?"":input.replace(" ","").replace("-","");
        if(!phone.startsWith("+"))phone="+86"+phone;
        if(!phone.matches("\\+861[0-9]{10}")){page(c,"","请输入有效的 +86 手机号。");return;}
        long now=Instant.now().getEpochSecond();
        if(a.getAuthNote(ATTEMPT)==null || Long.parseLong(a.getAuthNote(LIMIT))<=now){page(c,"","本次登录已过期，请回到易界重新打开登录页。");return;}
        String action=form.getFirst("action");
        try {
            String binding=digest(a,phone);
            if("send".equals(action)){
                String next=a.getAuthNote(RESEND);
                if(next!=null && Long.parseLong(next)>now){page(c,phone,"请等待倒计时结束后重发。");return;}
                if(Long.parseLong(a.getAuthNote(LIMIT))-now<20){page(c,"","本次登录即将过期，请回到易界重新打开登录页。");return;}
                String intent=a.getAuthNote(INTENT);
                if(intent==null){intent=UUID.randomUUID().toString();a.setAuthNote(INTENT,intent);}
                a.removeAuthNote(CHALLENGE);a.removeAuthNote(DIGEST);
                a.setAuthNote(RESEND,Long.toString(now+60));
                var reply=SmsBridge.post("",Map.of("attempt_id",a.getAuthNote(ATTEMPT),"send_intent_id",intent,"phone",phone,
                    "attempt_expires_at",Instant.ofEpochSecond(Long.parseLong(a.getAuthNote(LIMIT))).toString()));
                if(reply.status()!=200){
                    a.removeAuthNote(INTENT);
                    String error=reply.json().path("code").asText();
                    String message=switch(error){
                        case "rate_limited" -> "已达到短信发送限制，请稍后再试。";
                        case "unavailable" -> "短信服务暂不可用，请联系本机管理员检查短信服务。";
                        case "expired", "invalid_request" -> "当前登录无法发码，请检查手机号并回到易界重新打开登录页。";
                        default -> "短信发送结果尚未确认。请先等候，若仍未收到，可在倒计时结束后再试。";
                    };
                    page(c,phone,message);return;
                }
                a.setAuthNote(CHALLENGE,UUID.fromString(reply.json().required("challenge_id").asText()).toString());
                a.setAuthNote(RESEND,Long.toString(Instant.parse(reply.json().required("resend_at").asText()).getEpochSecond()));
                a.setAuthNote(DIGEST,binding);a.removeAuthNote(INTENT);
                page(c,phone,"请查看手机短信。");return;
            }
            String code=form.getFirst("code");String id=a.getAuthNote(CHALLENGE);
            if(!"login".equals(action)||code==null||!code.matches("[0-9]{6}")||id==null||!binding.equals(a.getAuthNote(DIGEST))){
                page(c,phone,"请先为当前号码获取验证码，再输入六位数字。");return;
            }
            var reply=SmsBridge.post("/"+UUID.fromString(id)+"/verify",Map.of("attempt_id",a.getAuthNote(ATTEMPT),"code",code));
            if(reply.status()!=200){
                String error=reply.json().path("code").asText();
                String message=switch(error){
                    case "rate_limited" -> "已达到验证码尝试次数限制，请稍后再试。";
                    case "unavailable", "result_unknown" -> "暂时无法完成短信验证，请稍后重新获取验证码。";
                    default -> "验证码未通过或已过期，请检查或重新获取。";
                };
                page(c,phone,message);return;
            }
            String subject=UUID.fromString(reply.json().required("subject").asText()).toString();
            var users=c.getSession().users();var realm=c.getRealm();UserModel user=users.getUserById(realm,subject);
            if(user==null){user=users.addUser(realm,subject,"phone-"+subject,true,false);user.setEnabled(true);}
            if(!user.isEnabled()){c.failure(AuthenticationFlowError.USER_DISABLED);return;}
            a.setUserSessionNote("YIJIE_SMS_ACR","urn:yijie:assurance:sms");
            a.removeAuthNote(CHALLENGE);a.removeAuthNote(DIGEST);a.removeAuthNote(KEY);
            c.setUser(user);c.success();
        } catch(Exception e) {
            a.removeAuthNote(INTENT);
            page(c,phone,"本次服务结果未确认，请稍后重新获取验证码。");
        }
    }
    public boolean requiresUser(){return false;}
    public boolean configuredFor(KeycloakSession s,RealmModel r,UserModel u){return true;}
    public void setRequiredActions(KeycloakSession s,RealmModel r,UserModel u){}
    public void close(){}
}
