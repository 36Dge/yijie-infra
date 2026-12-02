package ai.yijie.identity;

import java.util.List;
import java.util.Map;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.PostMigrationEvent;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.userprofile.UserProfileProvider;

public final class SmsAuthenticatorFactory implements AuthenticatorFactory {
    public String getId() { return "yijie-178-sms"; }
    public String getDisplayType() { return "Yijie local SMS verification"; }
    public String getHelpText() { return "Verify an approved mainland mobile number using the local mTLS SMS adapter."; }
    public String getReferenceCategory() { return "yijie-sms"; }
    public boolean isConfigurable() { return false; }
    public boolean isUserSetupAllowed() { return false; }
    public Requirement[] getRequirementChoices() { return new Requirement[]{Requirement.REQUIRED}; }
    public List<ProviderConfigProperty> getConfigProperties() { return List.of(); }
    public Authenticator create(KeycloakSession session) { return new SmsAuthenticator(); }
    public void init(Config.Scope config) {}
    public void postInit(KeycloakSessionFactory factory) {
        factory.register(event -> {
            if (!(event instanceof PostMigrationEvent)) return;
            // Realm imports skip existing realms. Reconcile the phone-only
            // profile after import on both new and previously used volumes.
            KeycloakModelUtils.runJobInTransaction(factory, session -> {
                var realm = session.realms().getRealm("yijie-178");
                if (realm == null || realm.getBrowserFlow() == null ||
                        !"personal-sms-browser".equals(realm.getBrowserFlow().getAlias())) return;
                session.getContext().setRealm(realm);
                var desktop = session.clients().getClientByClientId(realm, "yijie-personal-desktop");
                if (desktop != null) ensureNicknameMapper(desktop);
                var profiles = session.getProvider(UserProfileProvider.class);
                var config = profiles.getConfiguration().clone();
                boolean changed = false;
                for (String field : List.of("email", "firstName", "lastName")) {
                    var attribute = config.getAttribute(field);
                    if (attribute != null && attribute.getRequired() != null) {
                        attribute.setRequired(null);
                        changed = true;
                    }
                }
                if (changed) profiles.setConfiguration(config);
            });
        });
    }
    private static void ensureNicknameMapper(ClientModel desktop) {
        final String name = "verified SMS desktop nickname";
        if (desktop.getProtocolMapperByName("openid-connect", name) != null) return;
        var mapper = new ProtocolMapperModel();
        mapper.setName(name);
        mapper.setProtocol("openid-connect");
        mapper.setProtocolMapper("oidc-usersessionmodel-note-mapper");
        mapper.setConfig(Map.of(
                "user.session.note", SmsAuthenticator.NICKNAME_NOTE,
                "claim.name", "nickname", "jsonType.label", "String",
                "id.token.claim", "true", "access.token.claim", "false",
                "userinfo.token.claim", "false", "introspection.token.claim", "false"));
        desktop.addProtocolMapper(mapper);
    }

    public void close() {}
}
