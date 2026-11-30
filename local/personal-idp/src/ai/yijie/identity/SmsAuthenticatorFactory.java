package ai.yijie.identity;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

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
    public void postInit(KeycloakSessionFactory factory) {}
    public void close() {}
}
