/*
 * Copyright 2024 NetKnights GmbH - lukas.matusiewicz@netknights.it
 * <p>
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * <p>
 * http://www.apache.org/licenses/LICENSE-2.0
 * <p>
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.privacyidea.action;

import net.shibboleth.idp.authn.AbstractAuthenticationAction;
import net.shibboleth.idp.authn.AuthenticationResult;
import net.shibboleth.idp.authn.context.AuthenticationContext;
import net.shibboleth.idp.authn.context.MultiFactorAuthenticationContext;
import net.shibboleth.idp.authn.principal.UsernamePrincipal;
import net.shibboleth.idp.session.context.navigate.CanonicalUsernameLookupStrategy;
import org.jetbrains.annotations.NotNull;
import org.opensaml.profile.action.ActionSupport;
import org.opensaml.profile.context.ProfileRequestContext;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;
import org.privacyidea.context.Config;
import org.privacyidea.context.PIContext;
import org.privacyidea.context.PIFormContext;
import org.privacyidea.context.PIServerConfigContext;
import org.privacyidea.context.RememberMeManager;
import org.privacyidea.context.StringUtil;
import org.privacyidea.context.User;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

public class InitializePIContext extends AbstractAuthenticationAction
{
    private static final Logger log = LoggerFactory.getLogger(InitializePIContext.class);

    @Nonnull
    private final Function<ProfileRequestContext, String> usernameLookupStrategy;
    /** Shared privacyIDEA client (singleton bean), used for the remember-me capability / recognition probes. */
    @Nullable
    private PrivacyIDEA privacyIDEA;
    private String serverURL;
    @Nullable
    private String realm;
    private boolean verifySSL;
    @Nullable
    private String defaultMessage;
    private String authenticationFlow;
    @Nullable
    private String serviceName;
    @Nullable
    private String servicePass;
    @Nullable
    private String serviceRealm;
    @Nullable
    private String staticPass;
    @Nullable
    private String forwardHeaders;
    @Nullable
    private String otpLength;
    @Nullable
    private String pluginVersion;
    @Nullable
    private String pollingInterval;
    private boolean pollInBrowser;
    private boolean disablePasskey;
    @Nullable
    private String pollInBrowserUrl;
    private boolean debug;
    private boolean skipFirstStep = true;
    private boolean passwordByIdp;
    @Nonnull
    private String passwordUsernameFieldName = "j_username";
    @Nullable
    private String passkeyUi;
    private boolean passkeyButton = true;
    @Nullable
    private RememberMeManager rememberMeManager;

    public InitializePIContext()
    {
        usernameLookupStrategy = new CanonicalUsernameLookupStrategy();
    }

    @Override
    protected void doExecute(@NotNull ProfileRequestContext profileRequestContext, @NotNull AuthenticationContext authenticationContext)
    {
        // The MFA flow can run this plugin more than once in one login, for example before and after the IdP password
        // (password_by_idp). Every run starts with new contexts.
        authenticationContext.removeSubcontext(PIContext.class);
        authenticationContext.removeSubcontext(PIServerConfigContext.class);
        authenticationContext.removeSubcontext(PIFormContext.class);

        PIServerConfigContext piServerConfigContext = getConfigBaseContext();
        log.info("{} Create PIServerConfigContext", this.getLogPrefix());
        authenticationContext.addSubcontext(piServerConfigContext);

        User user = getUser(profileRequestContext);
        PIContext piContext = new PIContext(user, pluginVersion);
        log.info("{} Create PIContext", this.getLogPrefix());
        authenticationContext.addSubcontext(piContext);

        // Resolve the server capability once (cached for the JVM). GET /validate/capabilities is a
        // client-level discovery hint gated by the X-API-Key: it tells us whether privacyIDEA offers
        // remember_device to this client at all (version present AND policy configured). We ask lazily on
        // the first configured login and cache a definitive answer; an inconclusive probe (server too old
        // for the endpoint, or unreachable) is not cached, so it is retried next login. Feature gating
        // fails closed — remember-me stays inactive until the server confirms it. A TRUE answer only means
        // "worth attempting"; the per-user decision is still made at issuance / recognition.
        if (rememberMeManager != null && rememberMeManager.isConfigured() && privacyIDEA != null
                && !rememberMeManager.isCapabilityResolved())
        {
            Map<String, String> capHeaders = new LinkedHashMap<>();
            rememberMeManager.addApiKey(capHeaders);
            Boolean capability = privacyIDEA.getRememberDeviceCapability(capHeaders);
            rememberMeManager.cacheServerCapability(capability);
            if (capability == null)
            {
                log.warn("{} Could not determine the remember-device capability from privacyIDEA (endpoint unreachable or server too old for /validate/capabilities); remember-me stays inactive this login.", getLogPrefix());
            }
            else if (!capability)
            {
                log.warn("{} privacyIDEA does not offer remember-device to this API client; remember-me stays inactive. Enable a 'remember_device' policy (scope authentication) for this client on privacyIDEA 3.14+.", getLogPrefix());
            }
            else
            {
                log.info("{} privacyIDEA advertises the remember-device capability for this client; remember-me is active.", getLogPrefix());
            }
        }

        // Remember-me is only offered when it can actually work: the feature is usable, the server
        // advertises it for this client, AND there is a genuine first factor to trust in this MFA run (a
        // preceding sub-flow such as authn/Password produced a fresh result). When privacyIDEA is the
        // first/only factor (standalone or passkey-only) there is no such result, so the checkbox is not
        // shown and no cookie is issued — matching the skip gate below, which likewise requires
        // hasFreshAuthenticationResult().
        boolean rememberMeOffered = rememberMeManager != null && rememberMeManager.isConfigured()
                && rememberMeManager.isServerCapable()
                && hasFreshAuthenticationResult(authenticationContext);
        PIFormContext piFormContext = new PIFormContext(defaultMessage, getOtpLength(),
                                                        pollingInterval, pollInBrowser, pollInBrowserUrl, disablePasskey,
                                                        rememberMeOffered);
        // Only the default flow sends the password to privacyIDEA. The other flows ignore it, so they do not ask for it.
        piFormContext.setPasswordFieldShown("default".equals(piServerConfigContext.getConfigParams().getAuthenticationFlow()));
        piFormContext.setPasswordStepOffered(isPasswordStepOffered(authenticationContext));
        piFormContext.setPasswordUsernameFieldName(passwordUsernameFieldName);
        String configuredPasskeyUi = getPasskeyUi();
        piFormContext.setPasskeyUi(configuredPasskeyUi);
        piFormContext.setPasskeyButtonShown(PIFormContext.PASSKEY_UI_BUTTON.equals(configuredPasskeyUi) || passkeyButton);
        log.info("{} Create PIFormContext", this.getLogPrefix());
        authenticationContext.addSubcontext(piFormContext);

        // Remember-me: if this device presents a pi_remember_device cookie that privacyIDEA recognises
        // for this user, skip the privacyIDEA second factor. Requires a fresh first-factor result, so it
        // never applies in standalone mode (privacyIDEA-only) where there is no preceding identity to
        // trust. Recognition uses the dedicated POST /validate/remember_device endpoint (X-API-Key +
        // cookie, no pass): it is not an authentication, triggers no challenge, and reports recognition
        // in result.value (mirrored in detail.remembered_device). On a hit the server rotates the cookie
        // (new Set-Cookie); a grace-window duplicate answers value=true with no Set-Cookie; a miss may
        // clear the cookie. relayResponse handles all three (store / keep / clear).
        if (rememberMeManager != null && rememberMeManager.isConfigured() && rememberMeManager.isServerCapable()
                && privacyIDEA != null
                && user != null
                && hasFreshAuthenticationResult(authenticationContext)
                && StringUtil.isNotBlank(rememberMeManager.readCookie()))
        {
            // Bind recognition to the identity the first factor actually authenticated in this run, not the
            // (possibly stale) CanonicalUsernameLookupStrategy principal — otherwise the cookie could be
            // validated against, and the second factor skipped for, a different user than was authenticated.
            String freshUser = freshResultUsername(authenticationContext);
            if (StringUtil.isBlank(freshUser))
            {
                log.info("{} Remember-device: could not determine the first-factor principal; not skipping the second factor.", getLogPrefix());
            }
            else if (authenticationContext.isForceAuthn())
            {
                // A remembered device must never bypass an explicit re-authentication demand. Logged
                // loudly so admins understand why the skip did not happen when they expected it to.
                log.info("{} Remember-device cookie present for '{}', but the relying party requested ForceAuthn; the second factor is enforced and the remember-device skip is suppressed.",
                         getLogPrefix(), freshUser);
            }
            else
            {
                Map<String, String> headers = new LinkedHashMap<>();
                rememberMeManager.addRecognitionData(headers);
                PIResponse probe = privacyIDEA.rememberDeviceCheck(freshUser, headers);
                rememberMeManager.relayResponse(probe);
                if (probe != null && probe.value)
                {
                    log.info("{} privacyIDEA recognised the remembered device for '{}' (remembered_device={}). Skipping second factor.",
                             getLogPrefix(), freshUser, probe.rememberedDevice);
                    ActionSupport.buildEvent(profileRequestContext, "rememberedDevice");
                    return;
                }
                log.info("{} Remember-device cookie present but not recognised for '{}'; continuing with normal flow.",
                         getLogPrefix(), freshUser);
            }
        }

        if (user == null)
        {
            log.info("{} No principal name available. Displaying username-password-form.", getLogPrefix());
            ActionSupport.buildEvent(profileRequestContext, "displayUsernamePasswordForm");
        }
        else if (!skipFirstStep)
        {
            log.info("{} Principal name '{}' available but skip_first_step=false. Displaying username-password-form with prefilled username.", getLogPrefix(), user.getUsername());
            ActionSupport.buildEvent(profileRequestContext, "displayUsernamePasswordForm");
        }
        else if (!hasFreshAuthenticationResult(authenticationContext))
        {
            log.info("{} Principal name '{}' available from CanonicalUsernameLookupStrategy but no prior authentication flow produced a fresh result in this MFA run. Displaying username-password-form with prefilled username.",
                     getLogPrefix(), user.getUsername());
            ActionSupport.buildEvent(profileRequestContext, "displayUsernamePasswordForm");
        }
        else
        {
            log.info("{} Principal name '{}' already available via CanonicalUsernameLookupStrategy. Skipping username-password-form.", getLogPrefix(), user.getUsername());
        }
    }

    /**
     * password_by_idp: the first run of the plugin in an MFA process asks for the username or a passkey. "Continue"
     * ends the plugin with the event {@code PasswordRequested}, and the MFA transition map sends it to
     * {@code authn/Password}. After the password flow, the plugin runs again as the second factor. That run has a
     * fresh result, so it does not offer the password step again.
     *
     * @return {@code true} if the first page sends the username to the IdP's password flow
     */
    private boolean isPasswordStepOffered(@Nonnull AuthenticationContext authenticationContext)
    {
        if (!passwordByIdp)
        {
            return false;
        }
        if (authenticationContext.getSubcontext(MultiFactorAuthenticationContext.class) == null)
        {
            // Only the MFA flow can send the event to authn/Password. Without it, the event ends the login with an error.
            log.warn("{} password_by_idp is set, but the plugin does not run in the MFA flow. The password step is not offered.",
                     getLogPrefix());
            return false;
        }
        return !hasFreshAuthenticationResult(authenticationContext);
    }

    private boolean hasFreshAuthenticationResult(@Nonnull AuthenticationContext authenticationContext)
    {
        MultiFactorAuthenticationContext mfaCtx = authenticationContext.getSubcontext(MultiFactorAuthenticationContext.class);
        return mfaCtx != null && !mfaCtx.getActiveResults().isEmpty();
    }

    /**
     * @return the username of the first-factor result that authenticated this MFA run (the first active
     * result carrying a {@link UsernamePrincipal}), or {@code null} if none can be determined. This is the
     * authoritative identity for the remember-device recognition, as opposed to the possibly-stale
     * principal from {@link CanonicalUsernameLookupStrategy}.
     */
    @Nullable
    private String freshResultUsername(@Nonnull AuthenticationContext authenticationContext)
    {
        MultiFactorAuthenticationContext mfaCtx = authenticationContext.getSubcontext(MultiFactorAuthenticationContext.class);
        if (mfaCtx == null)
        {
            return null;
        }
        for (AuthenticationResult result : mfaCtx.getActiveResults().values())
        {
            Set<UsernamePrincipal> principals = result.getSubject().getPrincipals(UsernamePrincipal.class);
            if (!principals.isEmpty())
            {
                return principals.iterator().next().getName();
            }
        }
        return null;
    }

    @Nullable
    private User getUser(@Nonnull ProfileRequestContext profileRequestContext)
    {
        String collectedUser = usernameLookupStrategy.apply(profileRequestContext);
        if (StringUtil.isBlank(collectedUser))
        {
            return null;
        }
        else
        {
            return new User(collectedUser);
        }
    }

    @NotNull
    private PIServerConfigContext getConfigBaseContext()
    {
        String flow;
        String flowStaticPass = null;
        if ("triggerChallenge".equals(this.authenticationFlow))
        {
            flow = "triggerChallenge";
        }
        else if ("sendStaticPass".equals(this.authenticationFlow))
        {
            flow = "sendStaticPass";
            if (this.staticPass != null)
            {
                flowStaticPass = this.staticPass;
            }
        }
        else if ("tokenSelection".equals(this.authenticationFlow))
        {
            flow = "tokenSelection";
        }
        else
        {
            flow = "default";
        }
        Config
                configParams =
                new Config(serverURL,
                           realm,
                           verifySSL,
                           flow,
                           serviceName,
                           servicePass,
                           serviceRealm,
                           flowStaticPass,
                           pollInBrowser,
                           disablePasskey,
                           forwardHeaders,
                           otpLength,
                           debug);
        return new PIServerConfigContext(configParams);
    }

    /**
     * @return the configured passkey_ui value: "button", "conditional" or "immediate". An empty or unknown value
     * gives "button", which is the behavior before this setting.
     */
    @Nonnull
    private String getPasskeyUi()
    {
        if (StringUtil.isBlank(passkeyUi))
        {
            return PIFormContext.PASSKEY_UI_BUTTON;
        }
        String value = passkeyUi.trim().toLowerCase(Locale.ROOT);
        if (PIFormContext.PASSKEY_UI_BUTTON.equals(value) || PIFormContext.PASSKEY_UI_CONDITIONAL.equals(value)
            || PIFormContext.PASSKEY_UI_IMMEDIATE.equals(value))
        {
            return value;
        }
        log.warn("{} Config option \"passkey_ui\": unknown value '{}'. Use button, conditional or immediate. The plugin uses button.",
                 getLogPrefix(), StringUtil.sanitizeForLog(passkeyUi));
        return PIFormContext.PASSKEY_UI_BUTTON;
    }

    @Nullable
    private Integer getOtpLength()
    {
        if (otpLength != null)
        {
            try
            {
                return Integer.parseInt(otpLength);
            }
            catch (NumberFormatException e)
            {
                log.info("{} Config option \"otp_length\": Wrong format. Only digits allowed.", getLogPrefix());
            }
        }
        return null;
    }

    // Spring bean property setters

    /** Inject the shared privacyIDEA client (singleton bean, built once per flow context). */
    public void setPrivacyIDEA(PrivacyIDEA privacyIDEA) {this.privacyIDEA = privacyIDEA;}

    public void setServerURL(@Nonnull String serverURL) {this.serverURL = serverURL;}

    public void setRealm(@Nullable String realm)                          {this.realm = realm;}

    public void setVerifySSL(boolean verifySSL)                           {this.verifySSL = verifySSL;}

    public void setDefaultMessage(@Nullable String defaultMessage)        {this.defaultMessage = defaultMessage;}

    public void setAuthenticationFlow(@Nonnull String authenticationFlow) {this.authenticationFlow = authenticationFlow;}

    public void setServiceName(@Nullable String serviceName)              {this.serviceName = serviceName;}

    public void setServicePass(@Nullable String servicePass)              {this.servicePass = servicePass;}

    public void setServiceRealm(@Nullable String serviceRealm)            {this.serviceRealm = serviceRealm;}

    public void setStaticPass(@Nullable String staticPass)                {this.staticPass = staticPass;}

    public void setForwardHeaders(@Nullable String forwardHeaders)        {this.forwardHeaders = forwardHeaders;}

    public void setOtpLength(@Nullable String otpLength)                  {this.otpLength = otpLength;}

    public void setPollingInterval(@Nullable String pollingInterval)      {this.pollingInterval = pollingInterval;}

    public void setPollInBrowser(boolean pollInBrowser)                   {this.pollInBrowser = pollInBrowser;}

    public void setPollInBrowserUrl(@Nullable String pollInBrowserUrl)    {this.pollInBrowserUrl = pollInBrowserUrl;}

    public void setDisablePasskey(boolean disablePasskey)                 {this.disablePasskey = disablePasskey;}

    public void setPluginVersion(@Nullable String pluginVersion)          {this.pluginVersion = pluginVersion;}

    public void setDebug(boolean debug)                                   {this.debug = debug;}

    public void setSkipFirstStep(boolean skipFirstStep)                   {this.skipFirstStep = skipFirstStep;}

    public void setPasswordByIdp(boolean passwordByIdp)                   {this.passwordByIdp = passwordByIdp;}

    public void setPasswordUsernameFieldName(@Nullable String passwordUsernameFieldName)
    {
        this.passwordUsernameFieldName = StringUtil.isBlank(passwordUsernameFieldName) ? "j_username" : passwordUsernameFieldName.trim();
    }

    public void setPasskeyUi(@Nullable String passkeyUi)                  {this.passkeyUi = passkeyUi;}

    public void setPasskeyButton(boolean passkeyButton)                   {this.passkeyButton = passkeyButton;}

    public void setRememberMeManager(@Nullable RememberMeManager rememberMeManager) {this.rememberMeManager = rememberMeManager;}
}