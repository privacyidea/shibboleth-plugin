/*
 * Copyright 2026 NetKnights GmbH - nils.behlen@netknights.it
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

import jakarta.servlet.http.HttpServletRequest;
import javax.security.auth.Subject;
import net.shibboleth.idp.authn.AuthenticationResult;
import net.shibboleth.idp.authn.context.AuthenticationContext;
import net.shibboleth.idp.authn.context.MultiFactorAuthenticationContext;
import net.shibboleth.idp.authn.principal.UsernamePrincipal;
import org.opensaml.profile.context.EventContext;
import org.opensaml.profile.context.ProfileRequestContext;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.PIError;
import org.privacyidea.PIResponse;
import org.privacyidea.PrivacyIDEA;
import org.privacyidea.context.Config;
import org.privacyidea.context.PIContext;
import org.privacyidea.context.PIFormContext;
import org.privacyidea.context.PIServerConfigContext;
import org.privacyidea.context.User;
import org.testng.annotations.Test;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNull;

/**
 * A passkey login finishes only for a user that privacyIDEA names, and after an earlier factor only for the user of
 * that factor. A passkey attempt that does not log in deletes the passkey challenge and keeps the transaction id of
 * the other challenges, so that the page offers "Sign in with Passkey" again and the other tokens still work.
 */
public class PrivacyIDEAAuthenticatorPasskeyUserTest
{
    private static final String PASSKEY_CHALLENGE = "{\"challenge\":\"abc\",\"rpId\":\"fritz.box\"}";
    private static final String PASSKEY_TX = "222";
    private static final String CHALLENGES_TX = "111";

    private PIContext piContext;
    private ProfileRequestContext prc;

    /**
     * @param firstFactorUser the user of the IdP password step, or {@code null} for a login with privacyIDEA only
     * @param response        the answer of privacyIDEA to the passkey
     * @return the event of the action
     */
    private String run(String firstFactorUser, PIResponse response) throws Exception
    {
        Config config = mock(Config.class);
        when(config.getAuthenticationFlow()).thenReturn("triggerChallenge");

        prc = new ProfileRequestContext();
        AuthenticationContext ac = prc.ensureSubcontext(AuthenticationContext.class);
        piContext = new PIContext(firstFactorUser == null ? null : new User(firstFactorUser), "test");
        piContext.setTransactionID(CHALLENGES_TX);
        piContext.setPasskeyTransactionID(PASSKEY_TX);
        ac.addSubcontext(piContext);
        ac.addSubcontext(new PIFormContext(null, null, null, false, null, false, false));
        ac.addSubcontext(new PIServerConfigContext(config));
        MultiFactorAuthenticationContext mfa = ac.ensureSubcontext(MultiFactorAuthenticationContext.class);
        if (firstFactorUser != null)
        {
            Subject subject = new Subject();
            subject.getPrincipals().add(new UsernamePrincipal(firstFactorUser));
            AuthenticationResult first = new AuthenticationResult("authn/Password", subject);
            mfa.getActiveResults().put(first.getAuthenticationFlowId(), first);
        }

        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getHeader("Origin")).thenReturn("https://shib.fritz.box:8443");
        when(request.getParameter("mode")).thenReturn("passkey");
        when(request.getParameter("passkeyChallenge")).thenReturn(PASSKEY_CHALLENGE);
        when(request.getParameter("passkeySignResponse")).thenReturn("{\"credential_id\":\"c1\"}");

        PrivacyIDEA privacyIDEA = mock(PrivacyIDEA.class);
        when(privacyIDEA.validateCheckPasskey(eq(PASSKEY_TX), any(), eq("https://shib.fritz.box:8443"), anyMap(), anyMap()))
                .thenReturn(response);

        PrivacyIDEAAuthenticator authenticator = new PrivacyIDEAAuthenticator();
        authenticator.setPrivacyIDEA(privacyIDEA);
        authenticator.setHttpServletRequestSupplier(() -> request);
        authenticator.initialize();
        authenticator.execute(prc);
        EventContext eventContext = prc.getSubcontext(EventContext.class);
        return eventContext == null ? null : String.valueOf(eventContext.getEvent());
    }

    private static PIResponse accept(String username)
    {
        PIResponse response = new PIResponse();
        response.value = true;
        response.authentication = AuthenticationStatus.ACCEPT;
        response.username = username;
        return response;
    }

    private void assertRejected(String event, String errorMessage)
    {
        assertEquals(event, "reload");
        assertEquals(piContext.getFormErrorMessage(), errorMessage);
        assertEquals(piContext.getMode(), "otp");
        assertEquals(piContext.getPasskeyChallenge(), "", "the used passkey challenge is deleted");
        assertNull(piContext.getPasskeyTransactionID());
        assertEquals(piContext.getTransactionID(), CHALLENGES_TX, "the other challenges keep their transaction");
    }

    @Test
    public void acceptedPasskeyOfTheFirstFactorUserLogsIn() throws Exception
    {
        String[][] table = {
                // user of the password step, username from privacyIDEA
                {"games", "games"},
                {"games", "GAMES"},
                {"games@example.org", "games"},
                {"EXAMPLE\\games", "games"},
        };
        for (String[] row : table)
        {
            assertEquals(run(row[0], accept(row[1])), "success", row[0] + "/" + row[1]);
            assertEquals(piContext.getUsername(), row[0], "the user of the password step stays");
        }
    }

    @Test
    public void passkeyOfAnotherUserIsRejected() throws Exception
    {
        assertRejected(run("games", accept("bin")), "Passkey does not match the signed-in user.");
    }

    @Test
    public void passkeyWithoutUsernameIsRejectedAfterAFirstFactor() throws Exception
    {
        for (String username : new String[]{"", " ", null})
        {
            assertRejected(run("games", accept(username)), "Passkey authentication rejected!");
        }
    }

    @Test
    public void usernamelessLoginTakesTheUserFromPrivacyIDEA() throws Exception
    {
        assertEquals(run(null, accept("bin")), "validateResponseStandalone");
        assertEquals(piContext.getUsername(), "bin");
    }

    @Test
    public void usernamelessLoginWithoutUsernameIsRejected() throws Exception
    {
        assertRejected(run(null, accept("")), "Passkey authentication rejected!");
    }

    @Test
    public void rejectedPasskeyDeletesTheChallenge() throws Exception
    {
        PIResponse response = new PIResponse();
        response.authentication = AuthenticationStatus.REJECT;
        assertRejected(run("games", response), "Passkey authentication rejected!");
    }

    @Test
    public void passkeyErrorDeletesTheChallenge() throws Exception
    {
        PIResponse response = new PIResponse();
        response.error = new PIError(905, "ERR905: challenge not found");
        assertRejected(run("games", response), "ERR905: challenge not found");
    }
}
