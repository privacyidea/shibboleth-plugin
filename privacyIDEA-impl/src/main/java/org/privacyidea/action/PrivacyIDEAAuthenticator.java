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

import net.shibboleth.idp.authn.context.UsernameContext;
import org.opensaml.profile.action.ActionSupport;
import org.opensaml.profile.context.ProfileRequestContext;
import org.privacyidea.AuthenticationStatus;
import org.privacyidea.Challenge;
import org.privacyidea.ChallengeStatus;
import org.privacyidea.PIResponse;
import org.privacyidea.context.PIContext;
import org.privacyidea.context.PIServerConfigContext;
import org.privacyidea.context.StringUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Map;
import java.util.Objects;

public class PrivacyIDEAAuthenticator extends ChallengeResponseAction
{
    private static final Logger LOGGER = LoggerFactory.getLogger(PrivacyIDEAAuthenticator.class);
    private static final String AUTHENTICATION_FAILED_MESSAGE = "Authentication failed.";
    private static final String PASSKEY_REJECTED_MESSAGE = "Passkey authentication rejected!";

    public PrivacyIDEAAuthenticator() {}

    @Override
    protected final void doExecute(@Nonnull ProfileRequestContext profileRequestContext, @Nonnull PIContext piContext,
                                   @Nonnull PIServerConfigContext piServerConfigContext)
    {
        HttpServletRequest request = Objects.requireNonNull(getHttpServletRequestSupplier()).get();
        Map<String, String> headers = this.getHeadersToForward(request);

        String mode = request.getParameter("mode");
        if (mode != null)
        {
            piContext.setMode(mode);
        }
        piContext.setWebauthnSignResponse(request.getParameter("webauthnSignResponse"));
        piContext.setPasskeySignResponse(request.getParameter("passkeySignResponse"));
        piContext.setPasskeyRegistration(request.getParameter("passkeyRegistration"));
        piContext.setPasskeyRegistrationResponse(request.getParameter("passkeyRegistrationResponse"));
        piContext.setPasskeyChallenge(request.getParameter("passkeyChallenge"));
        // The origin for a WebAuthn / passkey ceremony comes from the request (Origin header, else the
        // request's own scheme/host), never from a form field.
        piContext.setOrigin(resolveOrigin(request));
        piContext.setFormErrorMessage(request.getParameter("errorMessage"));
        // Capture the "remember this device" checkbox on every submit so its state survives form
        // reloads (e.g. push polling or a mistyped OTP). Read back at the success point below.
        piContext.setRememberMe("1".equals(request.getParameter("pidea_remember_me")));

        // Fix the user and the standalone flag from server-side state; the submitted username/standalone
        // fields never decide which user is validated or how the result is asserted.
        applyAuthoritativeIdentity(profileRequestContext, piContext);
        // Opt-in params: request_persistent_cookie=1 when the box was ticked (and not standalone).
        Map<String, String> rememberParams = rememberMeParams(piContext);
        // Attach the X-API-Key only for issuance (opt-in), so a bad/expired key can never 401 an
        // ordinary login (no header = anonymous/legacy path). The cookie is NOT sent here: /validate/check
        // no longer consumes it — recognition is the separate /validate/remember_device endpoint.
        if (rememberMeManager != null && !rememberParams.isEmpty())
        {
            rememberMeManager.addApiKey(headers);
        }

        // tokenSelection: the user clicked "Use" on a specific token row — trigger that token, then
        // re-render into the resulting challenge (push poll / WebAuthn / passkey). Only the Use button
        // sets these, and they reset to empty on every re-render, so this fires once per selection.
        // Gate on the configured flow: the hidden selectedType/selectedSerial fields ship in every form,
        // so without this check a crafted request could trigger token challenges (e.g. passkey) even when
        // tokenSelection is not the configured flow (or passkeys are disabled).
        String selectedType = request.getParameter("selectedType");
        String selectedSerial = request.getParameter("selectedSerial");
        if ("tokenSelection".equals(piServerConfigContext.getConfigParams().getAuthenticationFlow())
            && StringUtil.isNotBlank(selectedType) && StringUtil.isNotBlank(selectedSerial))
        {
            triggerSelectedToken(profileRequestContext, piContext, selectedType, selectedSerial, headers);
            return;
        }

        PIResponse piResponse = null;

        // Passkey: Sets the username collected from the privacyIDEA server and ends the authentication on success.
        if (StringUtil.isNotBlank(piContext.getPasskeySignResponse()))
        {
            if (StringUtil.isBlank(piContext.getOrigin()))
            {
                LOGGER.error("Origin is missing for Passkey authentication!");
            }
            else
            {
                String passkeyTransactionID = piContext.getPasskeyTransactionID();
                piResponse = privacyIDEA.validateCheckPasskey(passkeyTransactionID,
                                                              piContext.getPasskeySignResponse(),
                                                              piContext.getOrigin(),
                                                              rememberParams,
                                                              headers);
                if (piResponse != null)
                {
                    // Passkey success returns early below, bypassing the shared response handling at the
                    // end of this method — so store/rotate/clear the remember-device cookie here too,
                    // otherwise a passkey login with the box ticked would never persist the cookie.
                    if (rememberMeManager != null)
                    {
                        rememberMeManager.relayResponse(piResponse);
                    }
                    if (piResponse.authenticationSuccessful())
                    {
                        // Passkeys are usernameless: validateCheckPasskey resolves to whoever owns the
                        // credential. If this login already established an identity in a prior step (e.g.
                        // username+password, then "Sign in with Passkey" as the second factor), the passkey
                        // MUST resolve to that same user — otherwise the two factors would authenticate
                        // different people and the MFA binding would be meaningless.
                        String established = piContext.getUsername();
                        if (StringUtil.isBlank(piResponse.username))
                        {
                            // privacyIDEA names the owner in every accepted passkey response. Without the name,
                            // the plugin cannot tell whose passkey this is, so the login does not finish.
                            LOGGER.error("{} privacyIDEA accepted the passkey, but the response has no username. Rejecting.",
                                         this.getLogPrefix());
                            rejectPasskey(profileRequestContext, piContext, PASSKEY_REJECTED_MESSAGE);
                            return;
                        }
                        if (StringUtil.isNotBlank(established))
                        {
                            // privacyIDEA returns a bare username; the established (IdP canonical) principal
                            // may be realm/scope-qualified (e.g. user@realm, or a Windows-style domain
                            // prefix), so compare on the local part, case-insensitively (AD is
                            // case-insensitive).
                            if (!localPart(established).equalsIgnoreCase(piResponse.username))
                            {
                                LOGGER.error("{} Passkey resolved to '{}' but the login was started as '{}'. Rejecting.",
                                             this.getLogPrefix(), StringUtil.sanitizeForLog(piResponse.username),
                                             StringUtil.sanitizeForLog(established));
                                rejectPasskey(profileRequestContext, piContext, "Passkey does not match the signed-in user.");
                                return;
                            }
                            // Match: keep the established canonical principal. Do NOT overwrite it with the
                            // bare passkey username, which could break downstream c14n / attribute resolution.
                        }
                        else
                        {
                            // No prior identity (true usernameless / standalone passkey): adopt what the
                            // passkey resolved to.
                            piContext.setUsername(piResponse.username);
                        }
                        finalizeAuthentication(profileRequestContext, piContext);
                        return;
                    }
                    else if (piResponse.authentication == AuthenticationStatus.REJECT)
                    {
                        LOGGER.error("{} Passkey authentication rejected!", this.getLogPrefix());
                        rejectPasskey(profileRequestContext, piContext, PASSKEY_REJECTED_MESSAGE);
                        return;
                    }
                    else if (piResponse.error != null)
                    {
                        LOGGER.error("{} Passkey authentication error: {}!", this.getLogPrefix(), piResponse.error.message);
                        rejectPasskey(profileRequestContext, piContext, piResponse.error.message);
                        return;
                    }
                }
            }
        }
        // Passkey login requested: Get a challenge and return
        if ("1".equals(request.getParameter("passkeyLoginRequested")))
        {
            PIResponse response = privacyIDEA.validateInitialize("passkey");
            if (response != null && StringUtil.isNotBlank(response.passkeyChallenge))
            {
                // /validate/initialize puts the prompt at detail.passkey.message, parsed into
                // response.passkeyMessage. detail.message is empty for that shape. Fall back to
                // response.message in case future server versions populate the top-level field.
                String passkeyPrompt = StringUtil.isNotBlank(response.passkeyMessage) ? response.passkeyMessage : response.message;
                piContext.setPasskeyMessage(passkeyPrompt);
                piContext.setPasskeyChallenge(response.passkeyChallenge);
                piContext.setMode("passkey");
                piContext.setPasskeyTransactionID(response.transactionID);
                // The page opens the browser dialog for this challenge at once.
                piContext.setPasskeyPrepared(false);

                // If the click originated from the username/password form's "Sign in with Passkey"
                // button, Spring Web Flow set _eventId_passkey on the request. In that case re-render
                // the same username form (with auto-triggered passkey JS) instead of jumping to the
                // second-step view — the user only sees the OS passkey dialog, not a UI transition.
                if (request.getParameterMap().containsKey("_eventId_passkey"))
                {
                    ActionSupport.buildEvent(profileRequestContext, "reloadUsernameForm");
                }
                else
                {
                    ActionSupport.buildEvent(profileRequestContext, "reload");
                }
                return;
            }
            else
            {
                // Server unreachable / no challenge returned: surface an error instead of falling through
                // (and, previously, NPE-ing on a null response).
                LOGGER.error("{} Could not initialize a passkey challenge.", this.getLogPrefix());
                piContext.setFormErrorMessage("Could not start passkey authentication. Please try again.");
                ActionSupport.buildEvent(profileRequestContext,
                                         request.getParameterMap().containsKey("_eventId_passkey") ? "reloadUsernameForm" : "reload");
                return;
            }
        }
        // Passkey login cancelled: Remove the challenge and passkey transaction ID
        if ("1".equals(request.getParameter("passkeyLoginCancelled")))
        {
            piContext.clearPasskeyChallenge();
        }
        // Passkey registration: enroll_via_multichallenge, this happens after successful authentication
        if (StringUtil.isNotBlank(piContext.getPasskeyRegistrationResponse()))
        {
            PIResponse response = privacyIDEA.validateCheckCompletePasskeyRegistration(piContext.getTransactionID(),
                                                                                       piContext.getPasskeyRegistrationSerial(),
                                                                                       piContext.getUsername(),
                                                                                       piContext.getPasskeyRegistrationResponse(),
                                                                                       piContext.getOrigin(),
                                                                                       headers);
            if (response != null)
            {
                if (response.error != null)
                {
                    LOGGER.error(response.error.message);
                    ActionSupport.buildEvent(profileRequestContext, "abort");
                    return;
                }
                else if (response.authenticationSuccessful())
                {
                    piContext.setPasskeyRegistration("");
                    finalizeAuthentication(profileRequestContext, piContext);
                    return;
                }
            }
        }

        if ("1".equals(request.getParameter("silentModeChange")))
        {
            ActionSupport.buildEvent(profileRequestContext, "reload");
            return;
        }

        // User declined an optional enroll-via-multichallenge offer: notify the server and finish.
        if ("1".equals(request.getParameter("cancelEnrollment")))
        {
            cancelOptionalEnrollment(profileRequestContext, piContext, headers);
            return;
        }
        else if ("push".equals(piContext.getMode()))
        {
            // In push mode, poll for the transaction id to see if the challenge has been answered
            ChallengeStatus pollTransStatus = privacyIDEA.pollTransaction(piContext.getTransactionID());
            if (pollTransStatus == ChallengeStatus.accept)
            {
                // If the challenge has been answered, finalize with a call to validate check
                piResponse = privacyIDEA.validateCheck(piContext.getUsername(), "", piContext.getTransactionID(), rememberParams, headers);
                piContext.setMode("otp");
            }
            else if (pollTransStatus == ChallengeStatus.pending)
            {
                if (debug)
                {
                    LOGGER.info("{} Push token isn't confirmed yet...", this.getLogPrefix());
                }
                ActionSupport.buildEvent(profileRequestContext, "reload");
                return;
            }
            else if (pollTransStatus == ChallengeStatus.declined)
            {
                if (debug)
                {
                    LOGGER.info("{} Push token was declined...", this.getLogPrefix());
                }
                piContext.setFormErrorMessage("Authentication declined!");
                ActionSupport.buildEvent(profileRequestContext, "abort");
                return;
            }
            else
            {
                if (debug)
                {
                    LOGGER.info("{} Push token failed...", this.getLogPrefix());
                }
                piContext.setFormErrorMessage("Push token failed!");
                ActionSupport.buildEvent(profileRequestContext, "reload");
                return;
            }
        }
        else if (StringUtil.isNotBlank(piContext.getWebauthnSignResponse()))
        {
            if (StringUtil.isBlank(piContext.getOrigin()))
            {
                LOGGER.error("Origin is missing for WebAuthn authentication!");
            }
            else
            {
                piResponse = privacyIDEA.validateCheckWebAuthn(piContext.getUsername(),
                                                               piContext.getTransactionID(),
                                                               piContext.getWebauthnSignResponse(),
                                                               piContext.getOrigin(),
                                                               rememberParams,
                                                               headers);
            }
        }
        else if ("otp".equals(piContext.getMode()))
        {
            String otp = request.getParameter("otp");
            if (StringUtil.isNotBlank(otp))
            {
                piResponse = privacyIDEA.validateCheck(piContext.getUsername(), otp, piContext.getTransactionID(), rememberParams, headers);
            }
            else
            {
                if (debug)
                {
                    LOGGER.info("{} Cannot send OTP because the otp parameter is null or blank!", this.getLogPrefix());
                }
                // Without an explicit event the action-state falls through to its default outcome
                // (treated as `success` by Spring Web Flow → flow-state "proceed"), which would
                // finalize auth despite no OTP being submitted. Force a reload instead.
                ActionSupport.buildEvent(profileRequestContext, "reload");
                return;
            }
        }
        else
        {
            ActionSupport.buildEvent(profileRequestContext, "reload");
            return;
        }

        if (piResponse != null)
        {
            if (debug)
            {
                LOGGER.info("{} Extracting data from the response...", this.getLogPrefix());
            }
            // Store/rotate/clear the IdP-domain remember-device cookie from privacyIDEA's Set-Cookie.
            if (rememberMeManager != null)
            {
                rememberMeManager.relayResponse(piResponse);
            }
            extractMessage(piResponse);

            if (piResponse.error != null)
            {
                LOGGER.error("{} privacyIDEA server error: {}!", this.getLogPrefix(), piResponse.error.message);
                // A user error (e.g. the user does not exist) gets a generic message, so the form does not reveal it.
                piContext.setFormErrorMessage(isCheckUserError(piResponse) ? AUTHENTICATION_FAILED_MESSAGE : piResponse.error.message);
                ActionSupport.buildEvent(profileRequestContext, "reload");
            }
            else if (piResponse.hasChallenges())
            {
                if (debug)
                {
                    LOGGER.info("{} Challenge triggered, building form...", this.getLogPrefix());
                }
                extractChallengeData(piResponse);
                ActionSupport.buildEvent(profileRequestContext, "reload");
            }
            else if (piResponse.authenticationSuccessful())
            {
                finalizeAuthentication(profileRequestContext, piContext);
            }
            else
            {
                if (debug)
                {
                    LOGGER.info("{} Received response from server, building form...", this.getLogPrefix());
                }
                ActionSupport.buildEvent(profileRequestContext, "reload");
            }
        }
        else
        {
            LOGGER.error("{} privacyIDEA response was null. Please check the config and try again.", this.getLogPrefix());
            ActionSupport.buildEvent(profileRequestContext, "reload");
        }
    }

    /**
     * Cancel an optional enroll-via-multichallenge offer and finish the login. The cancel request is only sent
     * when the last challenge response actually offered an optional enrollment, and the login is only finished
     * when privacyIDEA confirms the cancellation (it accepts it only for an open, optional enrollment challenge
     * of this transaction). In every other case the form is shown again.
     *
     * @param profileRequestContext the current profile request context
     * @param piContext             the current privacyIDEA context
     * @param headers               headers to forward to privacyIDEA
     */
    private void cancelOptionalEnrollment(@Nonnull ProfileRequestContext profileRequestContext, @Nonnull PIContext piContext,
                                          @Nonnull Map<String, String> headers)
    {
        if (!piFormContext.isEnrollViaMultichallenge() || !piFormContext.isEnrollViaMultichallengeOptional()
            || StringUtil.isBlank(piContext.getTransactionID()))
        {
            LOGGER.warn("{} Enrollment cancellation requested, but no optional enrollment is pending. Showing the form again.",
                        this.getLogPrefix());
            ActionSupport.buildEvent(profileRequestContext, "reload");
            return;
        }
        if (debug)
        {
            LOGGER.info("{} User declined optional enroll-via-multichallenge. Cancelling enrollment for transaction '{}'.",
                        this.getLogPrefix(), piContext.getTransactionID());
        }
        PIResponse response = privacyIDEA.validateCheckCancelEnrollment(piContext.getTransactionID(), headers);
        if (response == null || response.error != null || !response.authenticationSuccessful())
        {
            LOGGER.error("{} privacyIDEA did not confirm the enrollment cancellation{}",
                         this.getLogPrefix(), response != null && response.error != null ? ": " + response.error.message : ".");
            piContext.setFormErrorMessage("The enrollment could not be cancelled. Please try again.");
            ActionSupport.buildEvent(profileRequestContext, "reload");
            return;
        }
        // Use finalizeAuthentication so the standalone path still populates UsernameContext.
        finalizeAuthentication(profileRequestContext, piContext);
    }

    /**
     * passkey_ui conditional or immediate: a passkey from the autofill or the immediate request of the username form
     * failed. Show the username form again. Its next render creates a new challenge. The OTP page cannot continue
     * this login, because the passkey did not give a user.
     *
     * @return {@code true} if the passkey came from a prepared challenge and the event is set
     */
    private boolean returnToUsernameForm(@Nonnull ProfileRequestContext profileRequestContext, @Nonnull PIContext piContext)
    {
        if (!piContext.isPasskeyPrepared())
        {
            return false;
        }
        piContext.clearPasskeyChallenge();
        ActionSupport.buildEvent(profileRequestContext, "reloadUsernameForm");
        return true;
    }

    /**
     * Trigger the token the user picked in the tokenSelection list, then reload into its challenge:
     * a passkey uses {@code /validate/initialize} (usernameless challenge, like "Sign in with Passkey");
     * push / WebAuthn (and any other challenge token) use {@code /validate/triggerchallenge} scoped to the
     * serial. {@link #extractChallengeData}/{@link #extractMessage} set the mode, transaction id and
     * challenge data so the re-rendered form drives the right ceremony (push poll / WebAuthn / passkey).
     *
     * @param profileRequestContext the current profile request context
     * @param piContext             the current privacyIDEA context
     * @param type                  the selected token's type
     * @param serial                the selected token's serial
     * @param headers               headers to forward to privacyIDEA
     */
    private void triggerSelectedToken(@Nonnull ProfileRequestContext profileRequestContext, @Nonnull PIContext piContext,
                                      @Nonnull String type, @Nonnull String serial, @Nonnull Map<String, String> headers)
    {
        // Remember which row was picked so the re-rendered list can mark it and drive the right ceremony.
        // The type is authoritative — we set the mode explicitly per type rather than inferring it from the
        // response, because triggerchallenge for a user who also owns a passkey/webauthn token can sweep those
        // challenges into the response and flip the view into the wrong ceremony.
        piContext.setSelectedSerial(serial);
        piContext.setSelectedType(type);
        // Clear any previous ceremony's passkey challenge before setting up the new selection. Otherwise a
        // cancelled passkey (challenge still set) would survive into e.g. a following push selection and the
        // auto-run script would flip the client back into the passkey ceremony.
        piContext.setPasskeyChallenge("");
        piContext.setPasskeyMessage(null);
        piContext.setPasskeyTransactionID(null);
        if ("passkey".equalsIgnoreCase(type))
        {
            PIResponse response = privacyIDEA.validateInitialize("passkey");
            if (response != null && StringUtil.isNotBlank(response.passkeyChallenge))
            {
                piContext.setPasskeyMessage(StringUtil.isNotBlank(response.passkeyMessage) ? response.passkeyMessage : response.message);
                piContext.setPasskeyChallenge(response.passkeyChallenge);
                piContext.setMode("passkey");
                piContext.setPasskeyTransactionID(response.transactionID);
            }
            else
            {
                LOGGER.error("{} tokenSelection: could not initialize a passkey challenge.", this.getLogPrefix());
                piContext.setFormErrorMessage("Could not start passkey authentication. Please try again or choose another token.");
            }
        }
        else if ("push".equalsIgnoreCase(type))
        {
            // Send the push notification and enter poll mode in place. Only the transaction id / push message
            // are taken from the response — no extractChallengeData, so a co-triggered passkey/webauthn
            // challenge cannot hijack the mode.
            PIResponse response = triggerSerialChallenge(piContext, serial, headers);
            if (response != null)
            {
                if (StringUtil.isNotBlank(response.transactionID))
                {
                    piContext.setTransactionID(response.transactionID);
                }
                piContext.setIsPushAvailable(true);
                piFormContext.setPushMessage(response.pushMessage());
                piContext.setMode("push");
            }
        }
        else if ("webauthn".equalsIgnoreCase(type))
        {
            // Get the WebAuthn sign request and run the ceremony in place (like passkey, but via the WebAuthn
            // JS path since the challenge is encoded differently). Only the transaction id / sign request /
            // message are taken from the response — no extractChallengeData, so a co-triggered passkey
            // challenge cannot hijack the mode.
            PIResponse response = triggerSerialChallenge(piContext, serial, headers);
            if (response != null)
            {
                String signRequest = response.mergedSignRequest();
                if (StringUtil.isNotBlank(signRequest))
                {
                    if (StringUtil.isNotBlank(response.transactionID))
                    {
                        piContext.setTransactionID(response.transactionID);
                    }
                    piContext.setWebauthnSignRequest(signRequest);
                    piContext.setMode("webauthn");
                    extractMessage(response);
                }
                else
                {
                    // The response carried no WebAuthn challenge (e.g. the token was disabled between the
                    // list fetch and the trigger). Don't switch into webauthn mode — that would auto-run
                    // doWebAuthn() against an empty request with no in-row Retry — surface an error instead.
                    LOGGER.error("{} tokenSelection: WebAuthn token '{}' returned no sign request.", this.getLogPrefix(), StringUtil.sanitizeForLog(serial));
                    piContext.setFormErrorMessage("Could not start the security key challenge. Please try again or choose another token.");
                }
            }
        }
        else
        {
            // Any other token (hotp/totp/sms/email/…): privacyIDEA creates a challenge whenever the token type
            // supports one, independent of the challenge_response policy, and accepts the code with the
            // transaction id alone (no PIN). Only the challenge of the picked serial is used, so a co-triggered
            // challenge of another token cannot change the mode.
            PIResponse response = triggerSerialChallenge(piContext, serial, headers);
            if (response != null)
            {
                Challenge challenge = findChallenge(response, serial);
                if (challenge == null)
                {
                    // No challenge for this token: its code is typed directly, without a transaction.
                    if (debug)
                    {
                        LOGGER.info("{} tokenSelection: token '{}' returned no challenge; falling back to typed entry.",
                                    this.getLogPrefix(), StringUtil.sanitizeForLog(serial));
                    }
                    piContext.setTransactionID("");
                    piFormContext.setMessage("");
                    piContext.setMode("otp");
                }
                else if ("interactive".equals(challenge.getClientMode()))
                {
                    piContext.setTransactionID(StringUtil.isNotBlank(challenge.getTransactionID())
                                               ? challenge.getTransactionID() : response.transactionID);
                    piFormContext.setMessage(challenge.getMessage() == null ? "" : challenge.getMessage());
                    piContext.setMode("otp");
                }
                else
                {
                    // Other client modes (e.g. poll for tiqr): generic handling, as before.
                    extractChallengeData(response);
                    extractMessage(response);
                }
            }
        }
        ActionSupport.buildEvent(profileRequestContext, "reload");
    }

    /**
     * @param response the triggerchallenge response
     * @param serial   the serial of the picked token
     * @return the challenge that privacyIDEA created for this serial, or {@code null} if there is none
     */
    @Nullable
    private static Challenge findChallenge(@Nonnull PIResponse response, @Nonnull String serial)
    {
        for (Challenge challenge : response.multiChallenge)
        {
            if (serial.equals(challenge.getSerial()))
            {
                return challenge;
            }
        }
        return null;
    }

    /**
     * Trigger the challenge for a specific token serial and return the response only when it is a usable
     * success (non-null, no server error). On a null or error response it logs and — for a server error —
     * sets the form error message, then returns {@code null} so the caller skips its success handling.
     * Shared by the push / WebAuthn / generic {@link #triggerSelectedToken} paths, which differ only in how
     * they consume a successful response.
     *
     * @param piContext the current privacyIDEA context
     * @param serial    the selected token's serial
     * @param headers   headers to forward to privacyIDEA
     * @return the successful response, or {@code null} if the trigger failed
     */
    @Nullable
    private PIResponse triggerSerialChallenge(@Nonnull PIContext piContext, @Nonnull String serial, @Nonnull Map<String, String> headers)
    {
        PIResponse response = privacyIDEA.triggerChallenges(piContext.getUsername(), Map.of("serial", serial), headers);
        if (response == null)
        {
            LOGGER.error("{} tokenSelection: triggering token '{}' returned no response.", this.getLogPrefix(), StringUtil.sanitizeForLog(serial));
            piContext.setFormErrorMessage("Could not reach the privacyIDEA server. Please try again.");
            return null;
        }
        if (response.error != null)
        {
            LOGGER.error("{} tokenSelection: triggering token '{}' failed: {}!", this.getLogPrefix(), StringUtil.sanitizeForLog(serial), response.error.message);
            piContext.setFormErrorMessage(response.error.message);
            return null;
        }
        return response;
    }

    /**
     * Reduce a username to its bare local part for comparison: strip a Windows-style domain prefix
     * (everything up to and including a backslash) and an {@code @realm} suffix. Used to compare an IdP
     * canonical principal (which may be realm/scope-qualified) against the bare username privacyIDEA
     * returns for a passkey.
     *
     * @param username the username to normalize (must not be null)
     * @return the local part
     */
    // package-private for unit testing
    static String localPart(@Nonnull String username)
    {
        String result = username;
        int backslash = result.indexOf('\\');
        if (backslash >= 0)
        {
            result = result.substring(backslash + 1);
        }
        int at = result.indexOf('@');
        if (at >= 0)
        {
            result = result.substring(0, at);
        }
        return result;
    }

    /**
     * Finalizes the authentication process by building the success event.
     * In standalone mode plugin additionally sets the username in UsernameContext and then build the appropriate event.
     *
     * @param profileRequestContext The ProfileRequestContext for the current request.
     * @param piContext             The PIContext containing the authentication details.
     */
    /**
     * End a passkey attempt that did not log in: show the error and delete the passkey challenge. privacyIDEA does not
     * accept the challenge again, and without it the page offers "Sign in with Passkey" again. A passkey that the
     * username form prepared goes back to the username form, every other passkey to the form in otp mode. The
     * transaction id of the other challenges stays.
     */
    private void rejectPasskey(@Nonnull ProfileRequestContext profileRequestContext, @Nonnull PIContext piContext,
                               @Nullable String errorMessage)
    {
        piContext.setFormErrorMessage(errorMessage);
        // Before clearPasskeyChallenge: it resets the flag of the prepared passkey that this check reads.
        if (returnToUsernameForm(profileRequestContext, piContext))
        {
            return;
        }
        piContext.clearPasskeyChallenge();
        piContext.setMode("otp");
        ActionSupport.buildEvent(profileRequestContext, "reload");
    }

    private void finalizeAuthentication(@Nonnull ProfileRequestContext profileRequestContext,
                                        @Nonnull PIContext piContext)
    {
        if (StringUtil.isNotBlank(piContext.getStandalone()) && "1".equals(piContext.getStandalone()))
        {
            if (debug)
            {
                LOGGER.info("{} Standalone mode, setting username and building event...", this.getLogPrefix());
            }
            UsernameContext userCtx = profileRequestContext.ensureSubcontext(UsernameContext.class);
            userCtx.setUsername(piContext.getUsername());
            ActionSupport.buildEvent(profileRequestContext, "validateResponseStandalone");
        }
        else
        {
            if (debug)
            {
                LOGGER.info("{} Authentication successful, building success event...", this.getLogPrefix());
            }
            ActionSupport.buildEvent(profileRequestContext, "success");
        }
    }
}