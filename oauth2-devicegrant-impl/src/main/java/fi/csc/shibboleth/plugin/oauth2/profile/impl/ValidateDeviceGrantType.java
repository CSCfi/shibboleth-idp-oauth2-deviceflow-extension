/*
 * Copyright (c) 2026 CSC- IT Center for Science, www.csc.fi
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package fi.csc.shibboleth.plugin.oauth2.profile.impl;

import java.util.Set;

import javax.annotation.Nonnull;

import org.opensaml.profile.action.ActionSupport;
import org.opensaml.profile.context.ProfileRequestContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;

import net.shibboleth.idp.profile.AbstractProfileAction;
import net.shibboleth.oidc.metadata.context.OIDCMetadataContext;
import net.shibboleth.oidc.profile.core.OidcEventIds;

/**
 * An action that validates the device code grant type is registered to the requesting RP. This action is used in the
 * device authorization endpoint.
 */
public class ValidateDeviceGrantType extends AbstractProfileAction {

    /** Class logger. */
    @Nonnull
    private final Logger log = LoggerFactory.getLogger(ValidateDeviceGrantType.class);

    /** {@inheritDoc} */
    @Override
    protected void doExecute(@Nonnull final ProfileRequestContext profileRequestContext) {
        final OIDCMetadataContext metadataCtx =
                profileRequestContext.ensureInboundMessageContext().getSubcontext(OIDCMetadataContext.class);
        if (metadataCtx == null) {
            return;
        }
        final OIDCClientInformation clientInformation = metadataCtx.getClientInformation();
        if (clientInformation == null || clientInformation.getMetadata() == null) {
            return;
        }
        final Set<GrantType> registeredTypes = clientInformation.getMetadata().getGrantTypes();
        if (registeredTypes != null && !registeredTypes.contains(GrantType.DEVICE_CODE)) {
            log.error("{} Grant type {} not registered for client", getLogPrefix(), GrantType.DEVICE_CODE.getValue());
            ActionSupport.buildEvent(profileRequestContext, OidcEventIds.INVALID_GRANT_TYPE);
        }
    }

}
