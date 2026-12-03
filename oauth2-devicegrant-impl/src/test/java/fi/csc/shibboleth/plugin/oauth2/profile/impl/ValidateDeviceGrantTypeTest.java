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

import org.opensaml.messaging.context.MessageContext;
import org.opensaml.profile.context.ProfileRequestContext;
import org.springframework.webflow.execution.RequestContext;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import com.nimbusds.oauth2.sdk.GrantType;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientInformation;
import com.nimbusds.openid.connect.sdk.rp.OIDCClientMetadata;

import net.shibboleth.idp.profile.context.navigate.WebflowRequestContextProfileRequestContextLookup;
import net.shibboleth.idp.profile.testing.ActionTestingSupport;
import net.shibboleth.idp.profile.testing.RequestContextBuilder;
import net.shibboleth.oidc.metadata.context.OIDCMetadataContext;
import net.shibboleth.oidc.profile.core.OidcEventIds;

/**
 * Unit tests for {@link ValidateDeviceGrantType}.
 */
public class ValidateDeviceGrantTypeTest {

    private RequestContext requestCtx;

    private OIDCMetadataContext metadataCtx;

    private ValidateDeviceGrantType action;

    @BeforeMethod
    protected void setUp() throws Exception {
        requestCtx = new RequestContextBuilder().buildRequestContext();
        final ProfileRequestContext profileRequestCtx =
                new WebflowRequestContextProfileRequestContextLookup().apply(requestCtx);
        profileRequestCtx.setInboundMessageContext(new MessageContext());
        metadataCtx = profileRequestCtx.getInboundMessageContext().ensureSubcontext(OIDCMetadataContext.class);
        action = new ValidateDeviceGrantType();
        action.initialize();
    }

    private void setGrantTypes(final Set<GrantType> grantTypes) {
        final OIDCClientMetadata metadata = new OIDCClientMetadata();
        metadata.setGrantTypes(grantTypes);
        metadataCtx.setClientInformation(new OIDCClientInformation(new ClientID("clientID"), null, metadata, null));
    }

    @Test
    public void testRegistered() {
        setGrantTypes(Set.of(GrantType.DEVICE_CODE, GrantType.REFRESH_TOKEN));
        ActionTestingSupport.assertProceedEvent(action.execute(requestCtx));
    }

    @Test
    public void testNotRegistered() {
        setGrantTypes(Set.of(GrantType.AUTHORIZATION_CODE));
        ActionTestingSupport.assertEvent(action.execute(requestCtx), OidcEventIds.INVALID_GRANT_TYPE);
    }

    @Test
    public void testNoGrantTypes() {
        setGrantTypes(null);
        ActionTestingSupport.assertProceedEvent(action.execute(requestCtx));
    }

    @Test
    public void testNoClientInformation() {
        ActionTestingSupport.assertProceedEvent(action.execute(requestCtx));
    }

}
