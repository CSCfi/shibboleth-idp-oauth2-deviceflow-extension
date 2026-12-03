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

import org.opensaml.messaging.context.MessageContext;
import org.opensaml.profile.context.ProfileRequestContext;
import org.opensaml.storage.impl.MemoryStorageService;
import org.springframework.webflow.execution.RequestContext;
import org.testng.Assert;
import org.testng.annotations.AfterMethod;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import com.nimbusds.oauth2.sdk.id.ClientID;

import fi.csc.shibboleth.plugin.oauth2.devicegrant.messaging.context.DeviceUserAuthenticationContext;
import fi.csc.shibboleth.plugin.oauth2.devicegrant.profile.DeviceEventIds;
import fi.csc.shibboleth.plugin.oauth2.devicegrant.storage.DeviceCodeObject;
import fi.csc.shibboleth.plugin.oauth2.devicegrant.storage.DeviceCodesCache;
import net.shibboleth.idp.authn.AccountLockoutManager;
import net.shibboleth.idp.authn.AuthnEventIds;
import net.shibboleth.idp.profile.context.navigate.WebflowRequestContextProfileRequestContextLookup;
import net.shibboleth.idp.profile.testing.ActionTestingSupport;
import net.shibboleth.idp.profile.testing.RequestContextBuilder;

/**
 * Unit tests for {@link AttachDeviceCodeObject}.
 */
public class AttachDeviceCodeObjectTest {

    private RequestContext requestCtx;

    private ProfileRequestContext profileRequestCtx;

    private DeviceUserAuthenticationContext deviceUserAuthenticationContext;

    private MemoryStorageService storageService;

    private DeviceCodesCache deviceCodesCache;

    private CountingLockoutManager lockoutManager;

    private AttachDeviceCodeObject action;

    @BeforeMethod
    protected void setUp() throws Exception {
        requestCtx = new RequestContextBuilder().buildRequestContext();
        profileRequestCtx = new WebflowRequestContextProfileRequestContextLookup().apply(requestCtx);
        profileRequestCtx.setInboundMessageContext(new MessageContext());
        deviceUserAuthenticationContext = (DeviceUserAuthenticationContext) profileRequestCtx.getInboundMessageContext()
                .addSubcontext(new DeviceUserAuthenticationContext());
        deviceUserAuthenticationContext.setUserCode("UC123456");
        storageService = new MemoryStorageService();
        storageService.setId("test");
        storageService.initialize();
        deviceCodesCache = new DeviceCodesCache();
        deviceCodesCache.setStorage(storageService);
        deviceCodesCache.initialize();
        deviceCodesCache.storeDeviceCode(new DeviceCodeObject("DC123456", new ClientID("clientID"), null, null),
                "UC123456", 100000);
        lockoutManager = new CountingLockoutManager();
        action = new AttachDeviceCodeObject();
        action.setDeviceCodesCache(deviceCodesCache);
        action.setLockoutManager(lockoutManager);
        action.initialize();
    }

    @AfterMethod
    protected void tearDown() {
        deviceCodesCache.destroy();
        deviceCodesCache = null;
        storageService.destroy();
        storageService = null;
    }

    @Test
    public void testValidUserCode() {
        ActionTestingSupport.assertProceedEvent(action.execute(requestCtx));
        Assert.assertEquals(deviceUserAuthenticationContext.getDeviceCodeObject().getDeviceCode(), "DC123456");
        Assert.assertEquals(lockoutManager.checks, 1);
        Assert.assertEquals(lockoutManager.increments, 0);
        Assert.assertEquals(lockoutManager.clears, 0);
    }

    @Test
    public void testInvalidUserCode() {
        deviceUserAuthenticationContext.setUserCode("UC654321");
        ActionTestingSupport.assertEvent(action.execute(requestCtx), DeviceEventIds.INVALID_USER_CODE);
        Assert.assertNull(deviceUserAuthenticationContext.getDeviceCodeObject());
        Assert.assertEquals(lockoutManager.increments, 1);
    }

    @Test
    public void testLockedOut() {
        lockoutManager.locked = true;
        ActionTestingSupport.assertEvent(action.execute(requestCtx), AuthnEventIds.ACCOUNT_LOCKED);
        Assert.assertNull(deviceUserAuthenticationContext.getDeviceCodeObject());
        Assert.assertEquals(lockoutManager.increments, 0);
    }

    @Test
    public void testNoLockoutManager() throws Exception {
        action = new AttachDeviceCodeObject();
        action.setDeviceCodesCache(deviceCodesCache);
        action.initialize();
        deviceUserAuthenticationContext.setUserCode("UC654321");
        ActionTestingSupport.assertEvent(action.execute(requestCtx), DeviceEventIds.INVALID_USER_CODE);
        deviceUserAuthenticationContext.setUserCode("UC123456");
        ActionTestingSupport.assertProceedEvent(action.execute(requestCtx));
    }

    @Test
    public void testNoUserCode() {
        profileRequestCtx.getInboundMessageContext().removeSubcontext(DeviceUserAuthenticationContext.class);
        ActionTestingSupport.assertEvent(action.execute(requestCtx), DeviceEventIds.NO_USER_CODE);
        Assert.assertEquals(lockoutManager.checks, 0);
    }

    /** Lockout manager counting the calls. */
    private static class CountingLockoutManager implements AccountLockoutManager {

        private boolean locked;

        private int checks;

        private int increments;

        private int clears;

        @Override
        public boolean check(final ProfileRequestContext profileRequestContext) {
            checks++;
            return locked;
        }

        @Override
        public boolean increment(final ProfileRequestContext profileRequestContext) {
            increments++;
            return true;
        }

        @Override
        public boolean clear(final ProfileRequestContext profileRequestContext) {
            clears++;
            return true;
        }
    }

}
