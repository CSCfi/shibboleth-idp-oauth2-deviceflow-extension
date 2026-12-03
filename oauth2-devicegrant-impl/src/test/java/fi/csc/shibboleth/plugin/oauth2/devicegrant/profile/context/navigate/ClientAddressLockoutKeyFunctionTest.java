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

package fi.csc.shibboleth.plugin.oauth2.devicegrant.profile.context.navigate;

import org.opensaml.profile.context.ProfileRequestContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.testng.Assert;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import jakarta.servlet.http.HttpServletRequest;
import net.shibboleth.shared.primitive.NonnullSupplier;

/**
 * Unit tests for {@link ClientAddressLockoutKeyFunction}.
 */
public class ClientAddressLockoutKeyFunctionTest {

    private ClientAddressLockoutKeyFunction lookup;

    private MockHttpServletRequest httpRequest;

    @BeforeMethod
    protected void setUp() throws Exception {
        httpRequest = new MockHttpServletRequest();
        httpRequest.setRemoteAddr("192.0.2.10");
        lookup = new ClientAddressLockoutKeyFunction();
        lookup.setHttpServletRequestSupplier(new NonnullSupplier<>() {
            public HttpServletRequest get() {
                return httpRequest;
            }
        });
    }

    @Test
    public void testClientAddress() {
        Assert.assertEquals(lookup.apply(new ProfileRequestContext()), "192.0.2.10");
    }

    @Test
    public void testNoProfileRequestContext() {
        Assert.assertNull(lookup.apply(null));
    }

    @Test
    public void testNoRequestSupplier() {
        Assert.assertNull(new ClientAddressLockoutKeyFunction().apply(new ProfileRequestContext()));
    }

    @Test
    public void testNoClientAddress() {
        httpRequest.setRemoteAddr(null);
        Assert.assertNull(lookup.apply(new ProfileRequestContext()));
    }

}
