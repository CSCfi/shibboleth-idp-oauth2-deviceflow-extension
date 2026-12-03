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

package fi.csc.shibboleth.plugin.oauth2.config.impl;

import java.util.List;
import java.util.Set;

import org.testng.Assert;
import org.testng.annotations.BeforeMethod;
import org.testng.annotations.Test;

import net.shibboleth.shared.logic.FunctionSupport;

/**
 * Unit tests for the encoded and denied UserInfo attributes of {@link DefaultOAuth2DeviceGrantConfiguration}.
 */
public class DefaultOAuth2DeviceGrantConfigurationTest {

    private DefaultOAuth2DeviceGrantConfiguration config;

    @BeforeMethod
    protected void setUp() {
        config = new DefaultOAuth2DeviceGrantConfiguration();
    }

    @Test
    public void testDefaults() {
        Assert.assertTrue(config.getEncodedAttributes(null).isEmpty());
        Assert.assertTrue(config.getDeniedUserInfoAttributes(null).isEmpty());
    }

    @Test
    public void testEncodedAttributes() {
        config.setEncodedAttributes(List.of(" attr1 ", "attr2", ""));
        Assert.assertEquals(config.getEncodedAttributes(null), Set.of("attr1", "attr2"));
        config.setEncodedAttributes(null);
        Assert.assertTrue(config.getEncodedAttributes(null).isEmpty());
        config.setEncodedAttributesLookupStrategy(FunctionSupport.constant(Set.of("attr3")));
        Assert.assertEquals(config.getEncodedAttributes(null), Set.of("attr3"));
    }

    @Test
    public void testDeniedUserInfoAttributes() {
        config.setDeniedUserInfoAttributes(List.of("attr1"));
        Assert.assertEquals(config.getDeniedUserInfoAttributes(null), Set.of("attr1"));
        config.setDeniedUserInfoAttributes(List.of());
        Assert.assertTrue(config.getDeniedUserInfoAttributes(null).isEmpty());
        config.setDeniedUserInfoAttributesLookupStrategy(FunctionSupport.constant(Set.of("attr2")));
        Assert.assertEquals(config.getDeniedUserInfoAttributes(null), Set.of("attr2"));
    }
}
