/*
 * Copyright (c) 2019-2024 CSC- IT Center for Science, www.csc.fi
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

package fi.csc.shibboleth.plugin.oauth2.devicegrant.storage;

import org.testng.Assert;
import org.testng.annotations.Test;

import fi.csc.shibboleth.plugin.oauth2.devicegrant.storage.DeviceStateObject.State;
import net.minidev.json.JSONObject;
import net.minidev.json.JSONValue;


public class DeviceStateObjectTest {

    private DeviceStateObject deviceStateObject;

    @Test
    public void testConstructorAndSerialization() {
        deviceStateObject = new DeviceStateObject(State.APPROVED, "accessToken_XYZ", 1000000L);
        Assert.assertEquals(deviceStateObject.getState(), State.APPROVED);
        Assert.assertEquals(deviceStateObject.getAccessToken(), "accessToken_XYZ");
        Assert.assertEquals(deviceStateObject.getExpiresAt(), (Long) 1000000L);
        DeviceStateObject newDeviceStateObject = DeviceStateObject.fromJSONObject(deviceStateObject.toJSONObject());
        Assert.assertEquals(newDeviceStateObject.getState(), State.APPROVED);
        Assert.assertEquals(newDeviceStateObject.getAccessToken(), "accessToken_XYZ");
        Assert.assertEquals(newDeviceStateObject.getExpiresAt(), (Long) 1000000L);
    }

    @Test
    public void testPollFieldsSerialization() {
        deviceStateObject = new DeviceStateObject(State.PENDING, null, null, "client", 5000L, 1234L);
        DeviceStateObject newDeviceStateObject = DeviceStateObject.fromJSONObject(deviceStateObject.toJSONObject());
        Assert.assertEquals(newDeviceStateObject.getClientId(), "client");
        Assert.assertEquals(newDeviceStateObject.getInterval(), (Long) 5000L);
        Assert.assertEquals(newDeviceStateObject.getLastPoll(), (Long) 1234L);
        newDeviceStateObject = newDeviceStateObject.withPoll(2345L, 10000L).withState(State.DENIED, null, null);
        Assert.assertEquals(newDeviceStateObject.getState(), State.DENIED);
        Assert.assertEquals(newDeviceStateObject.getClientId(), "client");
        Assert.assertEquals(newDeviceStateObject.getInterval(), (Long) 10000L);
        Assert.assertEquals(newDeviceStateObject.getLastPoll(), (Long) 2345L);
    }

    @Test
    public void testDeviceCodeExpiresAtSerialization() {
        deviceStateObject = new DeviceStateObject(State.PENDING, null, null, "client", 5000L, null, 3456L);
        DeviceStateObject newDeviceStateObject = DeviceStateObject.fromJSONObject(deviceStateObject.toJSONObject());
        Assert.assertEquals(newDeviceStateObject.getDeviceCodeExpiresAt(), (Long) 3456L);
        newDeviceStateObject = newDeviceStateObject.withPoll(2345L, 10000L).withState(State.DENIED, null, null);
        Assert.assertEquals(newDeviceStateObject.getDeviceCodeExpiresAt(), (Long) 3456L);
        Assert.assertNull(new DeviceStateObject(State.PENDING, null, null, "client", 5000L, null)
                .getDeviceCodeExpiresAt());
    }

    @Test(expectedExceptions = IllegalArgumentException.class)
    public void testConstructorNullArgument() {
        new DeviceStateObject(State.APPROVED, null, null);
    }

    @Test
    public void testDefaultConstructor() {
        deviceStateObject = new DeviceStateObject();
        Assert.assertEquals(deviceStateObject.getState(), State.PENDING);
        Assert.assertNull(deviceStateObject.getAccessToken());
        Assert.assertNull(deviceStateObject.getExpiresAt());
    }

    @Test
    public void testVersion100PendingRecord() {
        deviceStateObject = DeviceStateObject.fromJSONObject((JSONObject) JSONValue
                .parse("{\"state\":\"PENDING\",\"client_id\":\"client\",\"interval\":5000,\"last_poll\":1234}"));
        Assert.assertEquals(deviceStateObject.getState(), State.PENDING);
        Assert.assertEquals(deviceStateObject.getClientId(), "client");
        Assert.assertEquals(deviceStateObject.getInterval(), (Long) 5000L);
        Assert.assertEquals(deviceStateObject.getLastPoll(), (Long) 1234L);
        Assert.assertNull(deviceStateObject.getDeviceCodeExpiresAt());
        final DeviceStateObject denied = deviceStateObject.withPoll(2345L, 5000L).withState(State.DENIED, null, null);
        Assert.assertNull(denied.getDeviceCodeExpiresAt());
        Assert.assertFalse(denied.toJSONObject().containsKey("device_code_expires_at"));
    }

    @Test
    public void testVersion100ApprovedRecord() {
        deviceStateObject = DeviceStateObject.fromJSONObject((JSONObject) JSONValue.parse(
                "{\"state\":\"APPROVED\",\"access_token\":\"grant\",\"expires_in\":1000000,"
                        + "\"client_id\":\"client\",\"interval\":5000}"));
        Assert.assertEquals(deviceStateObject.getState(), State.APPROVED);
        Assert.assertEquals(deviceStateObject.getAccessToken(), "grant");
        Assert.assertEquals(deviceStateObject.getExpiresAt(), (Long) 1000000L);
        Assert.assertEquals(deviceStateObject.getClientId(), "client");
        Assert.assertNull(deviceStateObject.getLastPoll());
        Assert.assertNull(deviceStateObject.getDeviceCodeExpiresAt());
    }

}
