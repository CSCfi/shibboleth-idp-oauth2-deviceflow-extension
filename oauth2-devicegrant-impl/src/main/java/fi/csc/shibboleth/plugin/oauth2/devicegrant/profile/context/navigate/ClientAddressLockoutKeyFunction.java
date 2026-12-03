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

import java.util.function.Function;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

import org.opensaml.profile.context.ProfileRequestContext;

import jakarta.servlet.http.HttpServletRequest;
import net.shibboleth.shared.logic.Constraint;
import net.shibboleth.shared.primitive.NonnullSupplier;
import net.shibboleth.shared.servlet.HttpServletSupport;

/**
 * A function to generate a key for lockout storage. This effectively defines
 * the scope of the lockout; the key is the client IP address, so the lockout
 * affects all user code attempts from that client IP.
 */
public class ClientAddressLockoutKeyFunction implements Function<ProfileRequestContext, String> {

    /** Supplier for the Servlet request to pull client ip from. **/
    @Nullable
    private NonnullSupplier<HttpServletRequest> httpRequestSupplier;

    /**
     * Set the Supplier for the servlet request to read from.
     * 
     * @param requestSupplier servlet request Supplier
     */
    public void setHttpServletRequestSupplier(@Nonnull final NonnullSupplier<HttpServletRequest> requestSupplier) {
        httpRequestSupplier = Constraint.isNotNull(requestSupplier, "HttpServletRequest supplier cannot be null");
    }

    /** {@inheritDoc} */
    @Override
    @Nullable
    public String apply(@Nullable final ProfileRequestContext profileRequestContext) {
        if (profileRequestContext == null || httpRequestSupplier == null) {
            return null;
        }
        final HttpServletRequest request = httpRequestSupplier.get();
        if (request == null) {
            return null;
        }
        final String ipAddr = HttpServletSupport.getRemoteAddr(request);
        if (ipAddr == null || ipAddr.isEmpty()) {
            return null;
        }
        return ipAddr;
    }
}
