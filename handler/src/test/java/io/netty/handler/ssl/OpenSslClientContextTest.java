/*
 * Copyright 2016 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.ssl;

import io.netty.buffer.UnpooledByteBufAllocator;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.handler.ssl.util.SelfSignedCertificate;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.internal.EmptyArrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509TrustManager;
import java.io.File;
import java.lang.reflect.Constructor;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.hamcrest.CoreMatchers.containsString;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

public class OpenSslClientContextTest extends SslContextTest  {

    @BeforeAll
    public static void checkOpenSsl() {
        OpenSsl.ensureAvailability();
    }

    @Override
    protected SslContext newSslContext(File crtFile, File keyFile, String pass) throws SSLException {
        return new OpenSslClientContext(crtFile, InsecureTrustManagerFactory.INSTANCE, crtFile, keyFile, pass,
                null, null, IdentityCipherSuiteFilter.INSTANCE, ApplicationProtocolConfig.DISABLED, 0, 0);
    }

    @Test
    public void testPlainTrustManagerFailsClosedWhenEndpointIdentificationEnabled() throws Exception {
        SelfSignedCertificate cert = new SelfSignedCertificate("something.netty.io");
        SslContext sslContext = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL_REFCNT)
                .trustManager(InsecureTrustManagerFactory.INSTANCE)
                .build();
        ReferenceCountedOpenSslEngine engine = (ReferenceCountedOpenSslEngine) sslContext.newEngine(
                UnpooledByteBufAllocator.DEFAULT, "127.0.0.1", 1234);
        try {
            final AtomicBoolean checked = new AtomicBoolean();
            ReferenceCountedOpenSslContext.AbstractCertificateVerifier verifier =
                    newTrustManagerVerifyCallback(new X509TrustManager() {
                        @Override
                        public void checkClientTrusted(X509Certificate[] chain, String authType) {
                            // NOOP
                        }

                        @Override
                        public void checkServerTrusted(X509Certificate[] chain, String authType) {
                            // Trust all certificates.
                            checked.set(true);
                        }

                        @Override
                        public X509Certificate[] getAcceptedIssuers() {
                            return EmptyArrays.EMPTY_X509_CERTIFICATES;
                        }
                    });
            X509Certificate[] chain = { cert.cert() };

            // Without endpoint identification the plain X509TrustManager is used as before.
            verifier.verify(engine, chain, "RSA");
            assertTrue(checked.get());

            // The plain X509TrustManager can not verify that the certificate does not match the peer host, so the
            // verification must fail instead of silently skipping the requested endpoint identification.
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            engine.setSSLParameters(parameters);
            checked.set(false);
            try {
                verifier.verify(engine, chain, "RSA");
                fail("Expected " + CertificateException.class.getSimpleName());
            } catch (CertificateException expected) {
                assertThat(expected.getMessage(), containsString("HTTPS"));
            }
            assertFalse(checked.get());
        } finally {
            ReferenceCountUtil.release(engine);
            ReferenceCountUtil.release(sslContext);
            cert.delete();
        }
    }

    /**
     * The verify callback for a plain {@link X509TrustManager} is only used if the {@link X509TrustManager} could not
     * be wrapped into an {@link javax.net.ssl.X509ExtendedTrustManager} (for example because
     * {@code sun.misc.Unsafe} is not available), which can not be triggered here, so create it directly.
     */
    private static ReferenceCountedOpenSslContext.AbstractCertificateVerifier newTrustManagerVerifyCallback(
            X509TrustManager manager) throws Exception {
        Class<?> clazz = Class.forName(
                ReferenceCountedOpenSslClientContext.class.getName() + "$TrustManagerVerifyCallback");
        Constructor<?> constructor = clazz.getDeclaredConstructor(OpenSslEngineMap.class, X509TrustManager.class);
        constructor.setAccessible(true);
        return (ReferenceCountedOpenSslContext.AbstractCertificateVerifier) constructor.newInstance(null, manager);
    }
}
