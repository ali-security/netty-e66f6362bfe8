/*
 * Copyright 2026 The Netty Project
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

import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.handler.codec.DecoderException;
import io.netty.util.concurrent.Future;
import io.netty.util.concurrent.ImmediateEventExecutor;
import io.netty.util.internal.StringUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.hamcrest.CoreMatchers.instanceOf;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class SslClientHelloHandlerTest {

    // A TLS 1.2 ClientHello (server_name "netty.io") whose record header is split over two writes: the first part
    // holds the first four bytes of the record header, the second part the last byte of the record header followed
    // by the whole handshake message.
    private static final String TLS_CLIENT_HELLO_HEX_PART1 = "16030100";
    private static final String TLS_CLIENT_HELLO_HEX_PART2 = "40" +
            // HandshakeType client_hello(1) + length (60)
            "0100003c" +
            // ProtocolVersion TLS 1.2
            "0303" +
            // Random
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
            // SessionID (empty)
            "00" +
            // CipherSuites: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            "0002c02f" +
            // CompressionMethods: null
            "0100" +
            // Extensions: server_name "netty.io"
            "0011" + "0000000d000b0000086e657474792e696f";

    @Test
    public void testLeadingZeroLengthHandshakeRecordFailsClosed() {
        // A zero-length TLS handshake record: content type = handshake (0x16), version 3.3, length = 0.
        // It is followed by a real ClientHello, which some TLS implementations would still process.
        assertZeroLengthHandshakeRecordFailsClosed("1603030000", TLS_CLIENT_HELLO_HEX_PART1,
                TLS_CLIENT_HELLO_HEX_PART2);
    }

    @Test
    public void testInterleavedZeroLengthHandshakeRecordFailsClosed() {
        // Fragment the ClientHello handshake message over two records and put a zero-length handshake record
        // in between them.
        String handshake = TLS_CLIENT_HELLO_HEX_PART2.substring(2);
        String firstFragment = handshake.substring(0, 20);
        String secondFragment = handshake.substring(20);
        assertZeroLengthHandshakeRecordFailsClosed(
                "160301" + String.format("%04x", firstFragment.length() / 2) + firstFragment,
                "1603030000",
                "160301" + String.format("%04x", secondFragment.length() / 2) + secondFragment);
    }

    private static void assertZeroLengthHandshakeRecordFailsClosed(final String... chunks) {
        final AtomicBoolean lookupCalled = new AtomicBoolean();
        final AtomicReference<SniCompletionEvent> eventRef = new AtomicReference<SniCompletionEvent>();

        final EmbeddedChannel ch = new EmbeddedChannel(new AbstractSniHandler<Object>() {
            @Override
            protected Future<Object> lookup(ChannelHandlerContext ctx, String hostname) {
                lookupCalled.set(true);
                return ImmediateEventExecutor.INSTANCE.newSucceededFuture(new Object());
            }

            @Override
            protected void onLookupComplete(ChannelHandlerContext ctx, String hostname,
                                            Future<Object> future) {
                // no-op
            }
        }, new ChannelInboundHandlerAdapter() {
            @Override
            public void userEventTriggered(ChannelHandlerContext ctx, Object evt) {
                if (evt instanceof SniCompletionEvent) {
                    eventRef.set((SniCompletionEvent) evt);
                }
            }
        });

        try {
            DecoderException e = assertThrows(DecoderException.class, new Executable() {
                @Override
                public void execute() {
                    for (String chunk : chunks) {
                        ch.writeInbound(Unpooled.wrappedBuffer(StringUtil.decodeHexDump(chunk)));
                    }
                }
            });
            assertThat(e.getCause(), instanceOf(NotSslRecordException.class));
            assertFalse(ch.isActive());
        } finally {
            ch.finishAndReleaseAll();
        }

        assertFalse(lookupCalled.get(), "Expected no context selection");
        assertNotNull(eventRef.get());
        assertThat(eventRef.get().cause(), instanceOf(NotSslRecordException.class));
    }

    @Test
    public void testManyZeroLengthHandshakeRecordsAreNotBuffered() {
        final AtomicBoolean lookupCalled = new AtomicBoolean();
        AbstractSniHandler<Object> handler = new AbstractSniHandler<Object>() {
            @Override
            protected Future<Object> lookup(ChannelHandlerContext ctx, String hostname) {
                lookupCalled.set(true);
                return ImmediateEventExecutor.INSTANCE.newSucceededFuture(new Object());
            }

            @Override
            protected void onLookupComplete(ChannelHandlerContext ctx, String hostname,
                                            Future<Object> future) {
                // no-op
            }
        };
        final EmbeddedChannel ch = new EmbeddedChannel(handler);

        final byte[] records = new byte[5 * 200000];
        for (int i = 0; i < records.length; i += 5) {
            records[i] = SslUtils.SSL_CONTENT_TYPE_HANDSHAKE;
            records[i + 1] = 3;
            records[i + 2] = 3;
        }
        try {
            assertThrows(DecoderException.class, new Executable() {
                @Override
                public void execute() {
                    ch.writeInbound(Unpooled.wrappedBuffer(records));
                }
            });
            assertFalse(ch.isActive());
            assertFalse(lookupCalled.get());
        } finally {
            ch.finishAndReleaseAll();
        }
    }
}
