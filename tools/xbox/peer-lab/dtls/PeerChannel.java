package org.droiddeck.peer;

import java.io.Closeable;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.tls.*;
import org.bouncycastle.tls.crypto.impl.bc.BcTlsCrypto;

/** One connected UDP flow. Test identities only, no Xbox credentials or WinRT Ready state. */
public final class PeerChannel implements Closeable {
    public enum State { BOUND, CONNECTING, AUTHENTICATED, CLOSED }
    private static final int HANDSHAKE_MS = 8000;
    private static final byte[] LABEL = {68, 68, 45, 76, 65, 66, 1};
    private final DatagramSocket udp;
    private final TeredoQualification qualification;
    private DTLSTransport transport;
    private volatile State state = State.BOUND;

    public PeerChannel(InetSocketAddress local) throws IOException {
        if (local.isUnresolved() || local.getAddress().isAnyLocalAddress())
            throw new IllegalArgumentException("An explicit local interface is required");
        qualification=null;
        udp = new DatagramSocket(local);
    }

    PeerChannel(TeredoQualification qualified) throws IOException {
        qualified.address();
        qualification=qualified;
        udp=qualified.socket;
    }

    public State state() { return state; }
    public int port() { return udp.getLocalPort(); }

    private static int[] suites() {
        return new int[]{ CipherSuite.TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 };
    }

    /** The caller provisions the same random, single-use 256-bit secret at both peers. */
    public synchronized void establish(InetSocketAddress peer, boolean accept, byte[] secret)
            throws IOException {
        establish(peer, accept, secret, false);
    }
    synchronized void establish(InetSocketAddress peer, boolean accept, byte[] secret, boolean directLab)
            throws IOException {
        establish(peer,accept,secret,directLab,null,null);
    }

    synchronized void establish(InetSocketAddress peer, boolean accept, byte[] secret,
                                boolean directLab, byte[] here, byte[] there) throws IOException {
        if (state != State.BOUND) throw new IllegalStateException();
        if (secret.length != 32 || peer.isUnresolved() || peer.getPort() == 0 ||
                peer.getAddress().isAnyLocalAddress() || peer.getAddress().isMulticastAddress())
            throw new IllegalArgumentException();
        state = State.CONNECTING;
        byte[] key = secret.clone();
        try {
            if (!directLab) udp.connect(peer);
            DatagramTransport raw = directLab ? new TeredoLabTransport(udp, peer, accept, here, there, qualification) : new UDPTransport(udp, 1280);
            BcTlsCrypto crypto = new BcTlsCrypto(new SecureRandom());
            if (accept) {
                TlsPSKIdentityManager ids = new TlsPSKIdentityManager() {
                    public byte[] getHint() { return null; }
                    public byte[] getPSK(byte[] id) {
                        return Arrays.equals(id, LABEL) ? key.clone() : null;
                    }
                };
                transport = new DTLSServerProtocol().accept(new PSKTlsServer(crypto, ids) {
                    protected ProtocolVersion[] getSupportedVersions() { return ProtocolVersion.DTLSv12.only(); }
                    protected int[] getSupportedCipherSuites() { return suites(); }
                    public int getHandshakeTimeoutMillis() { return HANDSHAKE_MS; }
                }, raw);
            } else {
                transport = new DTLSClientProtocol().connect(new PSKTlsClient(crypto, LABEL.clone(), key) {
                    protected ProtocolVersion[] getSupportedVersions() { return ProtocolVersion.DTLSv12.only(); }
                    protected int[] getSupportedCipherSuites() { return suites(); }
                    public int getHandshakeTimeoutMillis() { return HANDSHAKE_MS; }
                }, raw);
            }
            state = State.AUTHENTICATED;
        } finally {
            Arrays.fill(key, (byte)0);
            if (state != State.AUTHENTICATED) close();
        }
    }
    public synchronized void send(byte[] data) throws IOException {
        if (state != State.AUTHENTICATED) throw new IllegalStateException();
        if (data.length > transport.getSendLimit()) throw new IllegalArgumentException();
        try { transport.send(data, 0, data.length); }
        catch (IOException e) { close(); throw e; }
    }
    public synchronized byte[] receive(int timeoutMs) throws IOException {
        if (state != State.AUTHENTICATED) throw new IllegalStateException();
        if (timeoutMs <= 0) throw new IllegalArgumentException();
        byte[] data = new byte[transport.getReceiveLimit()];
        try {
            int n = transport.receive(data, 0, data.length, timeoutMs);
            if (n < 0) throw new java.net.SocketTimeoutException();
            return Arrays.copyOf(data, n);
        } catch (IOException e) { close(); throw e; }
    }
    public synchronized void close() {
        if (state == State.CLOSED) return;
        state = State.CLOSED;
        try { if (transport != null) transport.close(); }
        catch (IOException ignored) { }
        finally { udp.close(); transport = null; }
    }
}
