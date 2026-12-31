package org.droiddeck.peer;

import android.content.Context;
import android.net.*;
import java.net.*;
import java.io.*;
import java.util.Arrays;
import java.util.Timer;
import java.util.TimerTask;
import android.os.SystemClock;

/** A single connected UDP socket with independent inbound/outbound transport SAs.
 * Caller must have authenticated the peer and obtained fresh parameters out of band.
 * No automatic fallback, IKE, rekey, routing changes or Xbox authorization. */
public final class AndroidEspChannel implements AutoCloseable {
    private DatagramSocket socket;
    private IpSecManager.UdpEncapsulationSocket tunnel;
    private IpSecManager.SecurityParameterIndex inbound, outbound;
    private IpSecTransform rx, tx;
    public enum State { INSTALLING, WAITING_FOR_PEER, ACTIVE, EXPIRED, CLOSED }
    private State state = State.INSTALLING;
    private int remaining = 64;
    private long deadline;
    private Timer timer;

    public synchronized State state() { return state; }

    public AndroidEspChannel(Context ctx, InetSocketAddress local, InetSocketAddress remote,
                             int encapPort, int peerEncapPort, int localSpi, int peerSpi,
                             byte[] rxKey, byte[] txKey) throws Exception {
        this(ctx,local,remote,encapPort,peerEncapPort,localSpi,peerSpi,rxKey,txKey,30000);
    }

    AndroidEspChannel(Context ctx, InetSocketAddress local, InetSocketAddress remote,
                             int encapPort, int peerEncapPort, int localSpi, int peerSpi,
                             byte[] rxKey, byte[] txKey, int lifetimeMs) throws Exception {
        if (lifetimeMs < 100 || lifetimeMs > 30000) throw new IllegalArgumentException("lifetime");
        InetAddress here = local.getAddress(), there = remote.getAddress();
        if (!(here instanceof Inet4Address) || !(there instanceof Inet4Address) ||
                !here.isSiteLocalAddress() || !there.isSiteLocalAddress() ||
                rxKey.length != 20 || txKey.length != 20 || Arrays.equals(rxKey,txKey) ||
                localSpi < 256 || peerSpi < 256 || localSpi == peerSpi ||
                encapPort < 1024 || peerEncapPort < 1024 || local.getPort() < 1024 || remote.getPort() < 1024)
            throw new IllegalArgumentException("Invalid lab parameters");
        IpSecManager mgr = ctx.getSystemService(IpSecManager.class);
        if (mgr == null) throw new IOException("Missing IPsec service");
        boolean ok = false;
        try {
            tunnel = mgr.openUdpEncapsulationSocket(encapPort);
            inbound = mgr.allocateSecurityParameterIndex(here,localSpi);
            outbound = mgr.allocateSecurityParameterIndex(there,peerSpi);
            rx = transform(ctx,there,inbound,peerEncapPort,rxKey);
            tx = transform(ctx,here,outbound,peerEncapPort,txKey);
            socket = new DatagramSocket(local);
            socket.connect(remote);
            mgr.applyTransportModeTransform(socket,IpSecManager.DIRECTION_IN,rx);
            mgr.applyTransportModeTransform(socket,IpSecManager.DIRECTION_OUT,tx);
            synchronized (this) {
                state = State.WAITING_FOR_PEER;
                deadline = SystemClock.elapsedRealtime() + lifetimeMs;
                timer = new Timer("peer-lab-expiry", true);
                timer.schedule(new TimerTask() {
                    @Override public void run() {
                        synchronized (AndroidEspChannel.this) {
                            if (socket != null) socket.close(); // interrupt any receive
                            try { finish(State.EXPIRED); }
                            catch (IOException ignored) { /* Already unavailable. */ }
                        }
                    }
                }, lifetimeMs);
            }
            ok = true;
        } finally { if (!ok) close(); }
    }
    private IpSecTransform transform(Context context, InetAddress src,
             IpSecManager.SecurityParameterIndex spi,int port,byte[] key) throws Exception {
        IpSecAlgorithm gcm = new IpSecAlgorithm(IpSecAlgorithm.AUTH_CRYPT_AES_GCM,key,128);
        return new IpSecTransform.Builder(context).setIpv4Encapsulation(tunnel,port)
                .setAuthenticatedEncryption(gcm).buildTransportModeTransform(src,spi);
    }
    private synchronized DatagramSocket live() throws IOException {
        if (socket == null) throw new SocketException("Association inactive");
        if (SystemClock.elapsedRealtime() >= deadline) {
            finish(State.EXPIRED);
            throw new SocketTimeoutException("Association expired");
        }
        return socket;
    }

    /** One receiver. Silence beyond the caller's idle budget retires the entire pair. */
    public byte[] receive(int timeout) throws IOException {
        if (timeout < 1) throw new IllegalArgumentException();
        DatagramSocket current = live();
        DatagramPacket p = new DatagramPacket(new byte[1201],1201);
        try {
            current.setSoTimeout(timeout);
            current.receive(p);
            if (p.getLength()>1200) throw new IOException("Oversize datagram");
            synchronized (this) {
                live();
                state = State.ACTIVE;
                return Arrays.copyOf(p.getData(),p.getLength());
            }
        } catch (IOException failure) {
            finish(failure instanceof SocketTimeoutException ? State.EXPIRED : State.CLOSED);
            throw failure;
        }
    }

    public synchronized void send(byte[] bytes) throws IOException {
        DatagramSocket current = live();
        if (state != State.ACTIVE) throw new IllegalStateException("Awaiting protected peer traffic");
        if (bytes.length>1200) throw new IllegalArgumentException();
        try {
            current.send(new DatagramPacket(bytes,bytes.length));
            if (--remaining == 0) finish(State.EXPIRED);
        } catch (IOException failure) {
            finish(State.CLOSED);
            throw failure;
        }
    }

    private synchronized void finish(State terminal) throws IOException {
        if (state == State.CLOSED || state == State.EXPIRED) return;
        state = terminal;
        if (timer != null) timer.cancel();
        if (socket != null) { socket.close(); socket = null; }
        IOException error = null;
        for (AutoCloseable resource : new AutoCloseable[]{tx,rx,outbound,inbound,tunnel}) {
            if (resource == null) continue;
            try { resource.close(); }
            catch (Exception failure) {
                if (error == null) error = new IOException("Association teardown failed");
                error.addSuppressed(failure);
            }
        }
        if (error != null) throw error;
    }

    @Override public void close() throws IOException { finish(State.CLOSED); }
}
