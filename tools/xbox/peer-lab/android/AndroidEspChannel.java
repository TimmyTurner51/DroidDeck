package org.droiddeck.peer;

import android.content.Context;
import android.net.*;
import java.net.*;
import java.io.*;
import java.util.Arrays;

/** A single connected UDP socket with independent inbound/outbound transport SAs.
 * Caller must have authenticated the peer and obtained fresh parameters out of band.
 * No automatic fallback, IKE, rekey, routing changes or Xbox authorization. */
public final class AndroidEspChannel implements AutoCloseable {
    private DatagramSocket socket;
    private IpSecManager.UdpEncapsulationSocket tunnel;
    private IpSecManager.SecurityParameterIndex inbound, outbound;
    private IpSecTransform rx, tx;
    private int remaining = 64;

    public AndroidEspChannel(Context ctx, InetSocketAddress local, InetSocketAddress remote,
                             int encapPort, int peerEncapPort, int localSpi, int peerSpi,
                             byte[] rxKey, byte[] txKey) throws Exception {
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
            ok = true;
        } finally { if (!ok) close(); }
    }
    private IpSecTransform transform(Context context, InetAddress src,
             IpSecManager.SecurityParameterIndex spi,int port,byte[] key) throws Exception {
        IpSecAlgorithm gcm = new IpSecAlgorithm(IpSecAlgorithm.AUTH_CRYPT_AES_GCM,key,128);
        return new IpSecTransform.Builder(context).setIpv4Encapsulation(tunnel,port)
                .setAuthenticatedEncryption(gcm).buildTransportModeTransform(src,spi);
    }
    public byte[] receive(int timeout) throws IOException {
        if (socket==null || timeout<1) throw new IllegalStateException();
        socket.setSoTimeout(timeout);
        DatagramPacket p=new DatagramPacket(new byte[1201],1201);
        socket.receive(p);
        if (p.getLength()>1200) throw new IOException("oversize datagram");
        return Arrays.copyOf(p.getData(),p.getLength());
    }
    public void send(byte[] bytes) throws IOException {
        if (socket==null || remaining<=0 || bytes.length>1200) throw new IllegalStateException();
        remaining--;
        socket.send(new DatagramPacket(bytes,bytes.length));
    }
    @Override public void close() throws IOException {
        if (socket!=null) { socket.close(); socket=null; }
        if (tx!=null) tx.close();
        if (rx!=null) rx.close();
        if (outbound!=null) outbound.close();
        if (inbound!=null) inbound.close();
        if (tunnel!=null) tunnel.close();
    }
}
