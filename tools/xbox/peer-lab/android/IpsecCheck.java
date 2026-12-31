package org.droiddeck.peer;

import android.app.Instrumentation;
import android.content.Context;
import android.net.*;
import android.os.Bundle;
import java.net.*;
import java.io.*;
import java.security.SecureRandom;
import java.util.Arrays;

/** Android-only capability check. No Xbox traffic, external addresses or persistent keys. */
public final class IpsecCheck extends Instrumentation {
    @Override public void onCreate(Bundle args) { start(); }
    @Override public void onStart() {
        Bundle result = new Bundle();
        int passed = 0;
        for (String addr : new String[]{"127.0.0.1", "::1"}) {
            try {
                test(getTargetContext(), InetAddress.getByName(addr));
                result.putString(addr, "IPsec applied, protected round trip verified, plaintext rejected");
                passed++;
            } catch (Exception e) {
                result.putString(addr, e.getClass().getSimpleName()+": "+e.getMessage());
            }
        }
        if (new File(getTargetContext().getFilesDir(),"once").exists()) {
            try {
                lan(getTargetContext());
                result.putString("lan","32 protected exchanges, idle expiry, fresh association, close and hard expiry verified");
            } catch(Exception e) {
                result.putString("lan",e.getClass().getSimpleName()+": "+e.getMessage());
                passed=0;
            }
        }
        finish(passed==2 ? -1 : 0, result);
    }

    private static IpSecTransform create(Context context, InetAddress src,
                                         IpSecManager.SecurityParameterIndex spi) throws Exception {
        byte[] material = new byte[20];
        new SecureRandom().nextBytes(material);
        try {
            IpSecAlgorithm gcm = new IpSecAlgorithm(IpSecAlgorithm.AUTH_CRYPT_AES_GCM, material, 128);
            return new IpSecTransform.Builder(context).setAuthenticatedEncryption(gcm)
                    .buildTransportModeTransform(src, spi);
        } finally { Arrays.fill(material, (byte)0); }
    }
    private static void test(Context context, InetAddress local) throws Exception {
        IpSecManager mgr = context.getSystemService(IpSecManager.class);
        if (mgr == null) throw new IOException("Missing IPsec service");
        try (DatagramSocket a = new DatagramSocket(0, local);
             DatagramSocket b = new DatagramSocket(0, local);
             IpSecManager.SecurityParameterIndex spiA = mgr.allocateSecurityParameterIndex(local);
             IpSecManager.SecurityParameterIndex spiB = mgr.allocateSecurityParameterIndex(local);
             IpSecTransform ab = create(context, local, spiA);
             IpSecTransform ba = create(context, local, spiB)) {
            a.connect(b.getLocalSocketAddress());
            b.connect(a.getLocalSocketAddress());
            a.setSoTimeout(1500);
            b.setSoTimeout(1500);
            mgr.applyTransportModeTransform(b, IpSecManager.DIRECTION_IN, ab);
            mgr.applyTransportModeTransform(a, IpSecManager.DIRECTION_OUT, ab);
            mgr.applyTransportModeTransform(a, IpSecManager.DIRECTION_IN, ba);
            mgr.applyTransportModeTransform(b, IpSecManager.DIRECTION_OUT, ba);
            exchange(a,b);
            exchange(b,a);
            mgr.removeTransportModeTransforms(a);
            b.setSoTimeout(500);
            try { exchange(a,b); }
            catch (SocketTimeoutException expected) { return; }
            throw new IOException("Plaintext accepted by protected socket");
        }
    }
    private static void exchange(DatagramSocket from, DatagramSocket to) throws IOException {
        byte[] bytes = new byte[100];
        new SecureRandom().nextBytes(bytes);
        from.send(new DatagramPacket(bytes,bytes.length));
        DatagramPacket p = new DatagramPacket(new byte[128],128);
        to.receive(p);
        if (!Arrays.equals(bytes, Arrays.copyOf(p.getData(),p.getLength())))
            throw new IOException("Datagram mismatch");
    }
    private static void lan(Context ctx) throws Exception {
        java.io.File cfg = new java.io.File(ctx.getFilesDir(),"once");
        try (BufferedReader in = new BufferedReader(new FileReader(cfg))) {
            if (!cfg.delete()) throw new IOException("cleanup");
            InetAddress here=InetAddress.getByName(in.readLine()), there=InetAddress.getByName(in.readLine());
            int a=Integer.parseInt(in.readLine()), b=Integer.parseInt(in.readLine());
            int c=Integer.parseInt(in.readLine()), d=Integer.parseInt(in.readLine());
            for (int generation = 0; generation < 3; generation++) {
                int s1=Integer.parseInt(in.readLine()), s2=Integer.parseInt(in.readLine());
                byte[] rx=android.util.Base64.decode(in.readLine(),0);
                byte[] tx=android.util.Base64.decode(in.readLine(),0);
                try (AndroidEspChannel peer=new AndroidEspChannel(ctx,new InetSocketAddress(here,a),
                             new InetSocketAddress(there,b),c,d,s1,s2,rx,tx,generation==2 ? 450 : 30000)) {
                    if (peer.state()!=AndroidEspChannel.State.WAITING_FOR_PEER) throw new IOException("early active");
                    try { peer.send(new byte[1]); throw new IOException("early send"); }
                    catch (IllegalStateException expected) { }
                    if (generation==2) {
                        // No receive or send should be necessary to release an abandoned pair.
                        long end = android.os.SystemClock.elapsedRealtime()+2500;
                        while (peer.state()!=AndroidEspChannel.State.EXPIRED &&
                               android.os.SystemClock.elapsedRealtime()<end) Thread.sleep(25);
                        if (peer.state()!=AndroidEspChannel.State.EXPIRED) throw new IOException("hard expiry");
                        continue;
                    }
                    for(int i=0;i<16;i++) {
                        byte[] data=peer.receive(i==0 ? 12000 : 3500);
                        if (peer.state()!=AndroidEspChannel.State.ACTIVE || data.length!=100 ||
                            data[0]!=(byte)(16*generation+i)) throw new IOException("unexpected sequence");
                        data[1]++;
                        peer.send(data);
                    }
                    if (generation == 0) {
                        try { peer.receive(700); throw new IOException("unexpected extra packet"); }
                        catch (SocketTimeoutException expected) { }
                        if (peer.state()!=AndroidEspChannel.State.EXPIRED) throw new IOException("expiry");
                    } else {
                        peer.close();
                        peer.close();
                        if (peer.state()!=AndroidEspChannel.State.CLOSED) throw new IOException("close");
                    }
                    try { peer.send(new byte[1]); throw new IOException("late send"); }
                    catch (SocketException expected) { }
                } finally { Arrays.fill(rx,(byte)0); Arrays.fill(tx,(byte)0); }
            }
        }
    }
}
