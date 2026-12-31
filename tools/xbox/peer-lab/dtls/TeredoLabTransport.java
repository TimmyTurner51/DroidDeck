package org.droiddeck.peer;

import java.io.IOException;
import java.net.*;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import org.bouncycastle.tls.DatagramTransport;

/** Direct, pinned lab peers only. No routing, relay or discovery. */
final class TeredoLabTransport implements DatagramTransport {
    static final int MTU = 1280;
    private final DatagramSocket udp;
    private final TeredoQualification qualification;
    private final InetSocketAddress peer;
    private final byte[] here, there;
    private final int src, dst;
    private final boolean responder, simultaneous;
    static final class BubbleTimeout extends SocketTimeoutException {
        private static final long serialVersionUID = 1L;
    }
    private boolean confirmed;
    private int replies;

    // Documentation prefixes for the synthetic server and both NAT mappings.
    static byte[] address(int port) {
        return ByteBuffer.allocate(16).putInt(0x20010000).putInt(0xc0000201)
                .putShort((short)0).putShort((short)~port).putInt(~0xc6336401).array();
    }

    TeredoLabTransport(DatagramSocket socket, InetSocketAddress target, boolean accept, byte[] srcAddress, byte[] dstAddress, TeredoQualification q) throws IOException {
        qualification=q;
        udp = socket;
        peer = target;
        responder = accept;
        simultaneous = srcAddress!=null && !local(peer.getAddress());

        if (srcAddress==null && dstAddress==null) {
            if (!local(udp.getLocalAddress()) || !local(peer.getAddress()))
                throw new IOException("Synthetic mappings require private endpoints");
            here = address(accept ? 42001 : 42002);
            there = address(accept ? 42002 : 42001);
        } else {
            here = srcAddress.clone();
            there = dstAddress.clone();
        }
        if (q!=null) q.maintain(peer);
        src = accept ? 52001 : 52002;
        dst = accept ? 52002 : 52001;
        if (accept && !simultaneous) {
            awaitBubble(7500);
        } else {
            for (int i = 0; i < 3 && !confirmed; ++i) {
                bubble();
                awaitBubble(2000);
            }
        }
        if (!confirmed) throw new BubbleTimeout();
    }

    private static boolean local(InetAddress addr) {
        return addr instanceof Inet4Address && (addr.isSiteLocalAddress() || addr.isLoopbackAddress());
    }
    private byte[] header(int next, int length) {
        return ByteBuffer.allocate(40+length).putInt(0x60000000).putShort((short)length)
                .put((byte)next).put((byte)64).put(here).put(there).array();
    }
    private void bubble() throws IOException {
        byte[] packet = header(59,0);
        if (qualification!=null) qualification.address();
        udp.send(new DatagramPacket(packet,packet.length,peer));
    }
    private void awaitBubble(int ms) throws IOException {
        read(null,0,0,ms);
    }
    public int getReceiveLimit() { return MTU-48; }
    public int getSendLimit() { return MTU-48; }
    public void close() { udp.close(); }

    private static int u16(byte[] buf, int off) {
        return ((buf[off]&255)<<8) | (buf[off+1]&255);
    }
    static int checksum(byte[] frame) {
        int sum = frame.length-40+17;
        for (int i=8; i+1<frame.length; i+=2) sum+=u16(frame,i);
        if ((frame.length&1)!=0) sum+=(frame[frame.length-1]&255)<<8;
        while ((sum>>>16)!=0) sum=(sum&65535)+(sum>>>16);
        return (~sum)&65535;
    }
    public void send(byte[] data,int offset,int len) throws IOException {
        if (!confirmed || len<1 || len>getSendLimit()) throw new IOException("Invalid frame");
        byte[] frame=header(17,8+len);
        ByteBuffer b=ByteBuffer.wrap(frame);
        b.position(40);
        b.putShort((short)src).putShort((short)dst).putShort((short)(len+8))
                .putShort((short)0).put(data,offset,len);
        int check=checksum(frame);
        b.putShort(46,(short)(check==0 ? 65535 : check));
        if (qualification!=null) qualification.address();
        udp.send(new DatagramPacket(frame,frame.length,peer));
    }
    public int receive(byte[] buf,int off,int len,int wait) throws IOException {
        return read(buf,off,len,wait>0 ? wait : 8000);
    }
    private int read(byte[] buf,int off,int len,int wait) throws IOException {
        long deadline=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(wait);
        byte[] raw=new byte[MTU+1];
        while (true) {
            long left=deadline-System.nanoTime();
            if (left<=0) return -1;
            int timeout=(int)Math.max(1,TimeUnit.NANOSECONDS.toMillis(left));
            DatagramPacket packet;
            if (qualification!=null) {
                packet=qualification.receive(timeout);
                if (packet==null) return -1;
                raw=packet.getData();
            } else {
                udp.setSoTimeout(timeout);
                packet=new DatagramPacket(raw,raw.length);
                try { udp.receive(packet); } catch (SocketTimeoutException expired) { return -1; }
            }
            if (!peer.equals(packet.getSocketAddress())) continue;
            int n=packet.getLength();
            if (n<40 || n>MTU || (raw[0]&0xf0)!=0x60 || u16(raw,4)!=n-40 || raw[7]==0 ||
                    !Arrays.equals(there,Arrays.copyOfRange(raw,8,24)) ||
                    !Arrays.equals(here,Arrays.copyOfRange(raw,24,40))) continue;
            if (n==40 && raw[6]==59) {
                if ((responder && replies<3) || (simultaneous && !confirmed)) { bubble(); replies++; }
                confirmed=true;
                if (buf==null) return 0;
                continue;
            }
            if (buf==null || n<=48 || n-48>len || raw[6]!=17 || u16(raw,40)!=dst ||
                    u16(raw,42)!=src || u16(raw,44)!=n-40 || u16(raw,46)==0 ||
                    checksum(Arrays.copyOf(raw,n))!=0) continue;
            System.arraycopy(raw,48,buf,off,n-48);
            return n-48;
        }
    }
}
