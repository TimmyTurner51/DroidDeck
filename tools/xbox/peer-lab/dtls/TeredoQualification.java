package org.droiddeck.peer;

import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ArrayBlockingQueue;

/** Bounded RFC 4380 solicitation and refresh. Nonce correlation is not peer authentication. */
public final class TeredoQualification implements Closeable {
    private static final SecureRandom RANDOM = new SecureRandom();
    static final String HOST = "win1910.ipv6.microsoft.com";
    final DatagramSocket socket;
    private final byte[] link = new byte[16];
    private final InetAddress server, alternate;
    private byte[] mapping;
    private volatile long refreshBy;
    private volatile int renewals;
    private InetSocketAddress peer;
    private Thread reader;
    private final ArrayBlockingQueue<DatagramPacket> inbox = new ArrayBlockingQueue<>(64);
    private final int flags=RANDOM.nextInt() & 0x3cff;

    public TeredoQualification(InetAddress local) throws IOException {
        server = resolve(HOST);
        alternate = resolve("win10.ipv6.microsoft.com");
        if (alternate.equals(server)) throw new IOException("Distinct server required");
        RANDOM.nextBytes(link);
        Arrays.fill(link, 0, 8, (byte)0);
        link[0]=(byte)0xfe;
        link[1]=(byte)0x80;
        link[8]&=0x3c;
        socket=new DatagramSocket(new InetSocketAddress(local,0));
    }

    private static InetAddress resolve(String host) throws IOException {
        for (InetAddress ip : InetAddress.getAllByName(host)) {
            if (ip instanceof Inet4Address && !ip.isSiteLocalAddress() && !ip.isLoopbackAddress() &&
                    !ip.isLinkLocalAddress() && !ip.isMulticastAddress() && !ip.isAnyLocalAddress()) return ip;
        }
        throw new UnknownHostException("No public IPv4 service address");
    }

    static int checksum(byte[] buf,int start,int length) {
        int sum=58+length-40;
        for(int i=start+8;i<start+length;i+=2)
            sum+=((buf[i]&255)<<8)+(i+1<start+length ? buf[i+1]&255 : 0);
        while((sum>>>16)!=0) sum=(sum&65535)+(sum>>>16);
        return ~sum&65535;
    }

    static byte[] request(byte[] source,byte[] nonce) {
        ByteBuffer b=ByteBuffer.allocate(61);
        b.putInt(0x00010000).put(nonce).put((byte)0);
        b.putInt(0x60000000).putShort((short)8).put((byte)58).put((byte)255);
        b.put(source).putLong(0xff02000000000000L).putLong(2);
        b.putInt(0x85000000).putInt(0);
        b.putShort(55,(short)checksum(b.array(),13,48));
        return b.array();
    }

    static boolean same(byte[] data,int offset,byte[] expected) {
        for(int i=0;i<expected.length;i++) if(data[offset+i]!=expected[i]) return false;
        return true;
    }

    static byte[] parse(byte[] packet,byte[] nonce,byte[] link,byte[] primary) throws IOException {
        if(packet.length<21+56 || packet.length>21+1280) throw new IOException("size");
        ByteBuffer b=ByteBuffer.wrap(packet);
        if(b.getInt(0)!=0x00010000 || !same(packet,4,nonce) || packet[12]!=0)
            throw new IOException("nonce or confirmation");
        if(b.getShort(13)!=0 || b.getShort(15)==-1) throw new IOException("origin");
        int base=21;
        if((packet[base]&0xf0)!=0x60 || (b.getShort(base+4)&65535)!=packet.length-base-40 ||
           packet[base+6]!=58 || packet[base+7]!=-1 || packet[base+8]!=(byte)0xfe ||
           (packet[base+9]&0xc0)!=0x80 || !same(packet,base+24,link) ||
           b.getShort(base+40)!=(short)0x8600) throw new IOException("RA header");
        if(checksum(packet,base,packet.length-base)!=0) throw new IOException("checksum");
        int prefixes=0;
        for(int i=base+56;i<packet.length;) {
            if(i+2>packet.length) throw new IOException("option");
            int size=8*(packet[i+1]&255);
            if(size==0 || size>packet.length-i) throw new IOException("length");
            if(packet[i]==3) {
                if(size!=32 || packet[i+2]!=64 || b.getInt(i+16)!=0x20010000 ||
                        !same(packet,i+20,primary)) throw new IOException("prefix");
                prefixes++;
            }
            i+=size;
        }
        if(prefixes!=1) throw new IOException("prefix count");
        return Arrays.copyOfRange(packet,15,21);
    }

    byte[] observe(InetAddress target) throws IOException {
        for(int attempt=1;attempt<=3;attempt++) {
            byte[] nonce=new byte[8];
            RANDOM.nextBytes(nonce);
            byte[] payload=request(link,nonce);
            socket.send(new DatagramPacket(payload,payload.length,target,3544));
            long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(4);
            while(true) {
                long left=deadline-System.nanoTime();
                if(left<=0) break;
                socket.setSoTimeout((int)Math.max(1,TimeUnit.NANOSECONDS.toMillis(left)));
                DatagramPacket p=new DatagramPacket(new byte[1400],1400);
                try { socket.receive(p); } catch(SocketTimeoutException ex) { break; }
                if (!p.getAddress().equals(target) || p.getPort()!=3544) {
                    route(p);
                    continue;
                }
                try { return parse(Arrays.copyOf(p.getData(),p.getLength()),nonce,link,target.getAddress()); }
                catch(IOException e) { System.out.println("Discarded RA: "+e.getMessage()); }
            }
            System.out.println("No valid RA on attempt "+attempt);
        }
        throw new SocketTimeoutException("No matching Teredo advertisement");
    }

    void qualify() throws IOException {
        mapping=null;
        byte[] a=observe(server);
        System.out.println("Validated primary");
        byte[] b=observe(alternate);
        System.out.println("Validated alternate");
        if (!Arrays.equals(a,b)) throw new IOException("Endpoint-dependent mapping");
        mapping=a;
        refreshBy=System.nanoTime()+TimeUnit.SECONDS.toNanos(30);
    }

    private void route(DatagramPacket packet) {
        if (peer!=null && peer.equals(packet.getSocketAddress())) inbox.offer(packet);
    }

    synchronized void maintain(InetSocketAddress endpoint) throws IOException {
        address();
        if (reader!=null) throw new IOException("Already running");
        peer=endpoint;
        reader=new Thread(this::runReader,"Teredo maintenance");
        reader.setDaemon(true);
        reader.start();
    }

    private void runReader() {
        try {
            while (!socket.isClosed()) {
                long wait=refreshBy-System.nanoTime()-TimeUnit.SECONDS.toNanos(12);
                if (wait<=0) {
                    refresh();
                    renewals++;
                    continue;
                }
                socket.setSoTimeout((int)Math.max(1,TimeUnit.NANOSECONDS.toMillis(wait)));
                DatagramPacket p=new DatagramPacket(new byte[1400],1400);
                try { socket.receive(p); route(p); }
                catch (SocketTimeoutException ignored) { continue; }
            }
        } catch (IOException failure) {
            if (!socket.isClosed()) System.out.println("STOP maintenance-"+failure.getClass().getSimpleName());
        } finally {
            close();
        }
    }

    int renewals() { return renewals; }

    DatagramPacket receive(int millis) throws IOException {
        long end=System.nanoTime()+TimeUnit.MILLISECONDS.toNanos(millis);
        while (true) {
            address();
            long left=end-System.nanoTime();
            if (left<=0) return null;
            try {
                DatagramPacket packet=inbox.poll(Math.min(left,250000000L),TimeUnit.NANOSECONDS);
                if (packet!=null) {
                    address();
                    return packet;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new InterruptedIOException();
            }
        }
    }

    private void refresh() throws IOException {
        if (mapping==null || System.nanoTime()-refreshBy>=0) {
            throw new IOException("Stale mapping");
        }
        byte[] previous=mapping;
        byte[] fresh=observe(server);
        checkedRefresh(previous,fresh,refreshBy,System.nanoTime());

        refreshBy=System.nanoTime()+TimeUnit.SECONDS.toNanos(30);
    }

    static void checkedRefresh(byte[] previous,byte[] fresh,long deadline,long now) throws IOException {
        if (now-deadline>=0) throw new IOException("Refresh expired");
        if (!Arrays.equals(previous,fresh)) throw new IOException("Mapping changed");
    }

    synchronized byte[] address() throws IOException {
        if (socket.isClosed() || mapping==null || System.nanoTime()-refreshBy>=0) throw new IOException("Unqualified");
        return ByteBuffer.allocate(16).putInt(0x20010000).put(server.getAddress())
                .putShort((short)flags).put(mapping).array();
    }
    public synchronized void close() { mapping=null; socket.close(); inbox.clear(); }

    public static void main(String[] args) throws Exception {
        try(TeredoQualification probe=new TeredoQualification(InetAddress.getByName(args[0]))) {
            probe.qualify();
            System.out.println("Stable across both endpoints");
        } catch(IOException e) { System.out.println("Unavailable: "+e.getClass().getSimpleName()); System.exit(2); }
    }
}
