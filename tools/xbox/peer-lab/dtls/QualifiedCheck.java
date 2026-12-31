package org.droiddeck.peer;

import java.io.*;
import java.net.*;
import java.nio.ByteBuffer;
import java.util.Arrays;

/** Use only with a trusted private controller. The BOUND line contains a network address. */
public final class QualifiedCheck {
    static byte[] decode(String s,int length) throws IOException {
        if(s==null || s.length()!=2*length) throw new IOException("control input");
        byte[] data=new byte[length];
        for(int i=0;i<length;i++) {
            int hi=Character.digit(s.charAt(2*i),16),lo=Character.digit(s.charAt(2*i+1),16);
            if(hi<0 || lo<0) throw new IOException("encoding");
            data[i]=(byte)(hi*16+lo);
        }
        return data;
    }

    static InetSocketAddress endpoint(byte[] here,byte[] there,boolean independent) throws IOException {
        ByteBuffer a=ByteBuffer.wrap(here), b=ByteBuffer.wrap(there);
        int port=(~b.getShort(10))&65535;
        byte[] ip=ByteBuffer.allocate(4).putInt(~b.getInt(12)).array();
        InetAddress outside=InetAddress.getByAddress(ip);
        if(b.getInt(0)!=0x20010000 || (b.getInt(12)!=a.getInt(12))!=independent ||
           (!independent && b.getShort(10)==a.getShort(10)) || port<1024 || outside.isSiteLocalAddress() ||
           outside.isLinkLocalAddress() || outside.isMulticastAddress() ||
           outside.isLoopbackAddress() || outside.isAnyLocalAddress())
            throw new IOException("Unexpected public mappings");
        return new InetSocketAddress(outside,port);
    }

    public static void main(String[] args) {
        try { run(args); }
        catch(Exception e) { System.out.println("STOP "+e.getClass().getSimpleName()); System.exit(2); }
    }

    private static void sleepUntil(long start,long millis) throws InterruptedException {
        long left=millis-(System.nanoTime()-start)/1000000L;
        if(left>0) Thread.sleep(left);
    }

    static void run(String[] args) throws Exception {
        boolean accept=args[0].equals("accept");
        BufferedReader control=new BufferedReader(new InputStreamReader(System.in,"US-ASCII"));
        try(TeredoQualification q=new TeredoQualification(InetAddress.getByName(args[1]))) {
            q.qualify();
            byte[] here=q.address();
            StringBuilder line=new StringBuilder("BOUND "+q.socket.getLocalPort()+" ");
            for(byte value:here) line.append(String.format("%02x",value&255));
            System.out.println(line);
            System.out.flush();
            byte[] there=decode(control.readLine(),16);
            InetSocketAddress peer=endpoint(here,there,args.length==3 && args[2].equals("independent"));
            if(args.length==3 && args[2].equals("lan")) {
                InetAddress local=InetAddress.getByName(control.readLine());
                int port=Integer.parseInt(control.readLine());
                if(!local.isSiteLocalAddress() || port<1024) throw new IOException("Private peer required");
                peer=new InetSocketAddress(local,port);
            }
            byte[] key=decode(control.readLine(),32);
            String policy=control.readLine();
            if (!"SILENT".equals(policy) && !"KEEP".equals(policy)) throw new IOException("Policy");
            try(PeerChannel p=new PeerChannel(q)) {
                try { p.establish(peer,accept,key,true,here,there); }
                finally { Arrays.fill(key,(byte)0); }
                System.out.println("AUTHENTICATED");
                for(int phase=0;phase<2;phase++) {
                    int before=q.renewals();
                    if(phase==1) {
                        if ("SILENT".equals(policy)) {
                            Thread.sleep(65000);
                        } else {
                            long start=System.nanoTime();
                            for(int tick=1;tick<=4;tick++) {
                                sleepUntil(start,tick*15000);
                                byte[] ping={(byte)0xa5,(byte)tick};
                                p.send(ping);
                                if(!Arrays.equals(ping,p.receive(5000)))
                                    throw new IOException("Peer keepalive mismatch");
                            }
                            sleepUntil(start,65000);
                        }
                        if(q.renewals()-before<3 || !Arrays.equals(here,q.address()))
                            throw new IOException("Idle renewals missing");
                        System.out.println("IDLE "+(q.renewals()-before));
                        System.out.flush();
                    }
                    for(int i=0;i<48;i++) {
                        if(phase==0 && !accept) Thread.sleep(450);
                        byte[] data=new byte[59+i];
                        Arrays.fill(data,(byte)(phase*48+i));
                        if(!accept) p.send(data);
                        if(accept && !Arrays.equals(data,p.receive(5000))) throw new IOException("request");
                        data[0]++;
                        if(accept) p.send(data);
                        if(!accept && !Arrays.equals(data,p.receive(5000))) throw new IOException("reply");
                    }
                    if(q.renewals()<=before || !Arrays.equals(here,q.address()))
                        throw new IOException("Missing renewal");
                    System.out.println("VERIFIED "+(phase+1)*48+" "+q.renewals());
                    System.out.flush();
                }
            }
        }
    }
}
