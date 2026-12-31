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

    static InetSocketAddress endpoint(byte[] here,byte[] there) throws IOException {
        ByteBuffer a=ByteBuffer.wrap(here), b=ByteBuffer.wrap(there);
        int port=(~b.getShort(10))&65535;
        byte[] ip=ByteBuffer.allocate(4).putInt(~b.getInt(12)).array();
        InetAddress outside=InetAddress.getByAddress(ip);
        if(b.getInt(0)!=0x20010000 || b.getInt(12)!=a.getInt(12) ||
           b.getShort(10)==a.getShort(10) || port<1024 || outside.isSiteLocalAddress() ||
           outside.isLinkLocalAddress() || outside.isMulticastAddress() ||
           outside.isLoopbackAddress() || outside.isAnyLocalAddress())
            throw new IOException("Need distinct mappings from the same public gateway");
        return new InetSocketAddress(outside,port);
    }

    public static void main(String[] args) {
        try { run(args); }
        catch(Exception e) { System.out.println("STOP "+e.getClass().getSimpleName()); System.exit(2); }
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
            InetSocketAddress peer=endpoint(here,there);
            if(args.length==3 && args[2].equals("lan")) {
                InetAddress local=InetAddress.getByName(control.readLine());
                int port=Integer.parseInt(control.readLine());
                if(!local.isSiteLocalAddress() || port<1024) throw new IOException("Private peer required");
                peer=new InetSocketAddress(local,port);
            }
            byte[] key=decode(control.readLine(),32);
            try(PeerChannel p=new PeerChannel(q)) {
                try { p.establish(peer,accept,key,true,here,there); }
                finally { Arrays.fill(key,(byte)0); }
                System.out.println("AUTHENTICATED");
                for(int phase=0;phase<3;phase++) {
                    if(phase>0) {
                        Thread.sleep(21000);
                        try { q.refresh(); }
                        catch (IOException e) {
                            System.out.println("STOP refresh-"+e.getClass().getSimpleName());
                            throw e;
                        }
                        if(!Arrays.equals(here,q.address())) throw new IOException("Mapping changed");
                        System.out.println("REFRESH "+phase);
                        System.out.flush();
                        if (!"GO".equals(control.readLine())) throw new IOException("No barrier");
                    }
                    for(int i=0;i<16;i++) {
                        q.address(); // Refuse to resume after an expired controller barrier.
                        byte[] data=new byte[59+i];
                        Arrays.fill(data,(byte)(phase*16+i));
                        if(!accept) p.send(data);
                        if(accept && !Arrays.equals(data,p.receive(4000))) throw new IOException("request");
                        data[0]++;
                        if(accept) p.send(data);
                        if(!accept && !Arrays.equals(data,p.receive(4000))) throw new IOException("reply");
                    }
                    System.out.println("VERIFIED "+(phase+1)*16);
                    System.out.flush();
                }
            }
        }
    }
}
