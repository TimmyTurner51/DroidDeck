package org.droiddeck.peer;

import java.io.*;
import java.net.*;
import java.util.*;

public final class PeerCheck {
    public static void main(String[] args) {
        try { run(args); } catch (Throwable e) { e.printStackTrace(System.err); System.exit(2); }
    }
    private static void run(String[] args) throws Exception {
        boolean server = args[0].equals("accept");
        boolean reject = args[0].equals("reject");
        InetAddress local = InetAddress.getByName(args[1]);
        InetAddress remote = InetAddress.getByName(args[2]);
        PeerChannel p = new PeerChannel(new InetSocketAddress(local, 0));
        try (PeerChannel ignored = p) {
            System.out.println("BOUND " + p.port());
            System.out.flush();
            BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "US-ASCII"));
            int port = Integer.parseInt(in.readLine());
            byte[] key = new byte[32];
            String encoded = in.readLine();
            if (encoded == null || encoded.length() != 64) throw new EOFException();
            for (int j=0; j<key.length; j++)
                key[j] = (byte)Integer.parseInt(encoded.substring(j*2,j*2+2), 16);
            try {
                p.establish(new InetSocketAddress(remote, port), server || reject, key, args.length==4 && args[3].equals("direct"));
            } catch (IOException e) {
                if (!reject || p.state() != PeerChannel.State.CLOSED) throw e;
                System.out.println("REJECTED " + e.getClass().getSimpleName());
                return;
            } finally { Arrays.fill(key, (byte)0); }
            if (reject) throw new AssertionError("Unexpected success");
            System.out.println("AUTHENTICATED");
            int count = 0;
            for (int n : new int[]{16, 59, 100, 512, 1024}) {
                for (int round = 0; round < 8; ++round) {
                    byte[] payload = new byte[n];
                    Arrays.fill(payload, (byte)(n + round));
                    if (!server) p.send(payload);
                    if (server && !Arrays.equals(payload, p.receive(3500))) throw new AssertionError();
                    payload[0] ^= 1;
                    if (server) p.send(payload);
                    if (!server && !Arrays.equals(payload, p.receive(3500))) throw new AssertionError();
                    count++;
                }
            }
            System.out.println("VERIFIED " + count);
        } finally { System.out.println(p.state()); }
    }
}
