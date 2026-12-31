package org.droiddeck.peer;
import java.nio.file.*;
import java.util.*;
import java.net.*;
import java.io.*;
public final class QualificationCheck {
 public static void main(String[] args)throws Exception{
   byte[] link=InetAddress.getByName("fe80::1234:abcd").getAddress(), nonce={1,2,3,4,5,6,7,8};
   byte[] server=InetAddress.getByName("192.0.2.1").getAddress();
   Files.write(Paths.get("rs.bin"),TeredoQualification.request(link,nonce));
   byte[] ra=Files.readAllBytes(Paths.get("ra.bin"));
   if(TeredoQualification.parse(ra,nonce,link,server).length!=6)throw new AssertionError();
   for(int pos:new int[]{0,4,12,13,21,25,28,30,45,63,78,95}){
    byte[] bad=ra.clone();
    bad[pos]^=(pos==21 ? 16 : 1);
    try{TeredoQualification.parse(bad,nonce,link,server);throw new AssertionError(pos);}
    catch(IOException expected){}
   }
   byte[] mapping=TeredoQualification.parse(ra,nonce,link,server);
   TeredoQualification.checkedRefresh(mapping,mapping.clone(),100,99);
   for(int pos=0;pos<=mapping.length;pos++){
     byte[] changed=mapping.clone();
     if(pos<mapping.length) changed[pos]^=1;
     try{
       TeredoQualification.checkedRefresh(mapping,changed,100,pos==mapping.length ? 100 : 99);
       throw new AssertionError(pos);
     } catch(IOException expected){}
   }
   System.out.println("Changed and expired mappings rejected.");
   System.out.println("Valid RA accepted. 12 malformed or mismatched replies rejected.");
 }
}
