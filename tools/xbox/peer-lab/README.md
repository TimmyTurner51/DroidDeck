# Local peer transport lab

These standalone tests exchange synthetic data between devices you control. They do not register an Xbox provider or use any game, account, Xbox service, saved credential or external relay. Use an isolated, trusted LAN and an authorized USB device. Neither test is a production key-management implementation.

## Android IPsec transport

AndroidEspChannel applies two native Android transport transforms to one connected UDP socket. The test uses UDP-encapsulated ESP with AES-GCM, one fresh key and salt per direction per association, and separate security parameter indices. The PC uses Scapy for offline ESP encoding and authenticated decoding, with a normal connected UDP socket. There is no raw packet capture. A loopback test also checks plaintext rejection on IPv4 and IPv6.

Requirements include Android 12 or later, Windows with JDK 21, Android SDK platform 35 and build tools 36.1.0, Python 3.11 or later with scapy 2.7.0 and cryptography 48.0.0, and a reservation-aware DroidDeck control tool. Older UWP branches need the path to the newer tool. Both devices must have private Wi-Fi IPv4 addresses in the same /24. The test uses wlan0 and high ephemeral ports.

Run from this directory in PowerShell with the device idle. Build the test package locally and use only that APK.

```powershell
.\android\build.ps1
python -B check_esp.py --ctl <path-to-droiddeckctl> --serial <USB-serial>
```

The runner reserves the phone, checks for an existing lab package, installs the test package and transfers one-use lab parameters through ADB stdin. The app unlinks its private configuration on open. The runner removes its own package and releases the phone on exit. If interrupted by USB loss, verify removal of org.droiddeck.lab.ipsec28 before another run. The test does not change firewall policies or request root.

## DTLS transport

The independent Java channel uses Bouncy Castle DTLS 1.2 with a one-use random PSK and ephemeral ECDH. Put Maven Central artifacts bcprov-jdk18on, bcutil-jdk18on and bctls-jdk18on version 1.87 into dtls. No dependencies or binaries are included. Run from dtls.

```powershell
javac --release 8 -cp "*" -d classes PeerChannel.java PeerCheck.java TeredoLabTransport.java TeredoQualification.java QualifiedCheck.java QualificationCheck.java
python -B check.py
python -B check.py --direct
python -B check_frame.py
python -B check_qualification.py
```

The check runs two local peers. PeerCheck also supports separate machines when a trusted orchestrator supplies the other bound port and the fresh 32-byte secret as two ASCII lines on stdin, the latter hex-encoded. Never supply a real credential. Test authentication has no relationship to Xbox endpoint readiness.

## Direct peer test

The direct test exercises a subset of [RFC 4380](https://www.rfc-editor.org/rfc/rfc4380.html). Both outer UDP sockets are pinned to one another on private IPv4. The peers exchange 40-byte IPv6 bubbles, then carry IPv6 UDP datagrams with DTLS inside. The server and mapped addresses encoded in the inner addresses use documentation ranges. These values are never installed as interface addresses or used as actual outer destinations. A bubble proves no identity. Only the separate DTLS handshake authenticates the lab peer.

For separate machines append the fourth argument `direct` to both PeerCheck commands. Exchange the port printed by each side and the same fresh lab secret through a trusted control channel. The receiving side uses `accept` and the initiating side uses `connect`. Use the physical local and remote LAN addresses as arguments two and three. For Android, compile the classes and BC libraries into a DEX JAR using D8 with min API 28. The independent Python frame test requires Scapy and checks the transmitted bubble and the first encapsulated UDP datagram over loopback.

## Public server qualification and refresh

The optional two-device test contacts win1910.ipv6.microsoft.com and win10.ipv6.microsoft.com on UDP 3544 from each device. This exposes each public mapping to those servers. It uses the solicitation and advertisement format in [RFC 4380](https://www.rfc-editor.org/rfc/rfc4380.html#section-5.2.1) and clears the cone bit per [RFC 5991](https://www.rfc-editor.org/rfc/rfc5991.html). It checks source, nonce, packet structure, checksum and server prefix. A matching mapping at two distinct services is a limited stability check. It cannot establish general NAT behavior or authenticate a server or peer.

Use the Java build above with the three listed JARs, Python with Scapy for offline checks, Android SDK and a reservation-aware droiddeckctl. From dtls in PowerShell, set ANDROID_HOME and supply the controller path and idle device serial in $ctl and $serial.

```powershell
jar cf peer.jar -C classes .
java -Xmx3g -cp "$env:ANDROID_HOME\build-tools\36.1.0\lib\d8.jar" com.android.tools.r8.D8 --min-api 28 --lib "$env:ANDROID_HOME\platforms\android-35\android.jar" --output peer.dex.jar peer.jar bcprov-jdk18on-1.87.jar bcutil-jdk18on-1.87.jar bctls-jdk18on-1.87.jar
python -B check_mapping.py --ctl $ctl --serial $serial --lan
python -B check_mapping.py --ctl $ctl --serial $serial
python -B check_mapping.py --ctl $ctl --serial $serial --independent
```

Choose one invocation for the current topology. The trusted controller passes only the two devices' observed mappings and a fresh test key through private pipes and USB. Keep raw BOUND output private.

* With --lan, use a shared Wi-Fi /24. The outer destination is the private peer socket.
* Without a flag, use the same Wi-Fi /24 and the peer's public mapping. This requires hairpinning. Our shared-gateway run timed out before DTLS while waiting for a matching bubble.
* With --independent, connect the phone's Wi-Fi to a separate internet connection, such as a cellular hotspot. Leave the PC on its usual internet connection and keep USB attached. This mode requires distinct public IPv4 addresses and uses simultaneous direct bubbles. It stops if either device has inconsistent mappings across servers.

One reader owns the socket. It forwards pinned peer datagrams into a bounded queue, including while a solicitation is outstanding. Renewal starts 18 seconds into a 30-second lifetime. Changed mappings, expired deadlines and exhausted retries close the path. This maintains the server mapping for the life of the channel. A remote NAT can apply separate peer filtering or expiry.

The check sends 48 paced encrypted exchanges, pauses payloads for 65 seconds, verifies at least three renewals during that interval, then attempts 48 more exchanges on the same DTLS association. During the pause each side sends a two-byte DTLS-protected lab keepalive every 15 seconds and checks the counterpart. Add --silent to suppress all peer packets during that pause while continuing server refreshes. Packet loss can fail this test because application datagrams are not retransmitted.

On separate home and mobile hotspot connections, the shorter 21.5-second silent pause passed. During a 65-second silent pause both peers completed four server renewals each, but the PC timed out after resumption. Server renewal alone does not prove that a peer can still receive packets. The experiment does not identify where a datagram was lost. With protected peer keepalives, the same two networks completed all 96 round trips across the 65-second pause. Each peer recorded four renewals during the pause and five overall. These are single-run observations on a lab DTLS channel.

## Association lifetime

The Android responder starts in WAITING_FOR_PEER and rejects sends until it receives protected data. It becomes ACTIVE after the first protected receive. A receive timeout, 64 successful sends or the absolute lifetime retires the association. Explicit close is idempotent. The hardware check uses 16 round trips per active generation, a 700 ms idle timeout, a second association with fresh keys and SPIs on the same ports, and a third unused pair with a short absolute lifetime. This is replacement after teardown, not seamless rekeying.

## Boundary

The IPsec check provisions its lab associations out of band. It does not perform IKE, public Teredo qualification, NAT traversal, Xbox peer authorization or rekeying. The DTLS and IPsec tests are separate. The Xbox endpoint API must leave control with the authorized provider. Never infer a successful Xbox relationship from a passing test.

## Observed hardware results

A Windows PC and a RedMagic 10 Pro completed 32 protected IPv4 exchanges across two active associations per run with Android's native IPsec transport. The test repeated successfully after packaging. Both Android loopback paths rejected an unprotected datagram after the sender removed its transforms. The PC used the reference implementation, not Windows Xbox services.

The separate DTLS channel passed 40 round trips on Wi-Fi IPv4 and another 40 over interface-scoped IPv6 link-local. The mismatched key did not authenticate. The same LAN's IPv6 unique-local address timed out even with a stable source address. The direct Teredo-format lab ran 40 additional encrypted round trips over Wi-Fi and failed closed with mismatched keys. That synthetic run used no public Teredo server, relay or Xbox authorization.

[Android IpSecManager](https://developer.android.com/reference/android/net/IpSecManager) provides socket transforms. [XboxLiveEndpointPair](https://learn.microsoft.com/en-us/uwp/api/windows.networking.xboxlive.xboxliveendpointpair) adds provider-managed path selection, peer security and lifetime. [Multiplayer Session Directory](https://learn.microsoft.com/en-us/gaming/gdk/docs/services/multiplayer/mpsd/live-mpsd-overview) supplies session and address information. The lab does not turn session data into peer credentials.

The published [CreateEndpointPairAsync interface](https://learn.microsoft.com/en-us/uwp/api/windows.networking.xboxlive.xboxliveendpointpairtemplate.createendpointpairasync) takes a device address and optional behaviors. It exposes no parameter for importing matchmaking credentials. The [creation status API](https://learn.microsoft.com/en-us/uwp/api/windows.networking.xboxlive.xboxliveendpointpaircreationstatus) distinguishes path failure from rejection of either system's authorization. Preserve those outcomes when integrating an authorized provider. A path failure alone does not establish that an authorization request failed.

## Session context in the UWP host

The separate UWP host now reads MultiplayerSessionRequirement from the network manifest. For required templates it compares the requested device snapshot against recent [MPSD session documents](https://learn.microsoft.com/en-us/gaming/gdk/docs/services/multiplayer/mpsd/concepts/live-mpsd-details). The host copies the query-free resource path into the internal endpoint creation result only when exactly one recent session contains the address. The trace reports the source category without printing the matched address or resource. Measurement-only entries do not bind a session.

These observations are diagnostic hints. Even an exact match cannot verify current membership, permissions, the identity of a remote machine or the suitability of a security association. The host recognizes GET and PUT responses from the session directory and considers at most four resources, 256 KiB per response, 128 addresses per resource, and a two-minute observation window. Missing, stale, unmatched or ambiguous observations leave the reference empty. A session changed outside this process can invalidate an observation earlier.

## Platform handoff

A complete registered Xbox networking provider takes precedence at class activation. When a required-session request instead enters the compatibility host, a unique session match allows the host to request the platform's published WinRT interfaces in the calling process. The resource path is a local correlation hint. It is never passed as a credential. The [endpoint creation method](https://learn.microsoft.com/en-us/uwp/api/windows.networking.xboxlive.xboxliveendpointpairtemplate.createendpointpairasync) accepts a device address and optional behaviors. Other overloads accept ports.

The host looks up the template by name, reconstructs the remote address using the provider's snapshot API, and forwards the title's original overload, ports and flags. The platform owns the asynchronous operation, including identity checks, authorization, negotiation and any resulting pair. A successful dispatch only means the platform returned an operation. The title must still inspect its outcome.

The host rejects its own factories to avoid recursion. Without a matched resource or the required interfaces, the compatibility path returns NoCompatibleNetworkPaths. Platform access denials and errors from template lookup or association creation propagate to the caller. Trace output identifies the failing stage and HRESULT. No service is installed. The standalone lab, its keys and its network traffic are separate from this code.
