# Backlog: Core: IpStack, Sockets, Abstractions, VpnClient, Drivers.Core, Tunnels, Ethernet, Siit, MapT, Clat

### [Cao] Không cắt gói IP theo Total Length / Payload Length: đệm Ethernet thành dữ liệu (IpStack và SIIT)

- Vấn đề: frame Ethernet bị đệm lên 60 byte (vd TCP ACK 40 byte kèm 6 byte 0) nhưng không lớp nào cắt gói theo độ dài khai báo:
  - IpStack: `Ipv4.Payload` cắt theo IHL rồi lấy tới hết buffer, bỏ qua Total Length; đường gói không phân mảnh trong `Ipv4Reassembler.Offer` trả nguyên gói; IPv6 không dùng `PayloadLength`. `VirtualHost` (SoftEther/L2) đưa `EthernetFrame.Payload(frame)` lên còn nguyên đệm, nên phần đệm thành payload TCP, giao lên app và làm `_rcvNxt` lệch.
  - SIIT: `Translate4to6` lấy `packet.Slice(ihl)` tới hết span, `Translate6to4` lấy `packet.Slice(payloadOffset)` tới hết span; phần đệm thành payload và checksum lại được tính trên nó (nhánh `wholeDatagram`), nên bên nhận vẫn chấp nhận.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Ipv4.cs:138`; `src/TqkLibrary.VpnClient.IpStack/Ipv4Reassembler.cs:43`; `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:550`, `:589`; `src/TqkLibrary.VpnClient.Ethernet/VirtualHost.cs:123`; `src/TqkLibrary.VpnClient.Siit/SiitTranslator.cs:83`, `:290`.
- Vì sao: hỏng dữ liệu luồng, chuỗi seq bị đẩy lên sau mỗi segment ngắn. Sửa: trong `OnInboundV4/V6` và trong SIIT, kiểm `TotalLength` (hoặc `40 + PayloadLength`) không lớn hơn span và không nhỏ hơn header (lớn hơn thì drop Malformed), rồi slice gói về đúng độ dài; thêm test có trailing padding.
- Ngày ghi: 2026-11-30

### [Cao] NDISC: NS/NA ngắn làm HandleInboundFrame ném ArgumentOutOfRangeException

- Vấn đề: `IsNdisc` chỉ kiểm `message.Length >= 8`, `HandleInboundFrame` chỉ đòi gói IPv6 >= 48 byte. Với NS/NA có message dài 8..23 byte, `Icmpv6Ndisc.TargetAddress` gọi `Slice(8, 16)` và ném exception. Trên đường đi lên không có try/catch nào (`VirtualHost.OnInboundFrame`, `EthernetSwitch.OnIngress`, `UplinkPort.OnUplinkFrame`), nên exception lan ngược lên event nhận của uplink (vòng nhận của driver). Nó cũng cắt ngang việc flood tới các port còn lại.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/Icmpv6Ndisc.cs:223`, `src/TqkLibrary.VpnClient.Ethernet/NdiscResolver.cs:195`
- Vì sao: một peer bất kỳ trên segment L2 chỉ cần gửi 1 frame dị dạng là làm crash hoặc treo đường nhận. Cách sửa: kiểm `message.Length >= 24` cho NS/NA (RFC 4861 §7.1.1) và bọc từng `Deliver` trong `EthernetSwitch` bằng try/catch.
- Ngày ghi: 2026-11-30

### [Cao] Header TCP/IP độ dài lạ ném exception trên luồng inbound

- Vấn đề: `TcpSegment.Payload` gọi `segment.Slice(DataOffset)` mà không kiểm. DataOffset lớn hơn độ dài segment thì `ArgumentOutOfRangeException` bị ném trong `OnSegment`, khi đang giữ lock. DataOffset nhỏ hơn 20 thì header bị coi là payload. `Ipv4.Payload` cũng không kiểm IHL nhỏ hơn 20 hoặc lớn hơn độ dài gói. Exception đi ngược lên handler `InboundIpPacket` của driver. Tôi chưa kiểm hết driver nào có bọc try.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpSegment.cs:112`, `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:550`, `src/TqkLibrary.VpnClient.IpStack/Ipv4.cs:138`
- Vì sao: peer hoặc bên trung gian gửi một gói hỏng là có thể làm chết vòng nhận của tunnel (DoS). Cách sửa: drop gói khi `DataOffset < 20 || DataOffset > len` và khi `IHL < 20 || IHL > len`.
- Ngày ghi: 2026-11-30
- Ghi chú: hậu quả vòng nhận của driver chết khi exception lan lên xem mục "Gói inbound hỏng…" ở [Shared-vi.md](Shared-vi.md).

### [Vừa] Không kiểm checksum TCP/UDP/IPv4/ICMPv4/ICMPv6 khi nhận

- Vấn đề: segment TCP/UDP nhận vào không được kiểm checksum, header IPv4 cũng không. `Icmpv4.VerifyChecksum` và `Icmpv6.VerifyChecksum` có sẵn nhưng không có caller: `OnIcmpv4/OnIcmpv6` xử lý luôn Echo, Unreachable và Packet Too Big (ICMPv6 cũng KHÔNG được kiểm, khác nhận định ban đầu của audit). Packet Too Big hỏng có thể làm giảm MSS. Phần NDISC của Ethernet xem mục "NDISC không kiểm Hop Limit 255, code và checksum ICMPv6".
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:548`, `:616`, `:660`.
- Vì sao: các tunnel không có toàn vẹn (GRE, raw IP, GTP-U, AYIYA…) để gói lỗi bit lọt vào luồng dữ liệu. Sửa: tính pseudo-header sum trên segment nhận, gọi VerifyChecksum ở đầu hai hàm ICMP, sai thì drop.
- Ngày ghi: 2026-11-30

### [Vừa] ReconnectingVpnConnection: đua giữa OnLinkLost và DisconnectCoreAsync/DisposeCoreAsync

- **Vấn đề**: `OnLinkLost` bật `_supervisorActive` trong lock nhưng gán `_supervisor = Task.Run(...)` NGOÀI lock (dòng 173). `DisconnectCoreAsync` đọc `_supervisor` (dòng 245) có thể thấy `null` nếu chạy chen vào khoảng đó, nên không chờ supervisor, gọi `CleanupAttemptResourcesAsync` rồi về `Disconnected`; supervisor sau đó vẫn có thể gọi `EstablishAsync` (nếu chưa thấy `_userTeardown`) hoặc đọc `_lifetimeCts.Token` sau khi `DisposeCoreAsync` đã `Dispose` CTS (dòng 256) → `ObjectDisposedException` không ai quan sát. `OnLinkLost` gọi từ timer/receive loop/`ReportLinkDead` (public) nên khoảng đua có thật.
- **Vị trí**: `src/TqkLibrary.VpnClient.Drivers.Core/ReconnectingVpnConnection.cs:149-175`, `:241-249`, `:254-258`.
- **Vì sao**: rò tài nguyên của attempt mới (socket, loop) sau khi người dùng đã ngắt, hoặc lỗi ngầm. Nên lấy token và gán `_supervisor` trong lock, và `DisconnectCoreAsync` đọc `_supervisor` trong cùng lock sau khi đặt `_userTeardown`.
- **Ngày ghi**: 2026-11-30.

### [Vừa] VirtualHost không lọc MAC đích: host nhận cả frame unicast của host khác

- Vấn đề: `OnInboundFrame` đẩy mọi frame IPv4/IPv6 lên stack mà không so `dst` với `_mac`/broadcast/multicast. Switch flood unknown-unicast (kể cả frame từ uplink), nên mỗi host đều nhận và xử lý gói của host khác. Hệ quả: stack TCP có thể gửi RST, ARP/NDISC/DHCP xử lý nhầm gói.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/VirtualHost.cs:116`
- Vì sao: hành vi khác NIC thật và làm rò traffic giữa các station trong `MultiHostSession`. Cách sửa: bỏ frame có `dst != _mac && !dst.IsMulticast`.
- Ngày ghi: 2026-11-30

### [Vừa] Gói multicast/broadcast đi ra bị đưa vào ARP/NDISC rồi bị drop sau timeout

- Vấn đề: `NextHopTable.SelectNextHop` trả nguyên đích multicast/broadcast, rồi `VirtualHost.WriteIpPacketAsync` gọi `_resolver.ResolveAsync` cho chính địa chỉ đó. Kết quả là ARP cho 255.255.255.255 / 224.x, hoặc NS cho ff02::x. Không ai trả lời, nên mỗi gói chờ MaxAttempts × timeout rồi bị drop.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/VirtualHost.cs:106`
- Vì sao: mất mọi gói multicast/broadcast do stack sinh ra (RS, MLD, mDNS, broadcast UDP) và còn chặn luồng ghi. Cách sửa: tự map ra MAC, không resolve (FF:FF:FF:FF:FF:FF; 01:00:5E + 23 bit thấp; 33:33 qua `Icmpv6Ndisc.MulticastMac`).
- Ngày ghi: 2026-11-30

### [Vừa] Cache ARP/NDISC và FDB của switch tăng không giới hạn, dễ bị đầu độc

- Vấn đề: không có aging, không có trần, entry hết hạn không bao giờ bị xoá. Các nguồn ghi vào:
  - `ArpResolver` ghi `_cache[senderIp]` cho MỌI gói ARP, kể cả gói không nhắm tới mình và sender 0.0.0.0.
  - `NdiscResolver` ghi cache cho mọi NA có TLLA, kể cả NA không ai hỏi, bỏ qua cờ Override; NS cũng được ghi.
  - `EthernetSwitch._fdb` học mọi MAC nguồn từ uplink.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/ArpResolver.cs:153`, `src/TqkLibrary.VpnClient.Ethernet/NdiscResolver.cs:237`, `src/TqkLibrary.VpnClient.Ethernet/EthernetSwitch.cs:86`
- Vì sao: peer gửi flood ARP/NA hoặc MAC nguồn ngẫu nhiên là làm phình bộ nhớ (DoS) và đầu độc được cache. Cách sửa: chỉ thêm entry mới khi target là mình (RFC 826 merge); bỏ NA khi chưa có entry và tôn trọng cờ O (RFC 4861 §7.2.5); thêm cap và aging cho cache và FDB.
- Ngày ghi: 2026-11-30

### [Vừa] NDISC không kiểm Hop Limit 255, code và checksum ICMPv6

- Vấn đề: `HandleInboundFrame` không kiểm `packet[7] == 255`, code == 0 hay checksum. `Icmpv6Ndisc.VerifyChecksum` có sẵn nhưng không được gọi ở đâu. RA cũng không bị đòi nguồn link-local.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/NdiscResolver.cs:195`
- Vì sao: RFC 4861 §6.1.2/§7.1.1 bắt buộc các kiểm tra này; thiếu chúng thì gói đã forward, gói giả hay gói hỏng đều được chấp nhận. Cách sửa: thêm các kiểm tra trên trước `switch`.
- Ngày ghi: 2026-11-30

### [Vừa] DHCPv4: OFFER trễ hoặc OFFER thứ hai trong pha REQUEST làm mất lượt thử

- Vấn đề: DISCOVER và REQUEST dùng chung `xid`. Bất kỳ reply nào cùng xid đều hoàn thành `_pendingReply`, vd OFFER từ server thứ hai đến muộn. Reply sai type thì vòng lặp `continue`: tính là hết 1 attempt và gửi lại ngay, không chờ nốt phần timeout còn lại.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/DhcpV4Configurator.cs:110`
- Vì sao: mạng có nhiều DHCP server có thể cạn `MaxAttempts` và ném "did not receive the expected reply". Cách sửa: lọc theo type (và server id ở pha REQUEST) ngay trong `HandleInboundFrame`, hoặc chờ tiếp trong cùng attempt.
- Ngày ghi: 2026-11-30

### [Vừa] DHCPv4 bỏ qua lease time: không renew/rebind

- Vấn đề: `ConfigureAsync` chỉ chạy DISCOVER→ACK một lần. Option 51 không được đọc trong `BuildTunnelConfig`, cũng không có T1/T2.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/DhcpV4Configurator.cs:200`
- Vì sao: phiên kéo dài quá lease thì server cấp IP đó cho máy khác, gây xung đột địa chỉ. Cách sửa: expose lease và thêm vòng renew theo RFC 2131 §4.4.5, hoặc ghi rõ giới hạn này trong doc.
- Ngày ghi: 2026-11-30

### [Vừa] Kết nối tra theo cổng local, không đối chiếu IP/cổng remote

- Vấn đề: `_connections` dùng khóa `ushort localPort`. Gói nào tới đúng cổng đó cũng được đưa vào FSM, kể cả khi IP hoặc cổng nguồn khác peer, ví dụ gói trễ của kết nối cũ từng dùng cùng cổng local hay gói giả mạo.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:553`, `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:595`
- Vì sao: gói lạc có thể RST hoặc ACK sai kết nối đang sống. Cách sửa: trong `OnSegment` (hoặc ở stack) so source IP/port với `_remoteIp/_remotePort`, lệch thì drop.
- Ngày ghi: 2026-11-30

### [Vừa] RST và SYN-ACK được nhận mà không kiểm số thứ tự / ack

- Vấn đề: `Handle` nhận RST là `Fail` ngay, bất kể seq. RFC 793/5961 yêu cầu seq nằm trong cửa sổ, còn ở SYN-SENT thì ack phải bằng ISS+1. SYN-ACK cũng được chấp nhận mà không kiểm `ack == iss+1`.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:493`, `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:501`
- Vì sao: blind RST, hoặc RST/SYN-ACK trễ của kết nối trước, có thể giết hoặc làm đồng bộ sai kết nối mới. Cách sửa: kiểm RST theo cửa sổ, và kiểm ack thuộc `(SND.UNA, SND.NXT]` ở SYN-SENT.
- Ngày ghi: 2026-11-30

### [Vừa] ACK vượt quá SND.NXT được nhận, InFlight tràn số, kết nối treo

- Vấn đề: `ProcessAck` chỉ kiểm `SeqGreater(ack, _sndUna)` mà không kiểm `ack <= _sndNxt`. Khi `_sndUna > _sndNxt` thì `InFlight()` (uint) wrap thành khoảng 4G, `usable` luôn âm, và `TrySendData` không gửi được nữa. RFC 9293 quy định ACK cho dữ liệu chưa gửi thì trả một ACK và drop.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:761`
- Vì sao: một ACK hỏng hoặc giả là kết nối treo vĩnh viễn. Cách sửa: `if (SeqGreater(ack, _sndNxt)) { EmitAck(); return; }`.
- Ngày ghi: 2026-11-30

### [Vừa] Không có flow control phía nhận: luôn quảng cáo cửa sổ cố định, `_recvQueue` không giới hạn

- Vấn đề: `EmitSegment` luôn gửi `ReceiveWindow = 65535`, nếu đã bật scale thì tương đương khoảng 256 KB, không trừ số byte đang nằm trong `_recvQueue` chưa được đọc. Peer gửi nhanh mà app đọc chậm hoặc không đọc thì queue phình vô hạn.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:1045`, `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:1219`
- Vì sao: tăng bộ nhớ không chặn, có thể OOM (ví dụ khi tải file lớn mà consumer chậm). Cách sửa: theo dõi số byte đang đệm, quảng cáo `rwnd = max(0, cap − buffered) >> RcvWScale`, và gửi window update khi app đọc.
- Ngày ghi: 2026-11-30

### [Vừa] Không ACK lại SYN-ACK bị peer truyền lại

- Vấn đề: sau khi đã Established, nếu ACK của bước 3 bị mất thì peer gửi lại SYN-ACK. `Handle` chỉ `EmitAck` khi `len > 0 || fin`, nên SYN-ACK (len 0) không được ACK lại.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:547`
- Vì sao: với giao thức mà server nói trước (SMTP, FTP, SSH banner) và client chưa gửi gì, peer kẹt ở SYN-RCVD rồi bỏ kết nối. Cách sửa: thêm điều kiện `(flags & Syn) != 0` vào điều kiện gửi ACK.
- Ngày ghi: 2026-11-30

### [Vừa] Hàng đợi nhận UDP không giới hạn

- Vấn đề: `UdpConnection.OnDatagram` enqueue vô hạn vào `_inbound`. Socket đã bind mà không ai đọc, hoặc đọc chậm, thì tích luỹ mọi datagram tới cổng đó.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Udp/UdpConnection.cs:74`
- Vì sao: peer hoặc mạng bên trong có thể làm phình bộ nhớ (DoS, OOM). Cách sửa: đặt giới hạn số gói hoặc số byte, đầy thì drop gói cũ nhất hoặc gói mới như kernel.
- Ngày ghi: 2026-11-30

### [Vừa] VpnUdpClient không có Dispose/Unbind: rò cổng, dần cạn dải ephemeral

- Vấn đề: `VpnUdpClient.Connect` gọi `stack.BindUdp()` nhưng class không có `Dispose`/`Close` gọi `UnbindUdp`, và `UdpConnection` cũng không có. Mỗi client tạo ra giữ một mục trong `_udpSockets` mãi mãi, cùng với queue datagram của nó. Sau 16384 client thì `BindUdp` ném "no free ephemeral UDP port".
- Vị trí: `src/TqkLibrary.VpnClient.Sockets/VpnUdpClient.cs:28`, `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:375`
- Vì sao: app tạo một client cho mỗi truy vấn (DNS chẳng hạn) sẽ hỏng sau một thời gian chạy dài. Cách sửa: cho `VpnUdpClient` (và `UdpConnection`) implement `IDisposable`, gọi `UnbindUdp` trong đó và đánh thức `ReceiveAsync` đang chờ bằng `ObjectDisposedException`.
- Ngày ghi: 2026-11-30

### [Vừa] Reassembler IPv6 chấp nhận fragment chồng lấn (RFC 5722)

- Vấn đề: `Partial.Add` chép đè dữ liệu fragment lên buffer rồi merge các khoảng. RFC 8200 §4.5 và RFC 5722 yêu cầu khi gặp fragment chồng lấn thì bỏ cả datagram. Ngoài ra code không kiểm fragment không phải cuối có độ dài chia hết cho 8, không kiểm `TotalLength` bị đổi bởi một fragment cuối thứ hai, và header chép từ fragment đến đầu tiên chứ không phải fragment có offset 0. Vấn đề cùng loại với mục IPv4 của vpn-5, nhưng ở đây là IPv6 và có thêm phần chồng lấn.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Ipv6Reassembler.cs:66`, `src/TqkLibrary.VpnClient.IpStack/Ipv6Reassembler.cs:68`, `src/TqkLibrary.VpnClient.IpStack/Ipv6Reassembler.cs:178`
- Vì sao: dùng overlap để ghi đè header tầng trên, lách bộ lọc hoặc ghép sai dữ liệu. Cách sửa: khi Add mà thấy giao với một khoảng đã có thì xoá partial; kiểm `M=1 → len % 8 == 0`; kiểm `end <= TotalLength` khi đã biết TotalLength.
- Ngày ghi: 2026-11-30

### [Vừa] Health probe vẫn nhắm DNS cũ sau reconnect đổi địa chỉ

- Vấn đề: `VpnTunnel` tạo `IpStackTunnelProbe` với `assignedDns` lấy lúc dial. `AdoptCurrentAddressing` có cập nhật `AssignedDns` và `Stack.Rebind`, nhưng `_target` của probe là readonly và không đổi.
- Vị trí: `src/TqkLibrary.VpnClient.Tunnels/VpnTunnel.cs:66`, `src/TqkLibrary.VpnClient.Tunnels/VpnTunnel.cs:159`, `src/TqkLibrary.VpnClient.Tunnels/IpStackTunnelProbe.cs:46`
- Vì sao: sau reconnect, nếu server giao DNS khác và DNS cũ không còn tới được (DNS nội bộ của pool khác), probe báo chết liên tục, dẫn tới vòng reconnect vô hạn dù tunnel vẫn tốt. Cách sửa: probe nhận `Func<IPAddress?>` để đọc target hiện tại, hoặc tạo lại monitor trong `AdoptCurrentAddressing`.
- Ngày ghi: 2026-11-30

### [Thấp] UplinkPort.Deliver bỏ rơi ValueTask: lỗi không được quan sát, lần ghi không tuần tự

- Vấn đề: `_ = _uplink.WriteFrameAsync(...)` không await nên lỗi ghi bị nuốt. Nhiều host flood cùng lúc thì `WriteFrameAsync` bị gọi song song trên transport socket. Bỏ không await ValueTask cũng vi phạm hợp đồng khi nguồn là `IValueTaskSource` dạng pooled.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/EthernetSwitch.UplinkPort.cs:44`
- Vì sao: frame có thể bị đảo thứ tự hoặc hỏng nếu transport không thread-safe. Cách sửa: đưa frame vào Channel với một pump tuần tự, và log lỗi.
- Ngày ghi: 2026-11-30

### [Thấp] Resolver: người chờ không phải owner bỏ qua CancellationToken và bị huỷ theo owner

- Vấn đề: nhánh `!isOwner` dùng `await tcs.Task` mà không truyền token. Khi owner bị cancel, `CompletePending(null)` trả null cho mọi người chờ khác.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/ArpResolver.cs:104`, `src/TqkLibrary.VpnClient.Ethernet/NdiscResolver.cs:104`
- Vì sao: cancellation không được tôn trọng, và gói của luồng khác bị drop oan. Cách sửa: chờ kèm token, và khi owner cancel thì chuyển quyền owner thay vì complete null.
- Ngày ghi: 2026-11-30

### [Thấp] MaskToPrefix tính sai với mask không liên tục

- Vấn đề: vòng lặp chỉ `break` khi byte còn bit 1 sau dãy bit 1 đầu tiên; byte 0x00 không làm dừng. Vì vậy `255.0.255.0` cho ra 16 thay vì 8 (lẽ ra nên từ chối mask này).
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/DhcpV4Configurator.cs:226`
- Vì sao: server cấu hình sai thì client nhận prefix sai và route on-link sai. Cách sửa: dừng hẳn ở bit 0 đầu tiên.
- Ngày ghi: 2026-11-30

### [Thấp] NDISC trả lời NS cho địa chỉ đang tentative và không phát hiện DAD đồng thời

- Vấn đề: trong lúc DAD, `HandleNeighborSolicitation` vẫn trả lời NS cho `_ip`. NS từ `::` của một node khác đang DAD cùng địa chỉ thì không bị coi là duplicate.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/NdiscResolver.cs:275`
- Vì sao: sai RFC 4862 §5.4.3. Cách sửa: không trả lời khi `_dadTarget != null`, và đánh dấu duplicate khi nhận NS DAD cho cùng target.
- Ngày ghi: 2026-11-30

### [Thấp] MultiHostSession.DisposeAsync bỏ rơi host khi không sở hữu adapter

- Vấn đề: với `ownsAdapter == false`, hàm chỉ `_sessions.Clear()` mà không `RemoveHostAsync`, nên host/port vẫn treo trên adapter và switch.
- Vị trí: `src/TqkLibrary.VpnClient.Ethernet/MultiHostSession.cs:132`
- Vì sao: rò resource (pump task của `BackpressuredPacketChannel`, port của switch). Cách sửa: remove từng station trước khi Clear.
- Ngày ghi: 2026-11-30

### [Thấp] SIIT không dịch ICMP header bên trong gói nhúng của ICMP error

- Vấn đề: `TranslateEmbedded4to6` / `TranslateEmbedded6to4` chỉ đổi header IP. Nếu gói bị quote là ICMP echo thì type 8/0 vẫn giữ nguyên trong ICMPv6 (lẽ ra phải là 128/129), và ngược lại.
- Vị trí: `src/TqkLibrary.VpnClient.Siit/SiitTranslator.cs:232`, `src/TqkLibrary.VpnClient.Siit/SiitTranslator.cs:415`
- Vì sao: RFC 7915 §4.3/§5.3 yêu cầu dịch cả ICMP header của gói nhúng; thiếu thì phía bên kia không khớp được lỗi với phiên ping/traceroute. Cách sửa: dịch type/code echo của gói nhúng.
- Ngày ghi: 2026-11-30

### [Thấp] ReadAsync/SendAsync rò registration của CancellationToken

- Vấn đề: mỗi vòng chờ tạo `Task.Delay(Timeout.Infinite, ct)` mà không bao giờ hủy khi waiter xong trước. Với token sống lâu (token cấp phiên), registration tích lũy theo từng lần read hoặc write.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:279`, `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:377`
- Vì sao: rò bộ nhớ dần trên luồng dài. Cách sửa: dùng `ct.Register(() => tcs.TrySetCanceled())` rồi dispose registration, hoặc dùng `WaitAsync` từ net6.
- Ngày ghi: 2026-11-30

### [Thấp] Đệm out-of-order chỉ khử trùng khi seq trùng hẳn

- Vấn đề: `ReceiveData` chỉ xóa entry có `Seq` bằng đúng seq mới. Các segment chồng lấn nhưng lệch seq vẫn cộng dồn vào `_ooo`, và segment tràn quá mép phải cửa sổ vẫn được giữ trọn.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Tcp/TcpConnection.cs:573`
- Vì sao: một peer xấu có thể làm phình bộ nhớ, và quét tuyến tính O(n²). Cách sửa: cắt phần nằm ngoài cửa sổ và giới hạn tổng byte của `_ooo`.
- Ngày ghi: 2026-11-30

### [Thấp] Reassembler IPv4 không kiểm offset/độ dài phân mảnh

- Vấn đề: không kiểm fragment không phải cuối có payload chia hết cho 8, cũng không kiểm fragment nằm vượt `TotalLength` đã biết. Fragment cuối đến lần hai có thể ghi đè `TotalLength`. Với dữ liệu vượt TotalLength, datagram không bao giờ hoàn tất và chỉ bị dọn khi timeout.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Ipv4Reassembler.cs:77`
- Vì sao: datagram hợp lệ có thể bị kẹt hoặc bị ghép sai. Cách sửa: drop fragment không hợp lệ, và hủy partial khi gặp mâu thuẫn TotalLength.
- Ngày ghi: 2026-11-30

### [Thấp] UdpConnection.ReceiveAsync treo vĩnh viễn sau UnbindUdp

- Vấn đề: `UnbindUdp` chỉ xoá khỏi bảng. Waiter đang chờ trong `ReceiveAsync` không bao giờ được hoàn tất, trừ khi có token huỷ. `TcpIpStack.Dispose` cũng không đánh thức các socket UDP.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/Udp/UdpConnection.cs:45`, `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:375`
- Vì sao: caller không truyền token thì bị kẹt task. Cách sửa: thêm trạng thái closed, và `TrySetException` cho waiter khi unbind hoặc khi stack dispose.
- Ngày ghi: 2026-11-30

### [Thấp] BindUdp(port) ghi đè im lặng socket đang bind

- Vấn đề: `_udpSockets[localPort] = socket` thay luôn socket cũ đang có người đọc. Datagram sau đó chuyển sang socket mới, còn socket cũ treo. Bản ephemeral đã dùng `TryAdd` để tránh đúng chuyện này.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:366`
- Vì sao: lỗi khó thấy khi hai thành phần cùng bind một cổng. Cách sửa: dùng `TryAdd`, thất bại thì ném `InvalidOperationException` (giống EADDRINUSE).
- Ngày ghi: 2026-11-30

### [Thấp] ReconnectLoopAsync nuốt lỗi Establish mà không log

- Vấn đề: `catch { }` bỏ qua mọi exception của từng lần thử kết nối lại, không ghi log ở mức nào. Lỗi cấu hình hoặc xác thực khi reconnect vì thế lặp vô hạn (MaxAttempts mặc định là 0) mà không để lại dấu vết.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Core/ReconnectingVpnConnection.cs:203`
- Vì sao: khó chẩn đoán, và retry vô ích khi gặp `VpnAuthenticationException`. Cách sửa: log ex ở mức Warning/Debug, và cân nhắc dừng khi gặp lỗi xác thực.
- Ngày ghi: 2026-11-30

### [Thấp] WireGuardConfFile tách Endpoint IPv6 không có cổng bị sai

- Vấn đề: Endpoint dạng IPv6 literal mà không có cổng (`fe80::1`, `[2001:db8::1]`) bị tách ở dấu `:` cuối cùng. Kết quả là host sai và port bị gán 0 rồi đổi thành mặc định. `int.Parse` ở `ParseCidr` cũng không bắt lỗi định dạng gọn gàng.
- Vị trí: `src/TqkLibrary.VpnClient.Tunnels/WireGuardConfFile.cs:111`
- Vì sao: file .conf viết theo dạng đó sẽ kết nối tới host rác. Cách sửa: nếu chuỗi bắt đầu bằng `[` thì tìm `]:`, còn không thì chỉ tách khi chuỗi có đúng một dấu `:`.
- Ngày ghi: 2026-11-30
