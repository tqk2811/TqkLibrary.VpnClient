# Backlog: Shared: việc chạm nhiều khu vực ngang nhau

### [Cao] Vòng nhận UDP chết im lặng khi gặp SocketException 10054 (thiếu SIO_UDP_CONNRESET) và driver không báo OnLinkLost

- Vấn đề: trên Windows, socket UDP đã `Connect` nhận ICMP port-unreachable (server restart, mạng chập) thì lần `ReceiveAsync` sau ném `SocketException(ConnectionReset)`. Chỉ `OpenVpnSocketTransportFactory` tắt `SIO_UDP_CONNRESET`. Các vòng nhận còn lại hoặc chỉ bắt `OperationCanceledException` (task fault, không ai quan sát) hoặc `catch {}` rồi thoát; không chỗ nào gọi `OnLinkLost`, nên tunnel vẫn Connected nhưng điếc, `ReconnectingVpnConnection` không reconnect. Driver bị ảnh hưởng:
  - Ikev2 (qua `NatTraversalChannel`; vòng nhận `Ikev2Connection` bắt mọi exception rồi thoát). Phần lọc địa chỉ nguồn và netstandard xem mục NatTraversalChannel ở [Ipsec-Ikev2-Cisco-vi.md](Ipsec-Ikev2-Cisco-vi.md).
  - WireGuard: chỉ phát hiện sau khi handshake rekey bị bỏ (90 s + 120 s).
  - Nebula, ZeroTier: hai connection không gọi `OnLinkLost` ở đâu cả và không có kiểm liveness; ngoại lệ do handler ném (vd protobuf lỗi trong `NebulaHandshakePayloadCodec.Unmarshal`) cũng giết vòng nhận.
  - Tinc (xem thêm mục phát hiện mất kết nối ở [Mesh-vi.md](Mesh-vi.md)).
  - N2n, Vxlan, VxlanGpe, Geneve, EoGre (`RunReceiveLoopAsync` chỉ bắt OCE).
  - IpEncap/Fou/GreInUdp/GtpU/Ayiya (`GreTunnelChannel`/`RawIpPassthroughChannel`/`EtherIpTunnelChannel` có `catch {}` rồi thoát; transport UDP không tắt CONNRESET).
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Nat/NatTraversalChannel.cs:25`, `:75-90`; `src/TqkLibrary.VpnClient.Drivers.Ikev2/Ikev2Connection.cs:314-315`; `src/TqkLibrary.VpnClient.Drivers.WireGuard/Transport/WireGuardSocketTransportFactory.cs:468-481`; `src/TqkLibrary.VpnClient.Drivers.Nebula/Transport/NebulaSocketTransportFactory.cs:84-97`; `src/TqkLibrary.VpnClient.Drivers.ZeroTier/Transport/ZeroTierSocketTransportFactory.cs:84-97`; `src/TqkLibrary.VpnClient.Drivers.Nebula/NebulaConnection.cs:128-129,226-240`; `src/TqkLibrary.VpnClient.Drivers.ZeroTier/ZeroTierConnection.cs:129-130,317-336`; `src/TqkLibrary.VpnClient.Drivers.Tinc/Transport/TincSocketTransportFactory.cs:89-102`; `src/TqkLibrary.VpnClient.Drivers.N2n/Transport/N2nSocketTransportFactory.cs:73`; `src/TqkLibrary.VpnClient.Drivers.Vxlan/Transport/VxlanUdpTransportFactory.cs:110` (cùng mẫu ở VxlanGpe/Geneve/EoGre); `src/TqkLibrary.VpnClient.Drivers.Fou/FouUdpDatagramTransport.cs:22` (cùng mẫu ở GreInUdp/GtpU/Ayiya); `src/TqkLibrary.VpnClient.IpEncap/Gre/GreTunnelChannel.cs:117`; `src/TqkLibrary.VpnClient.IpEncap/RawIpPassthroughChannel.cs` (catch trong ReceiveLoopAsync).
- Vì sao: lỗi gặp trong dùng bình thường; một lần peer restart là tunnel điếc vĩnh viễn hoặc gián đoạn nhiều phút. Sửa: gom một helper tạo socket UDP dùng chung tắt `SIO_UDP_CONNRESET` (như OpenVpn); trong vòng nhận bắt `SocketException` ConnectionReset/Refused rồi `continue`; lỗi khác hoặc vòng kết thúc bất thường thì gọi `OnLinkLost`; driver chưa có liveness (Nebula, ZeroTier, Tinc) thêm timeout nhận.
- Ngày ghi: 2026-11-30

### [Cao] Gói inbound hỏng hoặc handler InboundIpPacket ném exception giết vòng nhận im lặng

- Vấn đề: chuỗi xử lý inbound không có try/catch theo từng gói, nên một exception do parse gói hỏng (vd `TcpSegment.Payload`/`Ipv4.Payload` ở IpStack, xem [Core-vi.md](Core-vi.md); `PppControlCodec.Parse`, `MppeSession.Decrypt`, `CcpNegotiator.OnReject` cố ý ném `NotSupportedException`, `L2tpCodec.DecodeControl`/`L2tpAvp` ở [Ppp-Pptp-L2tp-Sstp-vi.md](Ppp-Pptp-L2tp-Sstp-vi.md)) làm vòng nhận của driver thoát mà không báo `OnLinkLost`:
  - `TcpIpStack.OnInbound` không bọc try/catch; `SwappablePacketChannel._forward` chuyển tiếp không bọc. Chỉ `BackpressuredPacketChannel` có bọc.
  - GRE và RawIpPassthrough (IpEncap): rơi vào `catch { }` chung, vòng nhận thoát.
  - PPTP (`PptpGreChannel.ReceiveLoopAsync`) và L2TP/IPsec (vòng natt, `NativeEspReceiveLoopAsync`): `catch {}` nuốt rồi thoát. PPTP không phát hiện được (keepalive chỉ trên TCP); L2TP chỉ phục hồi khi DPD timeout (DPD đi cùng vòng natt đã chết).
  - SSH: `RunReceiveLoopAsync` chỉ bắt OperationCanceled/EndOfStream/SshProtocol; lỗi handler hay IOException làm task fault, `SshConnection` chạy `Task.Run` không quan sát.
  - OpenConnect: `CstpChannel.RunReceiveLoopAsync` không có catch nào, `_receiveTask` fault không ai quan sát.
  - Nebula/ZeroTier: xem mục UDP 10054 ở trên.
- Vị trí: `src/TqkLibrary.VpnClient.IpStack/TcpIpStack.cs:529`; `src/TqkLibrary.VpnClient.Abstractions/Channels/SwappablePacketChannel.cs:25`; `src/TqkLibrary.VpnClient.IpEncap/Gre/GreTunnelChannel.cs:130`, `:134`; `src/TqkLibrary.VpnClient.IpEncap/RawIpPassthroughChannel.cs:87`; `src/TqkLibrary.VpnClient.Pptp/Gre/PptpGreChannel.cs:123`, `:129`; `src/TqkLibrary.VpnClient.Pptp/Ccp/MppePppFrameChannel.cs:291`; `src/TqkLibrary.VpnClient.Pptp/Ccp/CcpNegotiator.cs:116`; `src/TqkLibrary.VpnClient.Ppp/PppEngine.cs:257`; `src/TqkLibrary.VpnClient.Drivers.L2tpIpsec/L2tpIpsecConnection.cs:610`, `:614`; `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:258`, `:285-287`; `src/TqkLibrary.VpnClient.OpenConnect/CstpChannel.cs:104`.
- Vì sao: peer (hoặc bên trung gian) gửi một gói hỏng là tunnel "Connected" nhưng chết hẳn; chỉ health probe (nếu bật) phát hiện sau khoảng 60 s. Sửa: bọc try/catch + log quanh thân `TcpIpStack.OnInbound` và quanh lời gọi handler ở `SwappablePacketChannel._forward`/từng vòng nhận (drop gói lỗi); chỉ thoát vòng khi lỗi transport và khi đó gọi `OnLinkLost`; lỗi fatal (MPPE bị reject) thì fail handshake hoặc `OnLinkLost` rõ ràng.
- Ngày ghi: 2026-11-30

### [Thấp] Dispose() đồng bộ không thống nhất giữa các driver

- **Vấn đề**: một nhóm driver dùng `Task.Run(() => DisposeAsync().AsTask()).GetAwaiter().GetResult()` (vd Ayiya, Fou, GreInUdp, GtpU, CiscoIpsec), nhóm khác chặn thẳng `DisposeAsync().AsTask().GetAwaiter().GetResult()` (EoGre, Geneve, Ikev2, L2tpv3Eth, N2n, Nebula, OpenConnect, OpenVpn, SoftEther, Ssh, Tailscale, Tinc, Vtun, Vxlan, VxlanGpe, WireGuard, ZeroTier).
- **Vị trí**: vd `src/TqkLibrary.VpnClient.Drivers.Ayiya/AyiyaConnection.cs:168` so với `src/TqkLibrary.VpnClient.Drivers.OpenVpn/OpenVpnConnection.cs:813`.
- **Vì sao**: sync-over-async; nhóm chặn thẳng chỉ an toàn khi MỌI await trong chuỗi dispose (kể cả code của callback/sự kiện người dùng) đều `ConfigureAwait(false)`, gọi từ UI thread dễ deadlock. Nên gom về một helper chung trong `Drivers.Core`.
- **Ngày ghi**: 2026-11-30.

### [Thấp] Parse số từ dữ liệu mạng/cấu hình dùng culture hiện hành

- **Vấn đề**: nhiều chỗ gọi `int/uint/ushort.TryParse(s, out x)` không truyền `NumberStyles`/`CultureInfo.InvariantCulture` khi đọc dữ liệu máy (header CSTP, PUSH_REPLY, meta request tinc, file host tinc, cấu hình OpenVPN, netmap Tailscale, network config ZeroTier, keepalive trong wg-quick). Kết quả phụ thuộc culture máy (dấu âm, khoảng trắng) và nhận cả giá trị có dấu `+`/`-`.
- **Vị trí**: vd `src/TqkLibrary.VpnClient.OpenConnect/OpenConnectConnectCodec.cs:126-205`, `src/TqkLibrary.VpnClient.OpenVpn/DataChannel/OpenVpnPushReply.cs:94-103`, `src/TqkLibrary.VpnClient.Tinc/Meta/TincMetaRequest.cs:56`, `src/TqkLibrary.VpnClient.Tailscale/Netmap/NetmapToWireGuardConfig.cs:139`, `src/TqkLibrary.VpnClient.ZeroTier/Vl2/NetworkConfigCodec.cs:101`, `src/TqkLibrary.VpnClient.Tunnels/WireGuardConfFile.cs:108`.
- **Vì sao**: chuỗi máy đọc phải parse Invariant; rủi ro thực tế thấp nhưng lặp ở nhiều khu vực. Cách sửa: một helper parse Invariant dùng chung (hoặc truyền `NumberStyles.Integer, CultureInfo.InvariantCulture` tại chỗ).
- **Ngày ghi**: 2026-12-06.
