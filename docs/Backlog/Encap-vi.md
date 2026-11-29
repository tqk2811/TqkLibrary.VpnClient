# Backlog: Encap: Vtun, Vxlan, VxlanGpe, Geneve, GRE/IpEncap, Fou, GreInUdp, GtpU, Ayiya, EoGre

### [Cao] Vtun: frame data quá cỡ không được đọc bỏ, luồng TCP lệch khung

- Vấn đề: `DecodeHeader` trả `BadFrame` với Length = 0 khi độ dài > 2048+100 (tới 4095), và `ReadFrameAsync` chỉ đọc payload khi Type == Data, nên phần thân của khung quá cỡ vẫn nằm lại trong stream. Các byte đó sẽ bị đọc như header khung tiếp theo, làm lệch khung vĩnh viễn (rác thành data/control, có thể ra CONN_CLOSE giả).
- Vị trí: `src/TqkLibrary.VpnClient.Vtun/Wire/VtunFrameCodec.cs:55` (nhánh `length > FrameSize + FrameOverhead`), `src/TqkLibrary.VpnClient.Drivers.Vtun/VtunControlChannel.cs:96` (ReadFrameAsync)
- Vì sao: vtun gốc (tcp_read) đọc bỏ hết `len` byte của khung quá cỡ rồi mới trả VTUN_BAD_FRAME. Sửa: trả kèm độ dài thật cho BadFrame có flags == 0 và để ReadFrameAsync đọc bỏ đúng số byte đó.
- Ngày ghi: 2026-11-30

### [Vừa] GRE nhận: không kiểm Key cấu hình, chấp nhận gói thiếu hoặc sai Key

- Vấn đề: `GreTunnelChannel` gửi đi kèm `_options.Key`, nhưng khi nhận thì không so `packet.Key` với Key đã cấu hình, nên gói không có Key hoặc khác Key vẫn được đẩy lên stack IP.
- Vị trí: `src/TqkLibrary.VpnClient.IpEncap/Gre/GreTunnelChannel.cs:101-113`
- Vì sao: RFC 2890 §2.1 nói Key dùng để nhận diện luồng/tunnel, và Linux ip_gre bỏ gói sai ikey. Ảnh hưởng IpEncap(Gre), Fou(GRE), GreInUdp. Sửa: khi `_options.Key.HasValue` thì drop gói có `packet.Key != _options.Key`.
- Ngày ghi: 2026-11-30

### [Vừa] Vtun: ghi đồng thời lên TCP stream không khoá

- Vấn đề: `WriteDataFrameAsync` (luồng gửi dữ liệu), `WriteControlFrameAsync(EchoReply)` (vòng nhận) và EchoRequest (timer keepalive) cùng gọi `_stream.WriteAsync` mà không có `SemaphoreSlim`. `TcpByteStream.WriteAsync` cũng không khoá.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Vtun/VtunControlChannel.cs:75-85`, `src/TqkLibrary.VpnClient.Drivers.Vtun/VtunConnection.cs:204`, `:243`
- Vì sao: `NetworkStream` không đảm bảo an toàn khi có nhiều lệnh ghi chồng nhau. Lỡ ghi một phần thì khung bị đan xen và peer lệch khung. Sửa: dùng một `SemaphoreSlim(1)` cho mọi lần ghi khung.
- Ngày ghi: 2026-11-30

### [Vừa] Vtun: bước xác thực không có timeout

- Vấn đề: `EstablishAsync` gọi `control.AuthenticateAsync(..., cancellationToken)` mà không có handshake timeout, trong khi `ReconnectingVpnConnection` cũng không đặt timeout. Server nhận TCP nhưng không gửi greeting/CHAL thì lần thử treo mãi, và vòng reconnect kẹt ở lần đó.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Vtun/VtunConnection.cs:81`
- Vì sao: N2n đã có `_handshakeTimeout` (10s) còn Vtun thì chưa. Sửa: dùng linked CTS + `CancelAfter(handshakeTimeout)` bọc quanh AuthenticateAsync.
- Ngày ghi: 2026-11-30

### [Thấp] GTP-U không trả lời Echo Request

- Vấn đề: `GtpUFramingTransport.ReceiveAsync` drop mọi message không phải G-PDU, kể cả Echo Request (type 1).
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.GtpU/GtpUFramingTransport.cs:38`
- Vì sao: TS 29.281 §7.2.1 yêu cầu GTP-U entity trả Echo Response, và UPF/SGW có thể coi path là down rồi ngắt. Sửa: gặp type 1 thì gửi lại type 2 kèm cùng sequence number (và IE Recovery).
- Ngày ghi: 2026-11-30

### [Thấp] GTP-U decode không kiểm bit PT (chấp nhận GTP')

- Vấn đề: `TryDecode` chỉ kiểm Version = 1, không kiểm PT = 1, nên gói GTP' (PT = 0) vẫn được parse như GTP-U.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.GtpU/GtpUHeader.cs:69`
- Vì sao: sai đặc tả và có thể đọc nhầm header. Sửa: thêm `if ((flags & ProtocolTypeBit) == 0) return false;`.
- Ngày ghi: 2026-11-30

### [Thấp] IPIP/SIT passthrough không lọc phiên bản IP bên trong

- Vấn đề: `RawIpPassthroughChannel` gửi và nhận mọi gói bất kể nibble version, nên kiểu IpIp (proto 4) vẫn gửi gói IPv6, kiểu Sit (proto 41) vẫn nhận gói IPv4 và đẩy lên stack.
- Vị trí: `src/TqkLibrary.VpnClient.IpEncap/RawIpPassthroughChannel.cs:40-54`
- Vì sao: RFC 2003/4213 quy định proto 4 chở IPv4, proto 41 chở IPv6. Sửa: truyền version mong đợi vào channel và drop gói lệch version ở cả hai chiều.
- Ngày ghi: 2026-11-30

### [Thấp] Geneve: không bỏ gói OAM (bit O)

- Vấn đề: `TryDecodeGeneve` không kiểm bit O (byte 1, 0x80), nên gói control/OAM bị giao như frame Ethernet dữ liệu.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Geneve/GeneveCodec.cs:44`
- Vì sao: RFC 8926 §3.4 nói gói O = 1 là control và không được chuyển tiếp như dữ liệu tenant. VxlanGpe đã drop OAM, Geneve thì chưa. Sửa: `if ((datagram[1] & 0x80) != 0) return false;`.
- Ngày ghi: 2026-11-30
