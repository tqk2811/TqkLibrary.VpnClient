# Backlog: Mesh: ZeroTier, Tailscale, Nebula, Tinc, N2n

### [Cao] Tinc: Disconnect/reconnect treo vĩnh viễn trên netstandard2.0 vì vòng nhận UDP không huỷ được

- Vấn đề: `UdpDatagramSocket.ReceiveAsync` nhánh `#else` (netstandard2.0) gọi `_client.ReceiveAsync()` không có token, chỉ kiểm token SAU khi có datagram. `CleanupAttemptResourcesAsync` huỷ `_loopCts` rồi `await udpReceive` (dòng 424) TRƯỚC khi `udp.DisposeAsync()` (dòng 430), nên vòng nhận chỉ thoát khi server gửi thêm một datagram UDP. Sau khi ngắt thì server không còn gửi gì, nên `DisconnectAsync`/`DisposeAsync`/reconnect treo mãi.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Tinc/Transport/TincSocketTransportFactory.cs:72-86`; `src/TqkLibrary.VpnClient.Drivers.Tinc/TincConnection.cs:421-430`
- Vì sao: người dùng .NET Framework (nhận asset netstandard2.0) bị treo khi ngắt hoặc tự kết nối lại, đây là luồng dùng bình thường. Sửa: dispose `udp` (và `meta`) trước khi await các task vòng lặp, hoặc `using (token.Register(() => _client.Dispose()))` trong `ReceiveAsync`.
- Ngày ghi: 2026-11-30

### [Vừa] Nebula: chứng chỉ responder chỉ được kiểm chữ ký, không kiểm hạn/IsCa/issuer

- Vấn đề: `VerifyResponderCert` chỉ gọi `VerifySignature`; không kiểm `NotBefore`/`NotAfter`, không từ chối cert có `IsCa = true`, không so `Issuer` với fingerprint CA, không kiểm overlay IP của peer khớp cert. `NebulaCertificateValidator` cũng không có API kiểm hạn.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Nebula/NebulaConnection.cs:285-293`; `src/TqkLibrary.VpnClient.Nebula/Certificate/NebulaCertificateValidator.cs:28-33`
- Vì sao: cert đã hết hạn (hoặc bị thu hồi bằng cách cho hết hạn) của bất kỳ node nào cùng CA vẫn được chấp nhận làm peer, khác hành vi nebula gốc. Sửa: thêm kiểm thời hạn theo clock, `!IsCa`, `Issuer == ComputeFingerprint(CA)`.
- Ngày ghi: 2026-11-30

### [Vừa] Nebula: gói stage-2 giả làm hỏng trạng thái Noise của handshake đang chờ

- Vấn đề: `OnHandshakeResponse` chọn session chỉ theo `RemoteIndex` (= initiatorIndex, gửi dạng rõ trong stage-1) rồi gọi thẳng `ConsumeResponse` trên chính `NebulaNoiseIxHandshake` đang chờ. `ConsumeResponse` đã `MixHash`/`MixKey` vào `_state` trước khi AEAD thất bại và không rollback, nên một gói giả (kẻ on-path, hoặc bản sao/hỏng) đến trước khiến response thật sau đó luôn fail; handshake chỉ còn chờ hết timeout (stage-1 resend dùng lại cùng transcript nên không cứu được).
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Nebula/NebulaConnection.cs:242-257`; `src/TqkLibrary.VpnClient.Nebula/Handshake/NebulaNoiseIxHandshake.cs:152-178`
- Vì sao: DoS handshake chỉ với một gói UDP. Sửa: snapshot/clone SymmetricState trước khi consume (hoặc consume trên bản sao, chỉ commit khi thành công).
- Ngày ghi: 2026-11-30

### [Vừa] Tailscale: lấy control key qua HTTP rõ khi ServerUrl là http, mở đường MITM lộ preauth key

- Vấn đề: `FetchControlKeyAsync` lấy `/key` bằng `HttpClient` theo scheme của `ServerUrl`; với `http://` (headscale hay dùng) key không được xác thực. Noise ts2021 chỉ an toàn nếu control key đúng; kẻ MITM thay key là giải được kênh Noise và đọc `RegisterRequest.Auth.AuthKey` (preauth key). Ngoài ra `Ts2021Connector` dùng callback TLS `=> true` (không thuộc mục backlog TLS hiện có), nên kể cả `https` thì chỉ còn phụ thuộc `/key` được fetch qua TLS chuẩn.
- Vị trí: `src/TqkLibrary.VpnClient.Tailscale/Control/TailscaleControlClient.cs:110-120`; `src/TqkLibrary.VpnClient.Tailscale/Control/Ts2021Connector.cs:62`
- Vì sao: preauth key là bí mật đăng ký node. Sửa: cho phép cấu hình pin control public key, cảnh báo/từ chối http khi không pin.
- Ngày ghi: 2026-11-30

### [Vừa] Tinc: ghi meta-connection đồng thời, không khoá, làm lệch seqno AEAD của SPTPS

- Vấn đề: `TincMetaConnection.SendRequestAsync` gọi `_record.EncodeRecord` (lấy `_outSeqno++`, không atomic) rồi `_stream.WriteAsync` mà không có lock. Có ba nơi ghi đồng thời: vòng `MetaReadLoopAsync` (trả PONG, dòng 280), `HandleAnsKey` chạy kiểu fire-and-forget (`_ = FeedDataHandshakeRecordAsync`, gửi SIG qua ANS_KEY, dòng 317/349) và `EstablishAsync` (REQ_KEY, gửi sau khi vòng đọc đã chạy, dòng 148 rồi 153). Hai record có thể ra wire khác thứ tự seqno, hoặc cùng seqno.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Tinc/Meta/TincMetaConnection.cs:95-100`; `src/TqkLibrary.VpnClient.Tinc/Sptps/SptpsRecordLayer.cs:47`; `src/TqkLibrary.VpnClient.Drivers.Tinc/TincConnection.cs:280`, `:317`
- Vì sao: tincd giải mã bằng nonce = seqno đếm tuần tự, nên lệch một record là auth fail và server cắt meta-connection (khó tái hiện). Sửa: thêm `SemaphoreSlim` bao cả bước encode và bước write trong `SendRequestAsync`.
- Ngày ghi: 2026-11-30

### [Vừa] Tinc: không có phát hiện mất kết nối (không PING, không timeout, vòng UDP chết im lặng)

- Vấn đề: `StopAttemptLoop` rỗng, không có timer. Mất kết nối chỉ được phát hiện khi meta TCP trả EOF hoặc ném lỗi. Không gửi PING, không theo dõi việc nhận PING/dữ liệu. `RunReceiveLoopAsync` chỉ bắt `OperationCanceledException`, nên một `SocketException` (vd ICMP port-unreachable thành WSAECONNRESET trên UDP đã connect ở Windows) làm task faulted mà không ai gọi `OnLinkLost`.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Tinc/TincConnection.cs:443-446`, `:149-150`; `src/TqkLibrary.VpnClient.Drivers.Tinc/Transport/TincSocketTransportFactory.cs:89-102`
- Vì sao: server chết hoặc NAT rớt mà không có FIN thì TCP treo, data plane chết vĩnh viễn và supervisor không bao giờ reconnect. Sửa: timer theo `PingInterval/PingTimeout` của tinc (gửi PING, hết hạn thì `OnLinkLost`), và vòng UDP ném lỗi thì gọi `OnLinkLost`.
- Ngày ghi: 2026-11-30
- Ghi chú: phần vòng UDP chết do SocketException đã gộp vào mục chung "Vòng nhận UDP chết im lặng…" ở [Shared-vi.md](Shared-vi.md).

### [Vừa] N2n -H: bỏ qua timestamp khi giải mã header, không chống replay

- Vấn đề: `OnInboundDatagram` gọi `TryDecryptHeader(buffer, _headerEnc, out _)` và vứt stamp đi, không kiểm cửa sổ thời gian (TIME_STAMP_FRAME) hay tính tăng dần như edge n2n gốc (`time_stamp_verify_and_update`).
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.N2n/N2nConnection.cs:193`
- Vì sao: datagram cũ bắt được có thể phát lại vô hạn (gói PACKET, REGISTER_SUPER_ACK/REGISTER). Sửa: kiểm |stamp − now| ≤ 16s và stamp > stamp trước của supernode, sai thì drop.
- Ngày ghi: 2026-11-30

### [Thấp] Tailscale: CancellationToken không được tôn trọng ở vài bước kết nối

- Vấn đề: `http.GetStringAsync(keyUrl)` không truyền token; `ssl.AuthenticateAsClientAsync(host)` không có token/timeout; netstandard `tcp.ConnectAsync` không token. Server treo là `LoginAsync` treo vô hạn (HttpClient của kênh control đặt `Timeout = Infinite`).
- Vị trí: `src/TqkLibrary.VpnClient.Tailscale/Control/TailscaleControlClient.cs:113`; `src/TqkLibrary.VpnClient.Tailscale/Control/Ts2021Connector.cs:52-63`
- Vì sao: hủy kết nối không có tác dụng. Sửa: dùng overload có token (net5+) hoặc `Register(() => tcp.Dispose())`.
- Ngày ghi: 2026-11-30

### [Thấp] Tailscale: độ dài early-noise từ server không giới hạn

- Vấn đề: `SkipEarlyNoiseAsync` ép `uint` sang `int` rồi `new byte[length]`; giá trị ≥ 2^31 thành âm gây `OverflowException`, giá trị lớn gây cấp phát tới ~2 GB. (Khối map đã có giới hạn 64 MiB, chỗ này thì chưa.)
- Vị trí: `src/TqkLibrary.VpnClient.Tailscale/Control/Noise/Ts2021NoiseStream.cs:66-68`
- Vì sao: dữ liệu đã qua Noise nên chỉ server độc hại mới khai thác được. Sửa: chặn trên (vd 64 KiB) như `ReadFramedBlockAsync`.
- Ngày ghi: 2026-11-30

### [Thấp] ZeroTier: EXT_FRAME đến không kiểm network id

- Vấn đề: `DeliverExtFrame` giải mã và đẩy frame lên stack mà không so `ext.Network` với `_network`.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.ZeroTier/DataChannel/ZeroTierEthernetChannel.cs:130-135`
- Vì sao: peer cùng ở nhiều network có thể bơm frame của network khác vào tunnel. Sửa: `if (ext.Network != _network) return;`.
- Ngày ghi: 2026-11-30

### [Thấp] ZeroTier: trường `_comSent` không bao giờ được set (code chết)

- Vấn đề: `_comSent` chỉ được đọc, không chỗ nào ghi; hiện vô hại vì `ZeroTierConnection` truyền `certificateOfMembership: null`, nhưng nếu truyền COM thì mọi EXT_FRAME đều đính kèm COM mãi (trái comment "only until the peer has seen it once").
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.ZeroTier/DataChannel/ZeroTierEthernetChannel.cs:45,108`
- Vì sao: hành vi trái doc comment. Sửa: xóa nhánh COM-attached (cờ đã deprecated) hoặc set `_comSent` sau lần gửi đầu.
- Ngày ghi: 2026-11-30

### [Thấp] Tinc: host file chỉ nhận dạng `Key = Value`, bỏ qua `Key Value`

- Vấn đề: `TincHostConfig.Parse` bỏ mọi dòng không có `=`. Parser của tinc (`conf.c`) chấp nhận cả khoảng trắng hoặc tab làm dấu phân cách (vd `Address 1.2.3.4`, `Port 655`). Ngoài ra `Address = host port` (cổng viết cùng dòng) được giữ nguyên chuỗi và đưa thẳng vào `ResolveAsync`.
- Vị trí: `src/TqkLibrary.VpnClient.Tinc/Hosts/TincHostConfig.cs:43-44`; `src/TqkLibrary.VpnClient.Drivers.Tinc/TincConnection.cs:168-170`
- Vì sao: host file hợp lệ của tinc bị đọc thiếu khoá hoặc địa chỉ, gây lỗi "no Ed25519PublicKey" hoặc resolve fail. Sửa: tách theo ký tự đầu tiên trong `" \t="`, và tách phần cổng của `Address`.
- Ngày ghi: 2026-11-30

### [Thấp] Tinc: handshake data-plane bị bỏ qua sau khi đã keyed (không theo KEX mới của peer)

- Vấn đề: `FeedDataHandshakeRecordAsync` return ngay khi `handshake.IsVerified`, và `HandleReqKeyAsync` không tạo phiên mới khi peer gửi REQ_KEY/KEX mới (peer khởi động lại phiên SPTPS UDP hoặc force-KEX). Kết hợp với việc không có phát hiện mất kết nối (mục trên), data plane có thể chết mà không phục hồi.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Tinc/TincConnection.cs:323-336`, `:300-309`
- Vì sao: tunnel một chiều hoặc chết sau khi tincd tái lập khoá. Sửa: gặp KEX mới (seqno 0 hoặc REQ_KEY loại REQ_KEY) thì tạo `SptpsHandshake` mới và trả lời; nên đối chiếu thêm với hành vi rekey của tincd 1.1.
- Ngày ghi: 2026-11-30

### [Thấp] N2n decode không kiểm version của common header

- Vấn đề: `TryReadCommon`/`TryPeekHeader` không so `header.Version` với `N2nConstants.PktVersion` (3).
- Vị trí: `src/TqkLibrary.VpnClient.N2n/N2nPacketCodec.cs:343-350`
- Vì sao: n2n gốc bỏ gói sai version, còn ở đây gói của version khác bị parse sai layout. Sửa: thêm kiểm version.
- Ngày ghi: 2026-11-30
