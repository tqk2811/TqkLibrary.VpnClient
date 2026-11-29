# Backlog: Ppp, Pptp, L2tp, Drivers.Pptp/L2tpIpsec/L2tpv3Eth/Sstp

### [Cao] PPTP: sau handshake không ai đọc kênh điều khiển TCP/1723

- Vấn đề: `PptpConnection.EstablishAsync` chỉ đọc control connection trong lúc SCCRQ/OCRQ; sau đó chỉ có timer gửi Echo-Request, không có vòng đọc. Echo-Request của PAC không bao giờ được trả lời (auto-reply chỉ chạy bên trong `ReadMessageAsync`), Echo-Reply/Call-Disconnect-Notify/Stop-Control-Connection-Request/Set-Link-Info của server bị bỏ qua và dồn trong buffer TCP.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Pptp/PptpConnection.cs:184`, `src/TqkLibrary.VpnClient.Drivers.Pptp/PptpConnection.cs:244`, `src/TqkLibrary.VpnClient.Pptp/PptpControlConnection.cs:181`
- Vì sao: RFC 2637 §2.13: PAC gửi keepalive và đóng control connection khi không nhận reply → tunnel rớt định kỳ; CDN/StopCCRQ của server không được phát hiện (link "Connected" nhưng chết). Echo của ta cũng không kiểm reply nên không phát hiện peer im lặng. Sửa: chạy vòng `ReadMessageAsync` nền sau handshake, xử lý CDN/StopCCRQ → `OnLinkLost`, đếm Echo-Reply thiếu.
- Ngày ghi: 2026-11-30

### [Cao] PPP MS-CHAPv2 không kiểm Authenticator Response "S=" của server

- Vấn đề: `MsChapV2Authenticator.Handle` trả `Success` ngay khi nhận CHAP code Success, không parse/so sánh "S=<hex>" (RFC 2759 §8.7); cũng nhận Success khi chưa từng có Challenge.
- Vị trí: `src/TqkLibrary.VpnClient.Ppp/Auth/MsChapV2Authenticator.cs:64`
- Vì sao: mất xác thực hai chiều — server giả (DNS/route hijack) chỉ cần gửi Success là client coi như đã xác thực và đẩy traffic vào. Driver IKEv2 EAP đã có logic kiểm (`src/TqkLibrary.VpnClient.Ipsec/Ike/V2/Eap/EapMsChapV2Client.cs:142`). Sửa: dùng `MsChapV2.GenerateAuthenticatorResponse` so sánh constant-time, sai thì trả Failure.
- Ngày ghi: 2026-11-30

### [Vừa] L2tpCodec.DecodeControl / TryDecodeData không kiểm biên header và AVP

- Vấn đề: `DecodeControl` đọc Length, tunnel/session, Ns/Nr, Offset Size mà không kiểm độ dài datagram; `TryDecodeData` kiểm `Length >= 6` nhưng khi bit L/S/O bật thì đọc vượt (vd L=1, datagram 6 byte → đọc index 7); Offset Size không kiểm trước khi đọc. AVP Message Type độ dài 6 (value rỗng) → `AsUInt16` IndexOutOfRange; `AsUInt16/AsUInt32` trên AssignedTunnelId/AssignedSessionId cũng không kiểm `Value.Length`.
- Vị trí: `src/TqkLibrary.VpnClient.L2tp/L2tpCodec.cs:48`, `src/TqkLibrary.VpnClient.L2tp/L2tpCodec.cs:117`, `src/TqkLibrary.VpnClient.L2tp/Models/L2tpAvp.cs:44`
- Vì sao: ném `IndexOutOfRangeException` trong receive loop (hậu quả xem mục "Gói inbound hỏng…" ở [Shared-vi.md](Shared-vi.md)). Sửa: đổi sang `TryDecodeControl` kiểm biên từng trường, kiểm độ dài value AVP trước khi đọc.
- Ngày ghi: 2026-11-30

### [Vừa] MS-CHAPv2 BuildResponse không kiểm Value-Size của Challenge

- Vấn đề: `Handle` chỉ kiểm `packet.Length < 4`; `BuildResponse` đọc `challengePacket[4]` và `Slice(5, valueSize)` không kiểm (Challenge 4 byte hoặc Value-Size vượt phần còn lại → exception), không bắt buộc Value-Size == 16 như RFC 2759.
- Vị trí: `src/TqkLibrary.VpnClient.Ppp/Auth/MsChapV2Authenticator.cs:74`
- Vì sao: exception lan lên receive loop; challenge sai độ dài vẫn được dùng sinh NT-Response. Sửa: yêu cầu `packet.Length >= 21 && packet[4] == 16`, ngược lại bỏ gói.
- Ngày ghi: 2026-11-30

### [Vừa] L2TP: CDN mang Session ID lạ bị áp vào session primary

- Vấn đề: `OnCallDisconnect` khi `sessionId != 0` nhưng không có trong `_sessions` vẫn fallback `_pendingSession ?? _primarySession` và gỡ session đó.
- Vị trí: `src/TqkLibrary.VpnClient.L2tp/L2tpClient.cs:225`
- Vì sao: CDN trễ/trùng cho session phụ đã đóng sẽ hạ tunnel-level `Disconnected` → reconnect oan. Sửa: chỉ fallback khi `sessionId == 0`.
- Ngày ghi: 2026-11-30

### [Vừa] LCP không xử lý Terminate-Request và renegotiation của peer

- Vấn đề: `LcpNegotiator.HandleOtherCode` chỉ xử lý Echo-Request và Protocol-Reject; Terminate-Request (code 5) bị bỏ qua, không gửi Terminate-Ack, không báo link down. Peer gửi lại Configure-Request khi đã Opened thì state vẫn Opened, lớp trên không chạy lại (RFC 1661 §4.1, sự kiện RCR ở trạng thái Opened).
- Vị trí: `src/TqkLibrary.VpnClient.Ppp/LcpNegotiator.cs:98`, `src/TqkLibrary.VpnClient.Ppp/PppNegotiator.cs:116`
- Vì sao: server đóng PPP (idle-timeout, admin kick) thì client không biết, chỉ phát hiện muộn qua keepalive tầng dưới (PPTP thì không phát hiện). Sửa: trả Terminate-Ack + raise sự kiện `Terminated` để driver gọi `OnLinkLost`.
- Ngày ghi: 2026-11-30

### [Vừa] PPTP GRE không bao giờ gửi gói ack-only

- Vấn đề: `PptpGreChannel` chỉ piggy-back ack khi có gói dữ liệu đi ra; không có timer gửi ack-only (S=0, A=1) khi luồng chủ yếu một chiều.
- Vị trí: `src/TqkLibrary.VpnClient.Pptp/Gre/PptpGreChannel.cs:76`
- Vì sao: RFC 2637 §4.4 — PAC dùng sliding window theo `PacketRecvWindowSize` (64, `src/TqkLibrary.VpnClient.Pptp/Models/OutgoingCallRequest.cs:36`); tải xuống lớn, ít gói đi lên làm PAC tắc window/giảm throughput. Sửa: khi `_ackPending` quá vài chục ms không có gói ra thì gửi ack-only.
- Ngày ghi: 2026-11-30

### [Vừa] MPPE Encrypt không đồng bộ giữa các luồng gửi; thứ tự coherency có thể lệch thứ tự GRE seq

- Vấn đề: `MppePppFrameChannel.SendAsync` gọi `send.Encrypt` ngoài lock; `MppeSession.Encrypt` thay đổi RC4 state + `_coherencyCount` không thread-safe. Seq GRE được cấp riêng sau đó trong `PptpGreChannel.SendAsync`.
- Vị trí: `src/TqkLibrary.VpnClient.Pptp/Ccp/MppePppFrameChannel.cs:276`, `src/TqkLibrary.VpnClient.Crypto/Mppe/MppeSession.cs:63`
- Vì sao: control (`SendControl` fire-and-forget, timer LCP/IPCP) và IP data có thể gửi đồng thời → keystream hỏng/coherency trùng, server giải mã rác (stateful mode mất đồng bộ tới lần flush). Sửa: một lock bao cả Encrypt + cấp seq GRE.
- Ngày ghi: 2026-11-30

### [Thấp] PppNegotiator chấp nhận Configure-Nak/Reject không khớp Identifier

- Vấn đề: nhánh Nak/Reject không so `parsed.Identifier == _lastRequestId` (nhánh Ack thì có).
- Vị trí: `src/TqkLibrary.VpnClient.Ppp/PppNegotiator.cs:127`
- Vì sao: Nak/Reject trễ cho request cũ làm build lại request + reset bộ đếm. Sửa: bỏ qua khi Identifier không khớp (RFC 1661 §5.3/5.4).
- Ngày ghi: 2026-11-30

### [Thấp] HdlcDecoder không giới hạn kích thước buffer frame

- Vấn đề: `_buffer` tăng vô hạn khi luồng byte không có cờ 0x7E.
- Vị trí: `src/TqkLibrary.VpnClient.Ppp/Framing/HdlcDecoder.cs:35`
- Vì sao: peer/stream lỗi làm phình bộ nhớ. Sửa: bỏ frame khi vượt MRU + overhead (vd 2048 byte).
- Ngày ghi: 2026-11-30

### [Thấp] Thiếu test cho các đường decode inbound lỗi

- Vấn đề: chưa thấy test truncated/malformed cho `L2tpCodec.DecodeControl`, `MsChapV2Authenticator` (Challenge ngắn, Success thiếu/sai S=), và test "vòng nhận sống sót sau gói hỏng" cho `PptpGreChannel`.
- Vị trí: `src/TqkLibrary.VpnClient.L2tp/L2tpCodec.cs:48`, `src/TqkLibrary.VpnClient.Ppp/Auth/MsChapV2Authenticator.cs:50`, `src/TqkLibrary.VpnClient.Pptp/Gre/PptpGreChannel.cs:90`
- Vì sao: các đường này nhận dữ liệu từ mạng; cần test chặn hồi quy khi sửa các mục trên.
- Ngày ghi: 2026-11-30

### [Thấp] Sstp: `ApplyReconnect` không cập nhật IPv6

- Vấn đề: `SstpVpnSession.ApplyReconnect` chỉ cập nhật `AssignedAddress` và DNS. `AssignedAddressV6` cùng phần global IPv6 (`TunnelConfigIpv6.ApplyGlobalIpv6`) giữ giá trị của lần connect đầu, trong khi mỗi attempt reset `_ipv6Config` và có thể nhận địa chỉ khác.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpVpnSession.cs:32-38`; `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpDriver.cs:60-65`
- Vì sao: khi bật `enableIpv6`, địa chỉ v6 cũ sau reconnect. Sửa: truyền `connection.AssignedAddressV6`/`Ipv6Config` vào `ApplyReconnect`.
- Ngày ghi: 2026-11-30

### [Thấp] Sstp: crypto binding luôn dùng SHA-256, bỏ qua bitmask hash của server

- Vấn đề: chỉ lấy nonce từ `CryptoBindingReq`, bỏ qua byte bitmask (`Value[3]`), và `BuildCryptoBinding` cứng `CertHashProtocolSha256`. [MS-SSTP] cho server chỉ báo SHA-1 (bitmask 0x01).
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpConnection.cs:188-193`; `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpCryptoBinding.cs:27`
- Vì sao: với server chỉ có SHA-1, Compound MAC bị từ chối và link không lên. Sửa: đọc bitmask, ưu tiên SHA-256 nếu có, không thì dùng HMAC-SHA1 và SHA-1 cert hash.
- Ngày ghi: 2026-11-30

### [Thấp] Sstp: không kiểm độ dài 12 bit khi đóng gói hoặc đọc gói

- Vấn đề: `SendPacketAsync` và `SstpControlCodec.BuildBody` cắt `length` vào 12 bit (`& 0x0F`) mà không ném lỗi khi lớn hơn 4095. `ReadPacketAsync` gặp `length < 4` thì `bodyLength` âm nên đọc 0 byte, im lặng lệch khung.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpTransport.cs:100-106`, `:122-127`; `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpControlCodec.cs:18-26`
- Vì sao: frame PPP lớn hơn 4091 byte làm hỏng luồng; header lỗi từ server làm lệch khung thay vì báo lỗi. Sửa: ném `ArgumentOutOfRangeException` khi lớn hơn 4095, và `IOException` khi `length < 4`.
- Ngày ghi: 2026-11-30
