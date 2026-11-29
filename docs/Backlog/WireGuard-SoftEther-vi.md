# Backlog: WireGuard, AmneziaWg, SoftEther

### [Cao] WireGuard responder (acceptInbound) nhận initiation từ BẤT KỲ ai, không xác thực static key của peer

- Vấn đề: `OnInitiation` lặp qua các peer, kiểm `VerifyIncomingMac1` rồi `ConsumeInitiation(init, out _, out _)`. Nhưng `_selfMac` được khoá bằng static public của CHÍNH MÌNH (giống nhau cho mọi peer), nên peer đầu tiên luôn khớp mac1. `ConsumeInitiation` chỉ dùng static riêng của mình, giải ra static của initiator, nhưng code vứt đi (`out _`) và không so với `peer.Config.PublicKey`. Kết quả: ai biết public key của node đều handshake được dưới danh nghĩa peer 0. Không có PSK thì mạo danh trọn vẹn (gửi được gói IP vào tunnel). Có PSK thì vẫn thay được `peer.Active`/channel của peer thật, tức là DoS. Nhiều peer thì initiation của peer 2 cũng bị gán nhầm vào peer 0.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.WireGuard/WireGuardConnection.cs:345-347`; `src/TqkLibrary.VpnClient.WireGuard/Handshake/WireGuardHandshake.cs` (`ConsumeInitiation`, `VerifyIncomingMac1`)
- Vì sao: whitepaper §5.4.2 yêu cầu responder tra peer theo static key đã giải mã. Cách sửa: ConsumeInitiation một lần, lấy `initiatorStaticPublic`, tìm peer có `PublicKey` khớp (so constant-time), không khớp thì drop. Thêm test cho initiator lạ.
- Ngày ghi: 2026-11-30

### [Cao] Không chống replay initiation theo TAI64N (responder)

- Vấn đề: `ConsumeInitiation` trả `timestamp` nhưng `OnInitiation` bỏ qua (`out _`), cũng không lưu timestamp lớn nhất của từng peer. Kẻ nghe lén phát lại một type-1 cũ hợp lệ thì node lại sinh response mới, đặt `peer.Active = session` mới và gọi `BindSession`, làm session đang chạy bị thay bằng session mà initiator thật không có khoá. Tunnel đứt cho tới lần rekey sau.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.WireGuard/WireGuardConnection.cs:347-365`
- Vì sao: whitepaper §5.1/§5.4.2 bắt buộc từ chối initiation có timestamp ≤ timestamp lớn nhất đã nhận từ peer đó. Cách sửa: lưu `LastTimestamp` trong `Peer`, so bằng `WireGuardTai64n.Compare`, drop nếu không mới hơn.
- Ngày ghi: 2026-11-30

### [Vừa] SoftEther: keep-alive timer ghi song song với data path lên cùng SslStream

- Vấn đề: `KeepAliveTickAsync` (timer thread) gọi `mux.SendBlockAsync`, trong khi `SoftEtherEthernetChannel.WriteFrameAsync` (stack IP, ARP, DHCP) cũng gọi cùng hàm đó. Khi chỉ có 1 connection, cả hai đều ghi vào cùng `TlsByteStream`. Cả mux lẫn `TlsByteStream.WriteAsync` không có lock, mà `SslStream` không cho hai write chạy cùng lúc (ném `NotSupportedException`/đan xen record). Lỗi văng ở write data làm rơi frame, hoặc làm hỏng luồng block. Chưa thấy lớp nào ở trên tuần tự hoá việc ghi.
- Vị trí: `src/TqkLibrary.VpnClient.SoftEther/DataChannel/SoftEtherMultiConnectionMux.cs:247-252`; `src/TqkLibrary.VpnClient.Drivers.SoftEther/SoftEtherConnection.cs:486-500`; `src/TqkLibrary.VpnClient.Transport.Tls/TlsByteStream.cs:107-118`
- Vì sao: một block ghi dở hoặc bị đan xen sẽ làm server desync. Cách sửa: thêm `SemaphoreSlim(1)` cho từng connection trong mux (hoặc trong `TlsByteStream.WriteAsync`).
- Ngày ghi: 2026-11-30

### [Vừa] SoftEther: rò socket TLS khi handshake hoặc additional_connect lỗi

- Vấn đề: trong `EstablishAsync`, `primary` chỉ được giao cho mux ở dòng 214. Nếu `handshake.RunAsync` ném lỗi (login bị từ chối, timeout, huỷ) thì `primary` không ai dispose. Tương tự, trong `OpenAdditionalConnectionsAsync`, `extra` lỗi handshake thì `break` mà không dispose. Khi huỷ giữa chừng (`ThrowIfCancellationRequested`) thì toàn bộ `connections` đã mở cũng bị bỏ lại. `CleanupAttemptResourcesAsync` chỉ dọn `_mux`. Reconnect lặp lại nhiều lần sẽ tích dần socket.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.SoftEther/SoftEtherConnection.cs:183-214`, `:262-273`
- Vì sao: tài nguyên mạng rò theo mỗi lần thử. Cách sửa: bọc try/catch và dispose các transport chưa được mux nhận.
- Ngày ghi: 2026-11-30

### [Vừa] SoftEther: Content-Length từ server không giới hạn, cấp phát mảng tuỳ ý

- Vấn đề: `HttpMessageReader` parse `Content-Length` thành `int` rồi `new byte[contentLength]` mà không có trần (header thì có cap 16 KB). Server độc (cert mặc định không kiểm, xem backlog TLS) hoặc server lỗi gửi `Content-Length: 2000000000` là cấp phát ~2 GB, dẫn tới OOM. Code cũng không kiểm mã trạng thái HTTP: response 403/500 có body sẽ bị parse như PACK và báo lỗi khó hiểu.
- Vị trí: `src/TqkLibrary.VpnClient.SoftEther/SoftEtherHandshake.cs:306-309`, `:342-356`
- Vì sao: DoS phía client. Cách sửa: cap body (vd ≤ `PackConstants.MaxValueSize` hoặc vài MB) và kiểm status line `200`.
- Ngày ghi: 2026-11-30

### [Vừa] WireGuard: trạng thái peer/session bị sửa từ nhiều thread mà không có lock, cộng thêm lỗi thứ tự Initiated/Completed

- Vấn đề: `OnInboundDatagram` chạy trên receive pump (mỗi transport một pump), `TimerTickAsync` chạy trên thread của Timer (tick sau có thể chồng tick trước đang `await`), còn `OnDataSent` chạy trên thread gửi. Các thread này cùng đọc/ghi `peer.Active`/`Pending`, `WireGuardHandshake` và các field của `WireGuardPeerState` mà không có lock. Riêng `StartHandshake` gửi initiation (fire-and-forget) TRƯỚC khi gán `peer.Pending`/`Active` và trước `OnHandshakeInitiated`. Nếu response về sớm (loopback, LAN) thì `MatchPendingHandshake` không thấy session, hoặc `OnHandshakeCompleted` chạy trước rồi `OnHandshakeInitiated` bật lại `_handshakeInFlight = true`. Hậu quả: resend vô ích, rồi `AbandonHandshake` sau 90 s gây link-lost giả.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.WireGuard/WireGuardConnection.cs:166-177`, `:233-244`, `:509-516`; `src/TqkLibrary.VpnClient.WireGuard/WireGuardPeerState.cs` (toàn bộ field không đồng bộ)
- Vì sao: race dẫn tới mất session hoặc reconnect giả. Cách sửa: gán Pending/Active và gọi `OnHandshakeInitiated` trước khi gửi; tuần tự hoá control plane bằng một lock theo peer.
- Ngày ghi: 2026-11-30

### [Vừa] WireGuard peer-to-peer: cả hai bên cùng rekey theo thời gian, làm tie-break vô hiệu

- Vấn đề: tie-break chỉ áp cho lần initiate đầu. Sau đó `WireGuardPeerState.NeedsRekey` (REKEY_AFTER_TIME = 120 s) kích hoạt ở CẢ HAI phía, kể cả phía vốn là responder. Hai node lập session gần cùng lúc nên rekey gần cùng lúc. `OnInitiation` đặt `peer.Pending = null`, nên response cho initiation của chính mình bị drop ("no matching pending handshake"). Mỗi bên sẽ giữ một responder session khác nhau (A dùng khoá từ init của B, B dùng khoá từ init của A), hai bên không giải mã được gói của nhau, và tunnel chết tới lần rekey hoặc reconnect sau.
- Vị trí: `src/TqkLibrary.VpnClient.WireGuard/WireGuardPeerState.cs:413-424`; `src/TqkLibrary.VpnClient.Drivers.WireGuard/WireGuardConnection.cs:361-364`, `:492-494`
- Vì sao: theo whitepaper §6.2, chỉ initiator của session hiện tại mới rekey sau REKEY_AFTER_TIME; responder chỉ rekey ở mốc REJECT_AFTER_TIME − KEEPALIVE − REKEY_TIMEOUT. Cách sửa: ghi nhận vai trò của session và đổi điều kiện rekey cho responder. Kết luận này suy ra từ việc đọc code, chưa chạy thử; nên thêm test hai node.
- Ngày ghi: 2026-11-30

### [Thấp] WireGuard: chờ handshake bị huỷ bởi user lại báo là timeout

- Vấn đề: `WaitForFirstUpAsync` đăng ký cả token timeout lẫn token của caller vào `TrySetResult(false)`. Caller huỷ thì `EstablishAsync` ném `VpnConnectionException("handshake timed out")` thay vì `OperationCanceledException`.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.WireGuard/WireGuardConnection.cs:617-622`, `:189-195`
- Vì sao: sai ngữ nghĩa huỷ, có thể khiến reconnect loop coi đây là lỗi kết nối. Cách sửa: `cancellationToken.ThrowIfCancellationRequested()` khi kết quả là false.
- Ngày ghi: 2026-11-30

### [Thấp] WireGuardReplayProtector: counter có low 32-bit = 0xFFFFFFFF luôn bị loại, cửa sổ replay chỉ 64

- Vấn đề: `low + 1u` tràn thành 0 khi `low == 0xFFFFFFFF`, mà `AntiReplayWindow.Check(0)` trả false nên gói hợp lệ bị drop (và `Commit(0)` ghi sai bitmap). Ngoài ra cửa sổ chỉ 64 slot, trong khi WireGuard tham chiếu dùng khoảng 2048–8192, nên gói đến lệch thứ tự nhiều sẽ bị drop.
- Vị trí: `src/TqkLibrary.VpnClient.WireGuard/DataChannel/WireGuardReplayProtector.cs:39`, `:51-63`; `src/TqkLibrary.VpnClient.Crypto` (`AntiReplayWindow`, `WindowSize = 64`)
- Vì sao: drop sai, tuy hiếm. Cách sửa: dùng cửa sổ 64-bit counter riêng cho WireGuard (RFC 6479) với kích thước ≥ 2048.
- Ngày ghi: 2026-11-30

### [Thấp] SoftEtherAuth: `ToUpperInvariant` khác `StrUpper` của SoftEther với ký tự ngoài ASCII

- Vấn đề: username được `ToUpperInvariant()` rồi lấy byte thấp. Với ký tự Latin-1 như `ÿ` (U+00FF → U+0178), byte thấp thành `0x78` ('x'), còn `µ`/`ß` cũng đổi khác. SoftEther chỉ upper-case a–z, nên hash mật khẩu sai và login thất bại với username không thuần ASCII. `SoftEtherAuth.Ansi` còn chép trùng `SoftEtherAnsi.GetBytes`.
- Vị trí: `src/TqkLibrary.VpnClient.SoftEther/SoftEtherAuth.cs:583`, `:620-627`
- Vì sao: sai lệch giao thức ở trường hợp biên. Cách sửa: chỉ upper-case ASCII a–z và dùng lại `SoftEtherAnsi`.
- Ngày ghi: 2026-11-30

### [Thấp] AmneziaWG: junk chỉ gửi trước initiation đầu tiên của transport, Jc/Jmax không có trần

- Vấn đề: `_junkSent` là cờ một lần cho cả đời transport, nên các initiation sau (rekey mỗi 2 phút, resend) không có junk đi trước. amneziawg-go gửi Jc junk trước mỗi handshake initiation, nên mẫu handshake lộ ra cho DPI. Kết luận này đối chiếu theo trí nhớ về amneziawg-go, cần xác minh lại. `Validate` cũng không chặn trần `Jc`/`Jmax` (amnezia giới hạn Jc ≤ 128, Jmax ≤ 1280), nên cấu hình sai có thể sinh datagram > MTU hoặc hàng nghìn gói.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.AmneziaWg/AmneziaWgDatagramTransport.cs:213`; `src/TqkLibrary.VpnClient.Drivers.AmneziaWg/Models/AmneziaWgParameters.cs:376-389`
- Vì sao: giảm hiệu quả obfuscation, cấu hình sai không bị bắt. Cách sửa: gửi junk trước mỗi initiation (không phải lần resend) và thêm trần trong `Validate`.
- Ngày ghi: 2026-11-30

### [Thấp] IpPrefix.TryParse dùng culture hiện hành cho độ dài prefix

- Vấn đề: `int.TryParse(lengthPart, out prefixLength)` không truyền `NumberStyles`/`CultureInfo.InvariantCulture`. Nó chấp nhận khoảng trắng hoặc dấu theo culture, ví dụ `"10.0.0.0/ 8"`, và kết quả phụ thuộc culture của máy.
- Vị trí: `src/TqkLibrary.VpnClient.WireGuard/Routing/IpPrefix.cs:309`
- Vì sao: parse AllowedIPs không xác định theo máy. Cách sửa: `int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out ...)`.
- Ngày ghi: 2026-11-30

### [Thấp] SoftEther dùng System.Random cho unique-id phiên

- **Vấn đề**: `SoftEtherHandshake` mặc định `new Random()` và `SoftEtherConnection` truyền `new Random()` để sinh `unique_id` của client.
- **Vị trí**: `src/TqkLibrary.VpnClient.SoftEther/SoftEtherHandshake.cs:31`, `:174`; `src/TqkLibrary.VpnClient.Drivers.SoftEther/SoftEtherConnection.cs:188`.
- **Vì sao**: giá trị gửi lên server để định danh phiên nên lấy từ RNG mật mã (`RandomNumberGenerator`) như AmneziaWg đang làm; `Random` đoán được và trên .NET Framework nhiều instance tạo gần nhau có thể trùng seed.
- **Ngày ghi**: 2026-11-30.
