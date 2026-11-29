# Backlog

### [Cao] TLS mặc định chấp nhận mọi chứng chỉ khi không truyền callback

- **Vấn đề**: `TlsByteStream` trả `_certificateValidationCallback?.Invoke(...) ?? true`, tức không có callback thì bỏ qua toàn bộ kiểm tra chứng chỉ (cả `sslPolicyErrors`). Các driver gửi thông tin đăng nhập qua kênh này đều để callback mặc định là `null`: `OpenConnectSocketTransportFactory` (form đăng nhập ocserv/AnyConnect gửi password), `SoftEtherTlsTransportFactory`, constructor `SstpTransport(string host, ...)`, `VpnClientBuilder.UseOpenConnect(...)` (doc ghi "null = accept any cert").
- **Vị trí**: `src/TqkLibrary.VpnClient.Transport.Tls/TlsByteStream.cs:71-75`; `src/TqkLibrary.VpnClient.Drivers.OpenConnect/Transport/OpenConnectSocketTransportFactory.cs:21`; `src/TqkLibrary.VpnClient.Drivers.SoftEther/Transport/SoftEtherTlsTransportFactory.cs:32`; `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpTransport.cs:39`; `src/TqkLibrary.VpnClient/VpnClientBuilder.cs:358-360`.
- **Vì sao**: kẻ MITM tự ký chứng chỉ là đọc được password/cookie (OpenConnect gửi password dạng form trong TLS). Nên mặc định dùng kiểm tra chuẩn (`sslPolicyErrors == None`) và chỉ cho tắt khi người gọi chủ động truyền callback "accept any".
- **Ngày ghi**: 2026-11-30.

### [Vừa] ReconnectingVpnConnection: đua giữa OnLinkLost và DisconnectCoreAsync/DisposeCoreAsync

- **Vấn đề**: `OnLinkLost` bật `_supervisorActive` trong lock nhưng gán `_supervisor = Task.Run(...)` NGOÀI lock (dòng 173). `DisconnectCoreAsync` đọc `_supervisor` (dòng 245) có thể thấy `null` nếu chạy chen vào khoảng đó, nên không chờ supervisor, gọi `CleanupAttemptResourcesAsync` rồi về `Disconnected`; supervisor sau đó vẫn có thể gọi `EstablishAsync` (nếu chưa thấy `_userTeardown`) hoặc đọc `_lifetimeCts.Token` sau khi `DisposeCoreAsync` đã `Dispose` CTS (dòng 256) → `ObjectDisposedException` không ai quan sát. `OnLinkLost` gọi từ timer/receive loop/`ReportLinkDead` (public) nên khoảng đua có thật.
- **Vị trí**: `src/TqkLibrary.VpnClient.Drivers.Core/ReconnectingVpnConnection.cs:149-175`, `:241-249`, `:254-258`.
- **Vì sao**: rò tài nguyên của attempt mới (socket, loop) sau khi người dùng đã ngắt, hoặc lỗi ngầm. Nên lấy token và gán `_supervisor` trong lock, và `DisconnectCoreAsync` đọc `_supervisor` trong cùng lock sau khi đặt `_userTeardown`.
- **Ngày ghi**: 2026-11-30.

### [Thấp] Dispose() đồng bộ không thống nhất giữa các driver

- **Vấn đề**: một nhóm driver dùng `Task.Run(() => DisposeAsync().AsTask()).GetAwaiter().GetResult()` (vd Ayiya, Fou, GreInUdp, GtpU, CiscoIpsec), nhóm khác chặn thẳng `DisposeAsync().AsTask().GetAwaiter().GetResult()` (EoGre, Geneve, Ikev2, L2tpv3Eth, N2n, Nebula, OpenConnect, OpenVpn, SoftEther, Ssh, Tailscale, Tinc, Vtun, Vxlan, VxlanGpe, WireGuard, ZeroTier).
- **Vị trí**: vd `src/TqkLibrary.VpnClient.Drivers.Ayiya/AyiyaConnection.cs:168` so với `src/TqkLibrary.VpnClient.Drivers.OpenVpn/OpenVpnConnection.cs:813`.
- **Vì sao**: sync-over-async; nhóm chặn thẳng chỉ an toàn khi MỌI await trong chuỗi dispose (kể cả code của callback/sự kiện người dùng) đều `ConfigureAwait(false)`, gọi từ UI thread dễ deadlock. Nên gom về một helper chung trong `Drivers.Core`.
- **Ngày ghi**: 2026-11-30.

### [Thấp] SoftEther dùng System.Random cho unique-id phiên

- **Vấn đề**: `SoftEtherHandshake` mặc định `new Random()` và `SoftEtherConnection` truyền `new Random()` để sinh `unique_id` của client.
- **Vị trí**: `src/TqkLibrary.VpnClient.SoftEther/SoftEtherHandshake.cs:31`, `:174`; `src/TqkLibrary.VpnClient.Drivers.SoftEther/SoftEtherConnection.cs:188`.
- **Vì sao**: giá trị gửi lên server để định danh phiên nên lấy từ RNG mật mã (`RandomNumberGenerator`) như AmneziaWg đang làm; `Random` đoán được và trên .NET Framework nhiều instance tạo gần nhau có thể trùng seed.
- **Ngày ghi**: 2026-11-30.
