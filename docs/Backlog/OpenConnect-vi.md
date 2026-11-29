# Backlog: OpenConnect, Drivers.OpenConnect

### [Vừa] OpenConnect: rò socket TLS khi auth/CONNECT thất bại (mỗi lần reconnect và rekey)

- Vấn đề: `BuildCstpChannelAsync` mở `handle.Stream` rồi chạy `AuthenticateAsync`/`ConnectTunnelAsync`/`ParseConnectResponse` mà không có try/catch dispose. `_stream` chỉ được gán sau khi hàm trả về, nên lỗi ở giữa (sai mật khẩu, HTTP 401, thiếu X-CSTP-Address, huỷ) để stream mồ côi. Hai factory cũng không dispose stream khi `stream.ConnectAsync` (TLS handshake) ném lỗi.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.OpenConnect/OpenConnectConnection.cs:204-241`; `src/TqkLibrary.VpnClient.Drivers.OpenConnect/Transport/OpenConnectSocketTransportFactory.cs:25-33`; `src/TqkLibrary.VpnClient.Drivers.OpenConnect/Transport/OpenConnectBouncyCastleTransportFactory.cs:31-42`
- Vì sao: supervisor reconnect với backoff có thể thử nhiều lần, mỗi lần rò một kết nối TCP/TLS tới gateway. Rekey thất bại (bị nuốt ở `MaybeRekeyAsync`) cũng rò. Sửa: bọc phần sau connect trong try/catch rồi `await stream.DisposeAsync()` và rethrow; factory làm tương tự.
- Ngày ghi: 2026-11-30

### [Vừa] OpenConnect: rekey chạy đua với reconnect/cleanup

- Vấn đề: `_rekeyInProgress` chỉ chặn hai lần rekey chồng nhau, không chặn supervisor. Nếu `OnLinkLost` (DPD/peer close của kênh mới hoặc cũ) chạy `CleanupAttemptResourcesAsync`/`EstablishAsync` trong lúc `RekeyAsync` đang `await BuildCstpChannelAsync`, rekey sẽ ghi đè `_stream/_channel/_recvCts/_receiveTask` bằng tunnel của nó sau khi cleanup đã chạy, hoặc chen vào tunnel của attempt mới. `CleanupAttemptResourcesAsync` không chờ rekey xong.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.OpenConnect/OpenConnectConnection.cs:556-637`, `:670-716`
- Vì sao: rò tunnel CSTP (session ocserv thừa) hoặc hai tunnel cùng sống sau reconnect. Sửa: lưu task rekey và để cleanup huỷ rồi chờ nó, hoặc kiểm một attempt-id/`_loopCts` không đổi trước khi swap.
- Ngày ghi: 2026-11-30

### [Vừa] OpenConnect: form đăng nhập bỏ mất `value` của input hidden/select

- Vấn đề: `TryParseForm` chỉ lấy `name/type/label`, không đọc thuộc tính `value` (input hidden) hay `<option>` mặc định của `<select>`. `FillForm` chỉ điền user/pass/group, nên `BuildReplyRequest` gửi chuỗi rỗng cho mọi field hidden (vd token/`tgroup` của Cisco ASA) và cho `group_list` khi người gọi không truyền `groupSelect`.
- Vị trí: `src/TqkLibrary.VpnClient.OpenConnect/OpenConnectAuthCodec.cs:79-83`; `src/TqkLibrary.VpnClient.Drivers.OpenConnect/OpenConnectConnection.cs:437-445`
- Vì sao: gateway có field hidden bắt buộc sẽ từ chối auth dù đúng mật khẩu. Sửa: gán `Value = (string?)inputEl.Attribute("value")`; với select thì lấy option `selected` hoặc option đầu tiên.
- Ngày ghi: 2026-11-30

### [Vừa] OpenConnect: `IVpnSession.Config` cũ sau reconnect/rekey

- Vấn đề: `OpenConnectDriver` tạo `OpenConnectVpnSession(connection.PacketChannel, connection.Config)` một lần. Mỗi attempt hoặc rekey lại gán `_config = config` thành object MỚI, và driver không đăng ký `Reconnected`/`Rekeyed` (khác Sstp/Ikev2/CiscoIpsec có `ApplyReconnect`). Session tiếp tục trả địa chỉ, DNS, route, MTU cũ.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.OpenConnect/OpenConnectDriver.cs:116-117`; `src/TqkLibrary.VpnClient.Drivers.OpenConnect/OpenConnectConnection.cs:177`, `:606`
- Vì sao: gateway cấp IP khác sau reconnect thì stack bên trên vẫn dùng IP cũ làm nguồn, gói bị gateway drop. Sửa: hook `Reconnected` + `Rekeyed` để cập nhật `session.Config` như các driver khác.
- Ngày ghi: 2026-11-30

### [Thấp] OpenConnect: HTTP header/body không có giới hạn kích thước

- Vấn đề: `ReadHeaderBlockAsync` đọc từng byte vào `List<byte>` không giới hạn cho tới CRLFCRLF; `ReadExactAsync(contentLength)` cấp phát `new byte[contentLength]` theo Content-Length do server gửi (tới 2 GB).
- Vị trí: `src/TqkLibrary.VpnClient.OpenConnect/OpenConnectHttpTransactor.cs:113-130`, `:104-108`
- Vì sao: gateway độc hoặc MITM (kết hợp mục TLS trong backlog) có thể gây OOM. Sửa: trần khoảng 64 KB cho header và khoảng 1 MB cho body auth.
- Ngày ghi: 2026-11-30
