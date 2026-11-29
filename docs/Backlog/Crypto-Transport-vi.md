# Backlog: Crypto và Transport.* (Tls, Dtls, WebSocket…)

### [Cao] TLS/DTLS mặc định không kiểm danh tính server (accept-all, hoặc báo SslPolicyErrors.None giả)

- Vấn đề:
  - `TlsByteStream` trả `_certificateValidationCallback?.Invoke(...) ?? true`, tức không có callback thì bỏ qua toàn bộ kiểm tra chứng chỉ (cả `sslPolicyErrors`). Các driver gửi thông tin đăng nhập qua kênh này đều để callback mặc định là `null`: `OpenConnectSocketTransportFactory` (form đăng nhập ocserv/AnyConnect gửi password), `SoftEtherTlsTransportFactory`, constructor `SstpTransport(string host, ...)`, `VpnClientBuilder.UseOpenConnect(...)` (doc ghi "null = accept any cert").
  - `BouncyCastleTlsByteStream.NotifyServerCertificate` gọi callback với `chain: null, SslPolicyErrors.None` dù không kiểm chain/hostname, nên callback viết theo mẫu chuẩn `errors == SslPolicyErrors.None` chấp nhận mọi chứng chỉ tự ký/sai host. Người gọi tưởng đã bật kiểm tra mà thực ra không có.
  - DTLS: `CallbackAuthentication.NotifyServerCertificate` trong `DefaultDtlsClient` return ngay khi `_callback is null`, nhánh full handshake không kiểm danh tính server.
  - Tailscale: `Ts2021Connector` dùng callback TLS `=> true` (phần control key xem mục Tailscale ở [Mesh-vi.md](Mesh-vi.md)).
- Vị trí: `src/TqkLibrary.VpnClient.Transport.Tls/TlsByteStream.cs:71-75`; `src/TqkLibrary.VpnClient.Transport.Tls/BouncyCastleTlsByteStream.cs:530-534`; `src/TqkLibrary.VpnClient.Transport.Dtls/DefaultDtlsClient.cs:103-108`; `src/TqkLibrary.VpnClient.Drivers.OpenConnect/Transport/OpenConnectSocketTransportFactory.cs:21`; `src/TqkLibrary.VpnClient.Drivers.SoftEther/Transport/SoftEtherTlsTransportFactory.cs:32`; `src/TqkLibrary.VpnClient.Drivers.Sstp/SstpTransport.cs:39`; `src/TqkLibrary.VpnClient/VpnClientBuilder.cs:358-360`; `src/TqkLibrary.VpnClient.Tailscale/Control/Ts2021Connector.cs:62`.
- Vì sao: kẻ MITM tự ký chứng chỉ là đọc được password/cookie và làm trung gian kênh dữ liệu UDP. Sửa: mặc định dùng kiểm tra chuẩn (`sslPolicyErrors == None`), chỉ cho tắt khi người gọi chủ động truyền callback "accept any"; BouncyCastle tự dựng `X509Chain` từ `GetCertificateList()` và kiểm tên host để tính `SslPolicyErrors` thật trước khi gọi callback; DTLS mặc định từ chối hoặc pin chứng chỉ của kênh TLS CSTP.
- Ngày ghi: 2026-11-30

### [Cao] MPPE stateless: receiver chỉ re-key 1 lần/gói, mất gói là lệch khoá vĩnh viễn

- Vấn đề: `SyncForReceive` ở chế độ stateless gọi `ReKey()` đúng một lần cho mỗi gói nhận, bỏ qua khoảng cách coherency count. RFC 3078 §4.1 / pppd `mppe_decompress` re-key `(ccount - last_ccount) mod 4096` lần. Nếu GRE/PPTP rớt hay đảo một gói, mọi gói sau giải ra rác (khoá chậm một bước), không tự hồi phục.
- Vị trí: `src/TqkLibrary.VpnClient.Crypto/Mppe/MppeSession.cs:132-140`
- Vì sao: PPTP chạy trên GRE không tin cậy, mất gói là chuyện bình thường nên tunnel chết âm thầm. Sửa: tính `gap = (coherency - _coherencyCount) & 0xFFF`, re-key `gap+1` lần (chặn gap quá lớn coi là lỗi), thêm test mất gói.
- Ngày ghi: 2026-11-30

### [Vừa] WebSocket nhận frame tới 2 GB, buffer không giới hạn và O(n^2)

- Vấn đề: `TryDecodeFrame` nhận độ dài tới `int.MaxValue`. `Rfc6455FrameReassembler.TryReadFrame` thì mỗi lần đọc lại `_buffer.ToArray()` toàn bộ buffer và append từng byte vào `List<byte>`. Server (hoặc proxy) khai báo frame lớn là client giữ RAM tới 2 GB và tốn CPU bậc hai. Client cũng không từ chối frame có bit mask từ server (RFC 6455 §5.1 yêu cầu fail connection).
- Vị trí: `src/TqkLibrary.VpnClient.Transport.WebSocket/Rfc6455Frame.cs:137-144`, `src/TqkLibrary.VpnClient.Transport.WebSocket/Rfc6455FrameReassembler.cs:37-42`
- Vì sao: dễ bị DoS. Sửa: thêm giới hạn kích thước frame (vd 1 MB, cấu hình được), parse header trước rồi mới copy, từ chối frame masked từ server.
- Ngày ghi: 2026-11-30

### [Thấp] AEAD (AES-GCM/ChaCha20-Poly1305) không kiểm độ dài nonce/tag/output đồng nhất giữa 2 TFM

- Vấn đề: ở nhánh netstandard2.0 (BouncyCastle), `Seal`/`Open` không kiểm `nonce.Length == 12` hay độ dài output. GCM của BC chấp nhận nonce dài tuỳ ý nên nonce sai kích thước vẫn chạy, còn trên net8 thì ném lỗi. Hành vi lệch giữa hai TFM, che mất lỗi tạo nonce của caller.
- Vị trí: `src/TqkLibrary.VpnClient.Crypto/Aead/AesGcmCipher.cs:52-61`, `src/TqkLibrary.VpnClient.Crypto/Aead/ChaCha20Poly1305Cipher.cs:44-53`
- Vì sao: sửa bằng cách kiểm tường minh key/nonce/tag/ciphertext length ở đầu cả hai hàm.
- Ngày ghi: 2026-11-30
