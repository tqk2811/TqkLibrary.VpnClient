# Backlog: OpenVpn, Drivers.OpenVpn, Ssh, Drivers.Ssh

### [Cao] SSH mặc định chấp nhận mọi host key khi không có HostKeyValidator (MITM)

- Vấn đề: `HostKeyValidator == null` thì mọi host key có chữ ký hợp lệ trên H đều được chấp nhận; chữ ký chỉ chứng minh server giữ khoá của chính nó, không chứng minh đó là đúng server. `SshConfig` mặc định null, demo/driver không bắt buộc pin.
- Vị trí: `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:114`, `src/TqkLibrary.VpnClient.Drivers.Ssh/Config/SshConfig.cs:287`
- Vì sao: kẻ đứng giữa tự dựng host key riêng là đọc được cả mật khẩu password-auth và toàn bộ traffic tunnel. Cùng họ với mục TLS [Cao] trong backlog nhưng là driver khác, chưa có trong backlog. Sửa: bắt buộc validator (hoặc fingerprint pin) và chỉ cho tắt bằng cờ tường minh `AcceptAnyHostKey`.
- Ngày ghi: 2026-11-30

### [Vừa] SSH không trả lời request có want_reply, sshd có ClientAliveInterval sẽ cắt phiên

- Vấn đề: vòng nhận bỏ qua `SSH_MSG_CHANNEL_REQUEST` và `SSH_MSG_GLOBAL_REQUEST` (rơi vào `default: break`), không gửi lại `CHANNEL_FAILURE`/`REQUEST_FAILURE` khi `want_reply=true`.
- Vị trí: `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:280`
- Vì sao: sshd với `ClientAliveInterval` gửi `keepalive@openssh.com` (want_reply=1) lên channel đang mở. Không có trả lời thì sau `ClientAliveCountMax` lần sshd ngắt kết nối, nên tunnel rớt định kỳ rồi reconnect. Sửa: parse want_reply và trả FAILURE (sshd tính bất kỳ trả lời nào là còn sống).
- Ngày ghi: 2026-11-30

### [Vừa] SSH không tôn trọng cửa sổ và max packet của channel phía server

- Vấn đề: `_remoteWindow` chỉ được cộng (WINDOW_ADJUST), `SendIpPacketAsync` không bao giờ trừ hay chờ khi cửa sổ hết; `_remoteMaxPacket` đọc vào nhưng không dùng.
- Vị trí: `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:219-232`, `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:270`
- Vì sao: vi phạm RFC 4254 §5.2. Khi upload nhanh hơn tốc độ server gửi adjust, OpenSSH log "rcvd too much data" và bỏ dữ liệu vượt cửa sổ, gây mất gói. `_remoteWindow += …` còn có thể tràn uint. Sửa: trừ cửa sổ khi gửi, chờ hoặc drop khi cạn, kiểm tra kích thước gói không vượt max packet.
- Ngày ghi: 2026-11-30

### [Vừa] SSH dễ bị Terrapin (CVE-2023-48795): thiếu strict KEX

- Vấn đề: KEXINIT client chào `chacha20-poly1305@openssh.com` nhưng không có `kex-strict-c-v00@openssh.com`; số thứ tự gói không reset khi NEWKEYS; `ReadExpectingAsync` lặng lẽ bỏ qua IGNORE/DEBUG trước NEWKEYS.
- Vị trí: `src/TqkLibrary.VpnClient.Ssh/Transport/SshKexInit.cs:58-61`, `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:325-328`, `src/TqkLibrary.VpnClient.Ssh/Wire/SshPacketCodec.cs:33-34`
- Vì sao: kẻ đứng giữa có thể chèn gói lúc handshake rồi cắt bớt gói đầu tiên sau NEWKEYS mà MAC vẫn qua. Client hiện chưa dùng EXT_INFO nên tác động có hạn, nhưng giao thức vẫn bị hạ cấp. Sửa: chào `kex-strict-c-v00@openssh.com`; khi server cũng hỗ trợ thì reset seq ở NEWKEYS và lỗi khi có gói lạ trong lúc KEX.
- Ngày ghi: 2026-11-30

### [Vừa] SshPacketCodec: Seal và seq nằm ngoài write lock, CloseAsync có thể dùng lại nonce

- Vấn đề: `WritePacketAsync` gọi `Seal(packet, _outSeq)` (AES-GCM còn đổi `_iv` dùng chung) TRƯỚC khi lấy `_writeLock`, và tăng `_outSeq++` SAU khi nhả lock. `SendIpPacketAsync`/`SendWindowAdjustAsync` có `_channelLock` bọc ngoài, còn `CloseAsync` thì không, nên có thể chạy song song với một lệnh gửi data.
- Vị trí: `src/TqkLibrary.VpnClient.Ssh/Wire/SshPacketCodec.cs:61-73`, `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:302-313`
- Vì sao: hai lệnh Seal đồng thời có thể dùng cùng seq hoặc IV, tức là dùng lại nonce GCM/ChaCha (rò plaintext) hoặc lệch seq (server báo bad MAC). Doc comment nói "writes are serialised by an internal lock" là sai. Sửa: đưa Seal và `_outSeq++` vào trong `_writeLock`.
- Ngày ghi: 2026-11-30

### [Vừa] OpenVPN control channel không kiểm session id của peer sau khi đã học

- Vấn đề: `_remoteSessionId` lấy từ gói đầu tiên có session id khác 0, kể cả gói không phải HARD_RESET_SERVER. Các gói sau mang session id khác vẫn được nhận ack và payload. `RemoteSessionId` trong mảng ack (phải bằng `LocalSessionId`) cũng không được kiểm. `KeyId` không được kiểm.
- Vị trí: `src/TqkLibrary.VpnClient.OpenVpn/OpenVpnControlChannel.cs:324-334`
- Vì sao: khi không bật tls-auth/tls-crypt, một gói UDP giả (chỉ cần đoán port) có thể ack khống gói đang bay (gói đó không được gửi lại nữa, handshake treo) hoặc chèn byte vào luồng TLS (TLS hỏng, DoS). Sửa: chỉ học session id từ HARD_RESET_SERVER, drop gói lệch session id, lệch remote-session trong ack hoặc lệch key_id.
- Ngày ghi: 2026-11-30

### [Vừa] PUSH_REPLY nhiều phần (push-continuation) chỉ đọc phần đầu

- Vấn đề: `RequestConfigAsync` trả về ngay PUSH_REPLY đầu tiên. Server có push dài sẽ tách thành nhiều PUSH_REPLY với `push-continuation 2` (còn tiếp) / `1` (cuối); code không xử lý (grep không thấy `push-continuation`).
- Vị trí: `src/TqkLibrary.VpnClient.OpenVpn/OpenVpnControlChannel.cs:228-235`, `src/TqkLibrary.VpnClient.OpenVpn/DataChannel/OpenVpnPushReply.cs:61-115`
- Vì sao: route, DNS, peer-id, cipher nằm ở phần sau bị mất, nên dễ build sai data channel (thiếu `cipher`/`peer-id`) hoặc thiếu route. Sửa: gộp option cho tới khi `push-continuation 1` hoặc không có directive này.
- Ngày ghi: 2026-11-30

### [Vừa] key-method-2 mã hoá user/password bằng ASCII, ký tự ngoài ASCII thành '?'

- Vấn đề: `WriteString` dùng `Encoding.ASCII.GetBytes`, nên mật khẩu hoặc username có ký tự Unicode bị thay bằng `?`. Độ dài cũng bị cắt im lặng ở 16 bit.
- Vị trí: `src/TqkLibrary.VpnClient.OpenVpn/DataChannel/OpenVpnKeyMethod2.cs:301-309`
- Vì sao: auth-user-pass thất bại mà không rõ lý do với mật khẩu có dấu (OpenVPN gửi byte thô, thực tế là UTF-8). Sửa: dùng UTF-8 và ném lỗi nếu độ dài > 65534.
- Ngày ghi: 2026-11-30

### [Thấp] tls-auth / tls-crypt không kiểm replay packet-id khi unwrap

- Vấn đề: `TryUnwrap` xác minh HMAC nhưng bỏ qua `replay_id`/`net_time`; không có cửa sổ chống replay.
- Vị trí: `src/TqkLibrary.VpnClient.OpenVpn/OpenVpnTlsAuthWrap.cs:392-412`, `src/TqkLibrary.VpnClient.OpenVpn/OpenVpnTlsCryptWrap.cs:516-538`
- Vì sao: gói control cũ được phát lại vẫn qua lớp wrap. Lớp reliability dedup phần lớn, nhưng chính HARD_RESET bị replay vẫn đi tiếp. Sửa: dùng lại `AntiReplayWindow` theo replay_id.
- Ngày ghi: 2026-11-30

### [Thấp] Race Dispose và OnDatagram trên `_windowSlots`

- Vấn đề: `Dispose` gỡ handler rồi dispose `_windowSlots`, nhưng một `OnDatagram` đang chạy dở trên thread nhận vẫn có thể gọi `_windowSlots.Release()` và ném ObjectDisposedException trong callback của transport.
- Vị trí: `src/TqkLibrary.VpnClient.OpenVpn/OpenVpnControlChannel.cs:327`, `src/TqkLibrary.VpnClient.OpenVpn/OpenVpnControlChannel.cs:409`
- Vì sao: exception rơi vào pump nhận của socket lúc teardown hoặc reconnect. Sửa: kiểm `_disposed` trong lock trước khi Release, hoặc không dispose semaphore.
- Ngày ghi: 2026-11-30

### [Thấp] `SshClient.CloseAsync` không gửi DISCONNECT như doc comment nói

- Vấn đề: summary ghi "Sends a best-effort CHANNEL_CLOSE then DISCONNECT" nhưng code chỉ gửi CHANNEL_CLOSE.
- Vị trí: `src/TqkLibrary.VpnClient.Ssh/SshClient.cs:301-313`
- Vì sao: doc lệch hành vi; server giữ phiên TCP cho tới khi socket đóng. Sửa: gửi `SSH_MSG_DISCONNECT` (reason 11 BY_APPLICATION) hoặc sửa doc.
- Ngày ghi: 2026-11-30
