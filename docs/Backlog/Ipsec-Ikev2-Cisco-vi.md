# Backlog: Ipsec, Drivers.Ikev2, Drivers.CiscoIpsec

### [Cao] EspSession.Protect tăng sequence không nguyên tử → trùng sequence, trùng nonce AES-GCM

- Vấn đề: `uint sequence = checked(_sequence + 1); _sequence = sequence;` không khoá, không `Interlocked`. `EspDataPlane.ProtectOutbound` chỉ khoá để lấy `_esp`, rồi gọi `Protect` ngoài khoá. Với L2TP/IPsec, `IpsecL2tpTransport.SendAsync` được gọi từ cả kênh điều khiển L2TP (timer HELLO/retransmit) lẫn dữ liệu PPP, không có khoá chung, nên hai luồng có thể nhận cùng một sequence.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Esp/EspSession.cs:56-61`; `src/TqkLibrary.VpnClient.Ipsec/Esp/EspDataPlane.cs:67-74`; `src/TqkLibrary.VpnClient.Ipsec/Esp/EspGcmSuite.cs:37-47`.
- Vì sao: với `EspGcmSuite`, explicit IV = sequence, nên trùng sequence là dùng lại nonce GCM dưới cùng khoá (lộ keystream, giả mạo được tag). Với CBC thì peer coi gói thứ hai là replay và bỏ. Sửa: tăng bằng `Interlocked.Increment` trên trường long (kiểm overflow 2^32) hoặc khoá quanh Protect.
- Ngày ghi: 2026-11-30

### [Cao] Rekey Quick Mode IKEv1 bỏ qua PreferTunnelMode → Cisco IPsec rekey đề xuất transport + L2TP/1701

- Vấn đề: `BuildRekeyQuickMode1` luôn dùng `IkeV1Proposals.Phase2(...)` (transport) và ID UDP/1701, còn `BuildQuickMode1` thì chọn `Phase2Tunnel` + `QuickModeIdentity` khi `PreferTunnelMode`. `CiscoIpsecConnection` đặt `PreferTunnelMode = true` và có gọi `BuildRekeyQuickMode1` (`src/TqkLibrary.VpnClient.Drivers.CiscoIpsec/CiscoIpsecConnection.cs:387`).
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V1/IkeV1Client.cs:463-482` (so với `:384-398`, `:551-564`).
- Vì sao: khi rekey, gateway EzVPN nhận đề xuất transport mode với selector 1701 thay cho tunnel 0.0.0.0/0. Kết quả là NO-PROPOSAL-CHOSEN/INVALID-ID, hoặc tệ hơn là một SA transport, nên tunnel chết khi hết lifetime Phase 2. Sửa: dùng lại cùng biểu thức proposal và `QuickModeIdentity(local)` như QM1.
- Ngày ghi: 2026-11-30

### [Vừa] IKEv1: không kiểm HASH(1) của Informational/Transaction từ gateway

- Vấn đề: `ProcessInformational` và `TryDecryptConfig` (XAUTH CFG_REQUEST/SET, Mode-Config REPLY/SET) chỉ giải mã CBC rồi parse, không tính lại `prf(SKEYID_a, M-ID | payload sau HASH)` để so với payload HASH. Kiểu ISAKMP mã hoá CBC không có MAC.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V1/IkeV1Client.cs:789-831`, `:665-676`.
- Vì sao: RFC 2409 §5.7 và XAUTH yêu cầu xác thực HASH. Thiếu bước này thì gói cũ bắt được có thể phát lại (DPD-ACK cũ làm DPD tưởng peer còn sống; DELETE cũ thì cắt tunnel), và bản mã bị sửa bit vẫn được parse. Sửa: thêm hàm kiểm HASH(1) giống `VerifyQuickModeHash2` (dùng `PayloadChainAfterFirst`), bỏ gói khi sai.
- Ngày ghi: 2026-11-30

### [Vừa] InitResponseBytes được mã hoá lại từ message đã parse, không phải byte gốc trên dây

- Vấn đề: `IkeSaInitiator.ProcessInitResponse` gán `InitResponseBytes = response.Encode()`. Codec làm mất dữ liệu: attribute TLV trong SA bị bỏ (`SecurityAssociationPayload.Parse` chỉ bỏ qua chúng), bit critical bị ghi về 0, byte thừa sau chuỗi payload cũng bị cắt. Driver gọi `ike.ProcessInitResponse(IkeMessage.Decode(initReply))` (`src/TqkLibrary.VpnClient.Drivers.Ikev2/Ikev2Connection.cs:175`) nên byte gốc mất luôn.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeSaInitiator.cs:108`; `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/Payloads/SecurityAssociationPayload.cs:111-115`; `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeMessage.cs:84-98`.
- Vì sao: AUTH của responder (PSK lẫn chữ ký, RFC 7296 §2.15) ký trên đúng các octet nó đã gửi. Gateway nào gửi attribute TLV hay đặt bit critical thì lúc nào cũng lệch AUTH, và lỗi hiện ra như sai PSK. Sửa: truyền byte thô vào (`ProcessInitResponse(byte[] wire)`) rồi lưu nguyên văn.
- Ngày ghi: 2026-11-30

### [Vừa] IKE_SA_INIT không xử lý COOKIE / INVALID_KE_PAYLOAD

- Vấn đề: `IkeNotifyMessageType` không có COOKIE (16390) hay INVALID_KE_PAYLOAD (17). Gặp phản hồi chỉ có notify đó thì `ProcessInitResponse` ném `InvalidOperationException("... no Key Exchange payload")`. Ngoài ra nó không kiểm `ke.DiffieHellmanGroup` có đúng MODP2048 không.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeSaInitiator.cs:106-120`; `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/Enums/IkeNotifyMessageType.cs`.
- Vì sao: RFC 7296 §2.6 bắt initiator gửi lại kèm COOKIE, và gateway đang tải cao (strongSwan có ngưỡng cookie) sẽ yêu cầu điều đó. Hiện tại client không kết nối được, lỗi báo cũng sai. Sửa: nhận diện notify COOKIE thì dựng lại request có COOKIE đứng đầu; INVALID_KE thì báo lỗi rõ ràng.
- Ngày ghi: 2026-11-30

### [Vừa] Luồng EAP bỏ qua responderTrust: không xác thực chứng chỉ, không chặn hạ cấp xuống PSK

- Vấn đề: `ProcessAuthResponseEap` ở response đầu luôn kiểm AUTH của responder bằng PSK (`IkePskAuth.ComputeResponderAuth`), không gọi `VerifyResponderAuth`.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeClient.cs:432-444`.
- Vì sao: EAP-MSCHAPv2 gần như luôn chạy với gateway xác thực bằng chứng chỉ (Windows RRAS, strongSwan eap-mschapv2). Hiện tại các gateway đó luôn fail. Khi người dùng có cấu hình `responderTrust`, AUTH PSK vẫn được nhận mà không ném lỗi downgrade như luồng PSK (`:320-325`). Sửa: dùng chung `VerifyResponderAuth(response, idR, auth)`.
- Ngày ghi: 2026-11-30

### [Vừa] EAP-MSCHAPv2 Response không gửi lại MS-CHAPv2-ID của Challenge

- Vấn đề: `BuildResponseData` ghi `data[1] = 0`, comment cho rằng ID trong là "informational". Thực tế MS-CHAPv2-ID của Challenge (`eap[6]`) chưa được đọc lần nào.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/Eap/EapMsChapV2Client.cs:92-110`, `:125`.
- Vì sao: RFC 2759 §4 và draft-kamath-pppext-eap-mschapv2 quy định Response phải mang đúng Identifier của Challenge. Server kiểm trường này sẽ từ chối. Sửa: lưu `eap[6]` lúc nhận Challenge rồi ghi vào `data[1]`.
- Ngày ghi: 2026-11-30

### [Vừa] NatTraversalChannel: không lọc địa chỉ nguồn, không tắt UDP CONNRESET, netstandard không huỷ được ReceiveAsync

- Vấn đề: (1) `ReceiveAsync` không so `result.RemoteEndPoint` với gateway, nên host bất kỳ cũng bơm được datagram vào (IKE_SA_INIT response chưa xác thực, rác ESP). (2) Trên Windows, ICMP port-unreachable làm lần `ReceiveAsync` sau ném `SocketException(ConnectionReset)`, vì socket không đặt `SIO_UDP_CONNRESET`. Receive loop của driver bắt mọi exception rồi thoát âm thầm (`src/TqkLibrary.VpnClient.Drivers.Ikev2/Ikev2Connection.cs:314-315`). (3) Nhánh netstandard2.0 chỉ kiểm token một lần trước khi chờ.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Nat/NatTraversalChannel.cs:25`, `:75-90`.
- Vì sao: gateway restart hay mạng chập chờn có thể làm vòng nhận chết cho tới khi DPD timeout, còn kẻ ngoài đường truyền có thể giả IKE_SA_INIT reply để DoS. Sửa: bỏ datagram có nguồn khác `_remote.Address`; trên Windows gọi `IOControl(SIO_UDP_CONNRESET, false)`; ở netstandard đăng ký token để đóng socket.
- Ngày ghi: 2026-11-30
- Ghi chú: phần (2) CONNRESET/vòng nhận chết đã gộp vào mục chung "Vòng nhận UDP chết im lặng…" ở [Shared-vi.md](Shared-vi.md).

### [Vừa] IKEv2 không đối chiếu Message ID / exchange type của response (IkeClient và driver Ikev2)

- Vấn đề: `ProcessAuthResponse`, `ProcessAuthResponseEap`, `ProcessRekeyChildSaResponse`, `ProcessRekeyIkeSaResponse` nhận bất kỳ message nào giải mã được, không kiểm `MessageId` khớp request đang chờ, cờ Response hay `ExchangeType`. Phía driver, `Ikev2Connection.ReceiveLoopAsync` gán MỌI datagram có cờ Response cho `_ikeWaiter` hiện tại. Bản trả lời trễ hoặc trùng của request trước (retransmit sau 2,5 s mà gateway trả cả hai lần, hoặc reply DPD về sau khi gate đã nhả) sẽ hoàn thành waiter của request kế tiếp (IKE_AUTH, vòng EAP, CREATE_CHILD_SA rekey).
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeClient.cs:274-279`, `:616-621`, `:695-701`; `src/TqkLibrary.VpnClient.Drivers.Ikev2/Ikev2Connection.cs:301-305`, `:272-283`, `:407-429`.
- Vì sao: handshake hoặc rekey thất bại ngẫu nhiên trên mạng chậm (RFC 7296 §2.2). Sửa: lưu Message ID của request trong waiter (offset 20..23 của header) và bỏ response không khớp; IkeClient kiểm thêm cờ Response và ExchangeType.
- Ngày ghi: 2026-11-30

### [Vừa] Ikev2: request do gateway khởi tạo (CREATE_CHILD_SA rekey) bị trả bằng INFORMATIONAL rỗng; DELETE CHILD_SA cũ làm rớt cả tunnel

- Vấn đề: `HandleInboundIke` coi mọi request không có Delete là DPD và trả `BuildInformationalResponse` (ExchangeType luôn là Informational), kể cả khi request là CREATE_CHILD_SA (responder tự rekey khi lifetime của nó ngắn hơn 54 phút). Gateway nhận response sai exchange type. Ngoài ra, có Delete payload bất kỳ (kể cả DELETE một CHILD_SA cũ sau rekey) là gọi `OnLinkLost` và dựng lại toàn bộ.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.Ikev2/Ikev2Connection.cs:369-384`; `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeClient.cs:545-558`
- Vì sao: với strongSwan hay Windows đặt lifetime ngắn hơn, tunnel bị reconnect định kỳ thay vì rekey tại chỗ. Sửa: kiểm `ExchangeType` của request (CREATE_CHILD_SA thì trả NO_ADDITIONAL_SAS hoặc xử lý rekey), và chỉ `OnLinkLost` khi Delete trúng IKE SA hoặc SPI CHILD_SA đang dùng.
- Ngày ghi: 2026-11-30

### [Vừa] CiscoIpsec: chờ XAUTH CFG_REQUEST không giới hạn thời gian và nhận bất kỳ gói IKE nào

- Vấn đề: `ExchangeIkeAsync(request: null, expectXAuthRequest: true)` làm `attempt--` mỗi lần timeout, nên vòng lặp vô hạn, chỉ dừng khi caller huỷ token. Comment nói "bounded" và "only an XAUTH CFG_REQUEST satisfies the wait — a stray DPD or rekey reply is ignored", nhưng code không lọc gì: `ReceiveLoopAsync` gán mọi datagram IKE cho `_ikeWaiter`. Một Informational (vd RESPONDER-LIFETIME/INITIAL-CONTACT mà ASA gửi sau AG3) hoặc một AG2 retransmit sẽ bị đưa vào `BuildXAuthReply`. Tương tự, mọi bước sau (SET, Mode-Config, QM2) nhận gói IKE đầu tiên tới.
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.CiscoIpsec/CiscoIpsecConnection.cs:232-260`, `:191-207`, `:273-283`
- Vì sao: `ConnectAsync` không truyền timeout thì treo mãi khi gateway không làm XAUTH; handshake hỏng khi có gói xen ngang. Sửa: đặt trần số lần chờ cho XAUTH, lọc theo exchange type/message ID (Transaction 6 cho XAUTH/Mode-Config, Quick Mode 32) trước khi `TrySetResult`.
- Ngày ghi: 2026-11-30

### [Thấp] Chọn suite ESP/Phase 1 không kiểm thuật toán responder chọn có nằm trong đề xuất

- Vấn đề: IKEv2 `ParseEspSelection` coi mọi ENCR khác AES-GCM16 là AES-CBC, mọi INTEG khác SHA1-96 là SHA-256-128. IKEv1 `ParseEspSelection`/`ProcessMainMode2`/`ProcessAggressive2` cũng vậy: không đọc Encryption/TransformId, hash lạ thì lấy SHA1, group lạ thì lấy MODP1024.
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/IkeClient.cs:752-767`; `src/TqkLibrary.VpnClient.Ipsec/Ike/V1/IkeV1Client.cs:427-439`, `:248-256`, `:174-178`.
- Vì sao: peer lỗi hoặc không chuẩn chọn thuật toán ngoài đề xuất thì tunnel "lên" nhưng không gói nào giải mã được, rất khó chẩn đoán. Sửa: chỉ chấp nhận đúng tổ hợp đã đề xuất, còn lại báo lỗi rõ ràng.
- Ngày ghi: 2026-11-30

### [Thấp] Giải mã IKE/ISAKMP không kiểm độ dài trước khi gọi CBC / slice

- Vấn đề: `IkeV1Cipher.Decrypt` không kiểm `ciphertext.Length` là bội số block và ≥ block, nên `Tail` ra chỉ số âm hoặc AES ném lỗi. `DecryptWith`/`DecryptMessage`/`ProcessInformational` truyền thẳng phần thân gói nhận từ mạng vào. IKEv2 `SecurityAssociationPayload.Parse` cũng ném `ArgumentOutOfRangeException` khi `spiSize` > độ dài proposal (gói IKE_SA_INIT chưa xác thực).
- Vị trí: `src/TqkLibrary.VpnClient.Ipsec/Ike/V1/IkeV1Cipher.cs:47-53`, `:69-74`; `src/TqkLibrary.VpnClient.Ipsec/Ike/V2/Payloads/SecurityAssociationPayload.cs:83-86`.
- Vì sao: một datagram dị dạng làm bay exception lên caller (với driver bắt chung thì vòng nhận chết). Sửa: kiểm độ dài rồi trả lỗi/null thay vì ném.
- Ngày ghi: 2026-11-30

### [Thấp] CiscoIpsec: rekey Phase 2 không gửi DELETE SA cũ, Phase 1 không bao giờ rekey

- Vấn đề: `RekeyPhase2Async` swap session nhưng không gửi Delete cho SPI cũ (Ikev2 có gửi). Không có timer rekey ISAKMP SA, nên khi hết lifetime Phase 1 (mặc định của ASA là 24 giờ) gateway gửi Delete, `HandleInboundIke` gọi `OnLinkLost` và kết nối được dựng lại từ đầu (mất XAUTH và có thể đổi IP).
- Vị trí: `src/TqkLibrary.VpnClient.Drivers.CiscoIpsec/CiscoIpsecConnection.cs:376-399`, `:355-358`
- Vì sao: SA cũ tồn đọng trên gateway; tunnel rớt định kỳ. Sửa: gửi `BuildDeleteEsp` cho SPI cũ sau thời gian grace, và ghi nhận giới hạn Phase 1 vào docs/backlog.
- Ngày ghi: 2026-11-30
