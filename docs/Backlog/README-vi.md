# Backlog

Backlog chia theo khu vực code. Mỗi file một khu vực, trong file xếp `[Cao]` lên đầu.

| File | Phạm vi |
|---|---|
| [Shared-vi.md](Shared-vi.md) | Shared: việc chạm nhiều khu vực ngang nhau |
| [Core-vi.md](Core-vi.md) | Core: IpStack, Sockets, Abstractions, VpnClient, Drivers.Core, Tunnels, Ethernet, Siit, MapT, Clat |
| [Crypto-Transport-vi.md](Crypto-Transport-vi.md) | Crypto và Transport.* (Tls, Dtls, WebSocket…) |
| [Ipsec-Ikev2-Cisco-vi.md](Ipsec-Ikev2-Cisco-vi.md) | Ipsec, Drivers.Ikev2, Drivers.CiscoIpsec |
| [OpenVpn-Ssh-vi.md](OpenVpn-Ssh-vi.md) | OpenVpn, Drivers.OpenVpn, Ssh, Drivers.Ssh |
| [Ppp-Pptp-L2tp-Sstp-vi.md](Ppp-Pptp-L2tp-Sstp-vi.md) | Ppp, Pptp, L2tp, Drivers.Pptp/L2tpIpsec/L2tpv3Eth/Sstp |
| [WireGuard-SoftEther-vi.md](WireGuard-SoftEther-vi.md) | WireGuard, AmneziaWg, SoftEther |
| [Mesh-vi.md](Mesh-vi.md) | Mesh: ZeroTier, Tailscale, Nebula, Tinc, N2n |
| [Encap-vi.md](Encap-vi.md) | Encap: Vtun, Vxlan, VxlanGpe, Geneve, GRE/IpEncap, Fou, GreInUdp, GtpU, Ayiya, EoGre |
| [OpenConnect-vi.md](OpenConnect-vi.md) | OpenConnect, Drivers.OpenConnect |

## Cách chọn file

- Đặt mục vào file của khu vực chứa chỗ sửa CHÍNH (project `src/TqkLibrary.VpnClient.<X>` và `src/TqkLibrary.VpnClient.Drivers.<X>` cùng khu vực với `<X>`).
- Việc thật sự chạm nhiều khu vực ngang nhau (vd một lỗi lặp lại ở nhiều driver) thì vào `Shared-vi.md`; không chép một mục sang nhiều file, file kia chỉ ghi một dòng link trỏ sang.
- Không chia theo mức nặng nhẹ. Xem việc nặng toàn project: grep `^### \[Cao\]` trong thư mục này.
