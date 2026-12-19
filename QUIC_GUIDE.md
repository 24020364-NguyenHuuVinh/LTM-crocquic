# Hướng dẫn Kiến trúc & Ôn tập Bảo vệ BTL: Tích hợp QUIC vào `croc` (v11.6.7)

Tài liệu này tóm tắt toàn bộ kiến trúc, các tối ưu đã thực hiện trong `croc-upstream` (`--transport quic`), hướng dẫn chạy demo, và bộ câu hỏi vấn đáp hay bị hỏi xoáy nhất.

---

## 1. Bản đồ mã nguồn (Chỉ cần nắm đúng 5 phần này)

| File | Vai trò | Điểm kỹ thuật cốt lõi |
| :--- | :--- | :--- |
| `src/cli/cli.go` & `src/croc/croc.go` | CLI flags & cấu hình phiên | Thêm `--transport quic` & `--transport auto-quic`, `--quic-fallback`, `--quic-streams`, `--quic-no-0rtt`, `--quic-no-auto-migrate`, `--quic-sim-loss/burst-loss/delay/jitter/rate`, `--quic-migrate-after`; mở khóa `--local --transport quic/auto-quic`; kích hoạt pre-prepare ở Sender (`Send`) và Receiver (`processMessagePake`) và reset sạch khi reconnect. |
| `src/croc/tailcat_negotiation.go` & `src/croc/tailcat_data_transport.go` | Đàm phán giao thức sau PAKE | Mượn kênh control đã mã hóa PAKE để trao đổi `TypeTailcatOffer` (`CROC-QUIC-1:...`) và `TypeTailcatStatus` (`ready\|...`), kích hoạt `PunchPeers()`, tự siết fallback deadline xuống `1.5s` khi phát hiện Symmetric NAT, fallback tức thời `0ms` với peer không hỗ trợ QUIC, rồi chốt `TypeTransportSelect = "quic"` (hoặc tự hạ về `relay`). |
| `src/quictransport/transport.go` | Lõi giao vận QUIC (RFC 9000) | Dual-Stack IPv4/IPv6 (`listenUDPAuto`), `PrepareSocket` (pre-bind UDP + 2×STUN + ECDSA song song PAKE), `ListenPrepared`, `PunchPeers` (hủy theo context), `PrepareDialWithSocket`, `Dial` (Happy Eyeballs + tôn trọng `Allow0RTT`), `Accept` (xử lý đồng thời + deadline chống slowloris), **QUIC Control Stream (`[0x43, 0]`)** kèm graceful close drain, `Migrate` (`AddPath → Probe → Switch` + thu hồi secondary path an toàn), `pathMonitorLoop` (Auto-Migration dò route tới peer mỗi 500ms + retry khi khôi phục link). |
| `src/quictransport/stun.go` | Xuyên NAT & Phát hiện Symmetric NAT (STUN RFC 5389) | Tự cài đặt gói STUN Binding Request 20-byte (Magic Cookie `0x2112A442`), DNS song song theo context, giải mã `XOR-MAPPED-ADDRESS` cả IPv4 (`0x01`) lẫn IPv6 (`0x02`), đối chiếu 2 server STUN (`stun.l.google.com:19302` & `stun.cloudflare.com:3478`) để phát hiện sớm **Symmetric NAT**. |
| `src/quictransport/session_cache.go`, `stream_conn.go`, `lossy_conn.go` | 0-RTT, Adapter & WAN Simulator | `persistentSessionCache` lưu TLS 1.3 ticket mã hóa AES-256-GCM ghi nguyên tử (`CreateTemp` + `Rename`) kèm tự dọn TTL 7 ngày; `streamConn` bọc `*quic.Stream` thành `net.Conn`; `LossyPacketConn` dùng min-heap timer + `timeBeginPeriod(1)` (0% CPU spin) mô phỏng RTT, jitter, Gilbert-Elliott burst loss và giới hạn băng thông. |

---

## 2. Luồng kết nối từ lúc gõ lệnh đến lúc truyền xong

```text
Sender (croc send --transport quic)                Receiver (croc <code>)
───────────────────────────────────                ──────────────────────
1. Send() khởi chạy nền PrepareSocket()
   (bind UDP 8MB + STUN + sinh cert ECDSA P-256)
2. Vào phòng Relay TCP, trao đổi PAKE (p256) <──►  Vào phòng Relay TCP, nhận TypePAKE
                                                   (thấy quicPreferFeature -> chạy nền PrepareSocket()!)
3. PAKE xong -> sinh khóa phiên c.Key        <──►  PAKE xong -> sinh khóa phiên c.Key
4. ListenPrepared() dùng ngay socket/cert sẵn
   Gửi TypeTailcatOffer("CROC-QUIC-1:...")   ───►  Verify HMAC-SHA256 của Offer bằng c.Key
                                                   PrepareDialWithSocket() lấy socket đã STUN sẵn
                                             ◄───  Gửi TypeTailcatStatus("ready|<endpoints+MAC>")
5. PunchPeers() bắn gói UDP mở bảng NAT      ───►  DialEarly() đua các candidate (LAN -> Public)
6. Accept() nhận 4 data [0x51,i] + 1 control [0x43,0] ◄──► Xác thực Cert Pinning SHA-256 + mở 5 streams
7. Gửi TypeTransportSelect("quic")                    ───► Tách TCP control sang QUIC Control Stream & gắn 4 streamConn
8. Truyền tệp đa luồng hoàn toàn trên QUIC/UDP (hỗ trợ Hot/Auto Migration & Cold Resume xxHash)
```

---

## 3. Khi nào QUIC tối ưu hơn TCP — và khi nào KHÔNG?

- **KHÔNG phải ưu thế của QUIC**: Truyền trên **cùng máy (`127.0.0.1`) / LAN sạch 0% loss trên Windows** → TCP nhân hệ điều hành thắng nhờ Loopback Fast Path / TSO / LRO, còn QUIC chạy UDP user-space (`GSO=false` trên Windows) và chịu **double encryption** (AES-GCM của `croc` + TLS 1.3 của QUIC).
- **QUIC THỂ HIỆN SỰ TỐI ƯU RÕ RỆT trong 4 tình huống thực tế**:
  1. **Truyền P2P qua Internet (WAN, 2 mạng khác nhau sau NAT)**: Relay TCP phải kéo 100% file đi vòng qua server trung gian (tăng gấp đôi RTT, nghẽn băng thông server); `--transport quic` chỉ dùng Relay cho vài KB signaling rồi bắn UDP P2P thẳng giữa 2 máy.
  2. **Đổi mạng giữa chừng (Wi-Fi ↔ 4G, NAT rebinding)**: TCP chết ngay vì vỡ 4-tuple `(srcIP, srcPort, dstIP, dstPort)`, `croc` gốc phải đóng socket, xóa `c.Key`, chạy lại PAKE; QUIC **Hot Connection Migration** (`AddPath → Probe → Switch`) giữ sống toàn bộ 4 stream nhờ `Connection ID` không mất 1 byte nào.
  3. **Mạng WAN độ trễ cao (50–200 ms) & có rớt gói (1–2%)**: Chống Head-of-Line blocking chéo giữa các stream, phục hồi mất gói chính xác (RFC 9002), và **QUIC 0-RTT** rút ngắn đúng ~1 RTT (50–200 ms) khi gửi lại/resume cùng `--code`.
  4. **Gọn hơn Tailcat/DERP của `croc` gốc**: Bỏ được chuỗi `gVisor TCP → WireGuard → Tailscale DERP`, không phụ thuộc `tailcat.dev/derpmap.json`, và chạy được hoàn toàn offline với `--local --transport quic`.

---

## 4. Bộ 6 câu hỏi "xoáy sâu" thầy hay hỏi & cách trả lời

1. **Hỏi: Tại sao trên bảng đo cùng máy (20 MB), TCP Relay nhanh hơn QUIC?**
   - **Đáp:** Vì cùng máy Windows, TCP được kernel tăng tốc (Loopback Fast Path, gom gói lớn), trong khi QUIC chạy UDP user-space (`GSO=false` trên Windows nên mỗi gói ~1.2 KB tốn 1 syscall) và phải mã hóa 2 lớp (AES-GCM của `croc` + TLS 1.3 của QUIC). Đây là giới hạn đã biết trên loopback; ưu thế thật của QUIC nằm ở truyền P2P bỏ qua data relay qua WAN, mạng có RTT/loss cao, và Hot Connection Migration.
2. **Hỏi: Sao không bỏ lớp AES-GCM của `croc` để QUIC nhanh hơn?**
   - **Đáp:** Có 2 lý do kỹ thuật: (1) Bảo toàn 100% tương thích với tầng `comm` và khả năng `--quic-fallback` về TCP Relay mà không phá kiến trúc mã hóa gốc; (2) **Chống Replay Attack của QUIC 0-RTT (RFC 9001)**: gói 0-RTT có thể bị kẻ tấn công phát lại, nhưng vì dữ liệu ứng dụng bên trong vẫn được mã hóa bằng khóa phiên PAKE `c.Key` mới sinh ở mỗi phiên nên mọi gói replay từ phiên cũ đều bị từ chối xác thực AES-GCM.
3. **Hỏi: Không có CA/tên miền thì TLS 1.3 của QUIC chống MITM kiểu gì?**
   - **Đáp:** Sender tự sinh chứng chỉ ECDSA P-256 tạm trong RAM, lấy SHA-256 fingerprint nhúng vào gói chào `CROC-QUIC-1:` và ký **HMAC-SHA256 bằng khóa phiên PAKE**. Receiver kiểm tra MAC hợp lệ trước rồi ghim fingerprint trong `tls.Config.VerifyConnection` (`subtle.ConstantTimeCompare`). Kẻ tấn công không có passphrase sẽ không thể giả mạo MAC hay thay chứng chỉ.
4. **Hỏi: Em tối ưu gì để giảm độ trễ thiết lập QUIC xuống hơn một nửa?**
   - **Đáp:** Em cài đặt cơ chế **Overlapped Pre-Preparation (`PrepareSocket`)**: Sender bind UDP + hỏi STUN + sinh ECDSA cert ngay khi gọi `Send()` (trước khi Receiver vào phòng), và Receiver bắt đầu `PrepareSocket` ngay khi nhận `TypePAKE` (song song với bước xác nhận khóa PAKE). Ngoài ra, `collectCandidateAddrs` ưu tiên IP LAN chính trước card mạng ảo, `Dial` trả về ngay khi candidate đầu tiên thắng, và `Listener.Accept` xử lý `acceptStreams` đồng thời để kết nối thua cuộc không bao giờ làm treo kết nối thắng.
5. **Hỏi: STUN + UDP Hole Punching thất bại khi nào? Project xử lý ra sao?**
   - **Đáp:** Thất bại khi gặp **Symmetric NAT** (NAT gán port khác nhau cho từng IP đích, nên port STUN thấy không khớp port khi gửi sang peer) hoặc firewall chặn sạch UDP. Khi đó bật `--quic-fallback`, sau timeout (mặc định 5s) Sender tự động gửi `TypeTransportSelect = "relay"` để hạ về TCP Relay an toàn.
6. **Hỏi: Các lệnh chạy kiểm chứng & demo nhanh?**
   ```powershell
   cd croc-upstream
   go build -o croc-custom.exe .

   # 1. Chạy toàn bộ 47 unit test, security/resilience & E2E test với Race Detector (0 data races):
   go test -race -v ./src/quictransport/...
   go test -race -v -run "TestTransport|TestQUIC" ./src/cli/...
   go test -race -v -run "TestQUIC|TestTailcat|TestStaged" ./src/croc/...

   # 2. Chạy demo tự động 5 kịch bản (1-RTT, 0-RTT Resume, Offline --local, WAN Loss + Hot Migration, Adaptive auto-quic + Jitter/Burst Loss):
   powershell -ExecutionPolicy Bypass -File .\scripts\demo_quic.ps1 -SizeMB 5

   # 3. Tạo lại toàn bộ biểu đồ và báo cáo Word Bao_Cao_BTL_Croc_QUIC.docx:
   python .\scripts\build_report.py
   ```
