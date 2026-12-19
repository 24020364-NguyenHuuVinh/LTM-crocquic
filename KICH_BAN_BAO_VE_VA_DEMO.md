# Kịch bản Trình bày & Demo Trực tiếp trên Lớp (10–12 phút)

Tài liệu này hướng dẫn từng bước từ lúc bước lên bảng cho tới lúc trả lời câu hỏi vấn đáp, đồng bộ 100% với mã nguồn `croc-upstream/` và báo cáo `Bao_Cao_BTL_Croc_QUIC.docx`.

---

## 0. Checklist Chuẩn bị 2 Phút TRƯỚC KHI LÊN BẢNG

Mở sẵn PowerShell tại thư mục `d:\Tai_lieu_hoc_tap\ky_5\lap_trinh_mang\croc\croc-upstream`:

1. **Chỉnh cỡ chữ Terminal lên 16–18 pt** (`Ctrl + +` trong Windows Terminal) để giảng viên và cả lớp nhìn rõ log.
2. **Đảm bảo 2 máy (nếu demo 2 laptop) dùng cùng 1 bản `croc-custom.exe` mới nhất** (vừa build từ mã nguồn hiện tại).
3. **Kiểm tra file build & file mẫu** (nếu demo 1 máy tại lớp):
   ```powershell
   cd d:\Tai_lieu_hoc_tap\ky_5\lap_trinh_mang\croc\croc-upstream
   if (-not (Test-Path .\croc-custom.exe)) { go build -o croc-custom.exe . }
   python -c "import os; open('demo_5MB.bin','wb').write(os.urandom(5*1024*1024))"
   New-Item -ItemType Directory -Force .\demo_out | Out-Null
   ```
4. **Mở sẵn 3 ảnh biểu đồ** (để bật ngay khi trình bày & trả lời vấn đáp):
   - `charts/fig2_architecture_sequence.png` (Sơ đồ tuần tự kiến trúc QUIC)
   - `charts/chart4_two_machine_real.png` (Kết quả thực địa 2 laptop thật: **4.4×** & 0-RTT)
   - `charts/chart3_0rtt_vs_1rtt_rtt.png` (Biểu đồ định lượng 0-RTT theo WAN RTT 0–200 ms)

---

## 1. Lời Mở đầu & Đặt vấn đề (Phút 0:00 – 1:30)

**Lời thoại gợi ý (nói tự nhiên, không đọc giấy):**
> *"Em chào thầy và các bạn. Hôm nay nhóm em trình bày Bài tập lớn Lập trình mạng: **Tích hợp và tối ưu hóa tầng giao vận QUIC (RFC 9000), Dual-Stack STUN/UDP Hole Punching và Hot Connection Migration trực tiếp vào công cụ truyền tệp P2P `croc` v11.6.7**.*
>
> *Tại sao nhóm chọn làm trực tiếp trên mã nguồn thật của `croc`? Vì `croc` gốc đã làm rất tốt bảo mật PAKE, AES-GCM và Cold Resume xxHash, nhưng ở **tầng giao vận dữ liệu** nó còn 4 hạn chế:*
> 1. *Mặc định `--transport relay` đẩy **100% file qua 4–8 kết nối TCP của Relay Server** → đi vòng xuyên lục địa, nghẽn băng thông và tăng gấp đôi RTT.*
> 2. *Chế độ `--transport derp` (Tailcat) cho file ≥ 128 MB lại chồng rất nhiều lớp (`gVisor TCP → WireGuard → Tailscale DERP`), phụ thuộc `tailcat.dev` và cấm chạy offline `--local`.*
> 3. *Khi đổi đường mạng / cổng NAT, TCP bị đứt và `croc` gốc (`ReconnectVersion=1`) phải đóng hết socket, xóa khóa phiên `c.Key` rồi chạy lại PAKE từ đầu.*
> 4. *Không có 0-RTT cho kết nối lặp và không có cơ chế phát hiện sớm Symmetric NAT.*
>
> *Vì vậy, nhóm giữ nguyên 100% các chế độ gốc (`auto`, `relay`, `derp`) và tích hợp thêm tầng giao vận QUIC với 2 chế độ **`--transport quic`** và **`--transport auto-quic`**."*

---

## 2. Trình bày Kiến trúc & 5 Cải tiến Kỹ thuật (Phút 1:30 – 4:00)

Chiếu sơ đồ **`charts/fig2_architecture_sequence.png`** và chỉ theo 5 điểm cốt lõi:

1. **QUIC Đa luồng + QUIC Control Stream + `streamConn` Adapter**:
   - Thay 4–8 kết nối TCP rời rạc bằng **1 socket UDP Dual-Stack (buffer 8 MB)** ghép kênh **N QUIC data streams** (mặc định 4, tùy chỉnh 1..16 qua `--quic-streams`, tiền tố `[0x51, idx]`) + **1 QUIC Control Stream riêng (`[0x43, 0]`)**.
   - Bọc thành `net.Conn` chuẩn (`stream_conn.go`) nên chia chunk, nén, xxHash và Cold Resume của `croc` giữ nguyên 100%.
2. **STUN RFC 5389 (IPv4 & IPv6) + Phát hiện Symmetric NAT 2-STUN + Overlapped Prebind**:
   - Tự cài đặt STUN Binding Request 20 byte (`stun.go`), hỏi song song **Google STUN + Cloudflare STUN** để vừa lấy IP:Port public vừa **phát hiện sớm Symmetric NAT**, hỗ trợ cả IPv4 (`0x01`) và IPv6 (`0x02`).
   - Chạy nền `PrepareSocket()` song song với PAKE ở cả Sender và Receiver + `Accept()` song song có deadline 5s chống slowloris → giảm thời gian setup hơn **2×** (`261 ms → 124 ms`, riêng QUIC+streams chỉ còn **`2–4 ms`**).
3. **Hot & Auto Connection Migration (`AddPath → Probe → Switch`)**:
   - Đổi socket UDP ngay trên phiên sống theo RFC 9000 không cần re-PAKE; thu hồi secondary path cũ an toàn sau 2s drain; `pathMonitorLoop()` tự theo dõi thay đổi route mỗi 500ms.
4. **Chế độ thích ứng `--transport auto-quic` & Tương thích ngược 0 ms**:
   - Mặc định ưu tiên QUIC P2P (timeout 2s), tự siết xuống **1.5s** khi phát hiện Symmetric NAT và hạ tức thời **0 ms** về TCP Relay nếu gặp máy dùng `croc` nguyên bản.
5. **Bảo mật không cần CA + 0-RTT chống Replay + WAN Simulator Zero-Spin**:
   - Chứng chỉ TLS 1.3 ECDSA P-256 tạm ký **HMAC-SHA256 bằng `c.Key`** + ghim SHA-256 trong `VerifyConnection`.
   - Session Ticket mã hóa AES-256-GCM ghi nguyên tử + TTL 7 ngày; lớp AES-GCM theo `c.Key` mới mỗi phiên chặn đứng **0-RTT Replay Attack (RFC 9001)**.
   - Bộ mô phỏng WAN `LossyPacketConn` dùng **min-heap 0% CPU spin** + `timeBeginPeriod(1)` hỗ trợ delay, jitter, Gilbert-Elliott burst loss và giới hạn băng thông.

---

## 3. Demo Trực tiếp trên Lớp (Phút 4:00 – 8:30)

> **Nguyên tắc vàng khi demo:** Trước khi bấm Enter, **nói rõ sắp thấy dòng log nào**. Sau khi chạy xong, **bôi đen đúng dòng log đó** để xác nhận!

### Bước 3.1: Chứng minh 47/47 Test tự động với Go Race Detector (~25 giây)
*"Đầu tiên em chạy bộ kiểm thử tự động có bật `-race` kiểm chứng bảo mật MAC/MITM, 2-STUN Symmetric NAT, Dual-Stack IPv6, 0-RTT, Auto-Migration, Fallback hố đen UDP và toàn bộ E2E."*
```powershell
go test -race ./src/quictransport/...
go test -race -run "TestTransport|TestQUIC" ./src/cli/...
go test -race -run "TestQUIC|TestTailcat|TestStaged" ./src/croc/...
```
- **Chốt con số:** **18 (`quictransport`) + 3 (`cli`) + 26 (`croc`) = 47/47 PASS, 0 data races.**

---

### Phương án A — Demo trên 2 Laptop thật (Khuyên dùng nếu mang 2 máy lên lớp)

#### Màn 1 (Ăn điểm nhất): So sánh trực diện tốc độ `croc` gốc vs QUIC P2P (`test_50MB.bin`, cùng Wi-Fi)
1. **Chạy `croc` gốc (TCP Relay qua `1.getcroc.com`):**
   - Máy Gửi: `.\croc-custom.exe send --no-local --transport relay --code cmp-tcp test_50MB.bin`
   - Máy Nhận: `.\croc-custom.exe --yes --overwrite cmp-tcp`
   - *Kết quả mẫu đã đo:* **`4.3 MB/s` (`12s`)** — toàn bộ 50 MB bị kéo vòng qua relay công cộng.
2. **Chạy bản cải tiến (`--transport auto-quic` P2P):**
   - Máy Gửi: `.\croc-custom.exe --debug send --no-local --transport auto-quic --code cmp-quic test_50MB.bin`
   - Máy Nhận: `.\croc-custom.exe --yes --overwrite --debug cmp-quic`
   - *Kết quả mẫu đã đo:* **`19.0 MB/s` (`2s`) — nhanh gấp 4.4×**, `selected quic data transport`, `rtt_min=2.86ms`, `path=direct`.

#### Màn 2: Chứng minh QUIC 0-RTT + Dual-Stack IPv6 trên 2 máy thật
- Máy Gửi (chạy **2 lần** cùng `--code demo-0rtt`):
  ```powershell
  .\croc-custom.exe --yes --debug send --no-local --transport quic --quic-sim-delay 100ms --code demo-0rtt README.md
  ```
- Máy Nhận (chạy 2 lần):
  ```powershell
  .\croc-custom.exe --yes --overwrite --debug demo-0rtt
  ```
- *Chỉ đúng dòng log:* Lần 1 `0-RTT=false` (~417 ms) → Lần 2 **`0-RTT=true` (~307 ms, tiết kiệm ~110 ms ≈ 1 RTT)**, kèm kết nối IPv6 nếu mạng có IPv6.

#### Màn 3: Chịu lỗi WAN khắc nghiệt (Delay + Jitter + Burst Loss) + Hot Migration
- Máy Gửi:
  ```powershell
  .\croc-custom.exe --yes --debug send --no-local --transport auto-quic --quic-sim-delay 20ms --quic-sim-jitter 5ms --quic-sim-loss 0.02 --quic-sim-burst-loss 0.3 --quic-migrate-after 2s --code demo-wan test_50MB.bin
  ```
- Máy Nhận: `.\croc-custom.exe --yes --overwrite --debug demo-wan`
- *Chỉ đúng dòng log:* `QUIC Connection Migration succeeded without teardown`, `pkts_lost ≈ 2%`, `migrated=true`, không đứt phiên, không re-PAKE.

#### Màn 4: Offline LAN (`--local --transport auto-quic`) — không cần Internet
- Máy Gửi: `.\croc-custom.exe --local --yes --debug send --transport auto-quic --code demo-offline test_50MB.bin`
- Máy Nhận: `.\croc-custom.exe --local --yes --overwrite --debug --ip <IP_LAN_MÁY_GỬI>:9009 demo-offline`
- *Kết quả mẫu đã đo:* `setup=55ms`, **`19.0 MB/s` (`2s`)**, `pkts_lost=0`.

---

### Phương án B — Demo 1 Máy (Dự phòng nếu phòng học mất Internet hoặc chỉ dùng 1 laptop)

**Cách nhanh nhất (1 lệnh chạy trọn bộ 5 kịch bản tự động + kiểm tra SHA-256):**
```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\demo_quic.ps1 -SizeMB 5
```
*(Tự chạy lần lượt: `1_QUIC_1RTT`, `2_QUIC_0RTT_RESUME`, `3_OFFLINE_LOCAL_QUIC`, `4_WAN_LOSS_MIGRATE`, `5_AUTO_QUIC_WAN_BURST` và xác nhận `5/5 PASS`, SHA-256 khớp 100%.)*

**Hoặc mở 3 ô Terminal tự gõ tay để giảng viên xem log trực tiếp:**
- **Ô 1 (Local Signaling Relay):**
  ```powershell
  .\croc-custom.exe --ignore-stdin relay --ports 29609,29610,29611,29612,29613
  ```
- **Ô 2 (Sender — WAN 20ms + 5ms jitter + 2% loss + burst 0.3 + Hot Migration):**
  ```powershell
  .\croc-custom.exe --yes --relay 127.0.0.1:29609 --debug send --no-local --transport auto-quic --quic-sim-delay 20ms --quic-sim-jitter 5ms --quic-sim-loss 0.02 --quic-sim-burst-loss 0.3 --quic-migrate-after 150ms --code lop-mig-01 demo_5MB.bin
  ```
- **Ô 3 (Receiver):**
  ```powershell
  .\croc-custom.exe --yes --overwrite --relay 127.0.0.1:29609 --out .\demo_out --debug lop-mig-01
  ```
- Đối chiếu SHA-256:
  ```powershell
  (Get-FileHash .\demo_5MB.bin).Hash; (Get-FileHash .\demo_out\demo_5MB.bin).Hash
  ```

---

## 4. Trình bày Kết quả Đo đạc & Đánh giá Trung thực (Phút 8:30 – 10:30)

Chiếu nhanh 3 biểu đồ trong `charts/` và **chủ động nói thẳng trade-off trước khi giảng viên hỏi**:

1. **Hình 3.5 (`chart4_two_machine_real.png` — Thực địa 2 laptop thật):**
   - Tệp 50 MB qua signaling công cộng (`--no-local`): QUIC P2P đạt **19.0 MB/s (2s)**, **nhanh gấp 4.4×** so với `croc` gốc TCP Relay (**4.3 MB/s, 12s**).
   - 0-RTT trên 2 máy thật giảm setup từ **417 ms → 307 ms (-110 ms ≈ 1 RTT)**; Offline `--local` chỉ mất **55 ms setup, 0% mất gói**; Khác nhà mạng bị Double Symmetric NAT tự fallback sau **~2s**.
   - Tệp 2.0 GB (`test_2GB.bin`) + Hot Migration hoàn tất trong **47.23s (43.36 MB/s)**, `migrated=true`, SHA-256 khớp 100%.
2. **Hình 3.1 & 3.2 (Loopback Windows 20 MB, N = 10):**
   - Tối ưu Overlapped Prebind giảm setup từ **261 ms → 124 ms** (riêng QUIC+streams còn **2–4 ms**).
   - **Nhận xét khách quan:** Trên cùng máy Windows (loopback), TCP đạt ~29.7–43 MB/s nhanh hơn QUIC (~20.3–27.3 MB/s) vì TCP có Loopback Fast Path của nhân OS còn Go UDP trên Windows có `GSO=false` và giữ mã hóa 2 lớp. Do đó QUIC tối ưu cho P2P qua Internet bỏ Data Relay, WAN độ trễ/mất gói và Migration, chứ không thay TCP trên loopback.
3. **Hình 3.3 & 3.4 (0-RTT theo WAN RTT 0–200 ms & WAN 2% loss + Migration, N = 10):**
   - 0-RTT giữ mở stream ở **2–3 ms** so với 54 / 105 / 205 ms của 1-RTT (100% 0-RTT hit).
   - WAN 20 ms / 2% loss + Migration đạt **10/10 thành công** và **10/10 migrated**.

---

## 5. Bộ 9 Câu hỏi "Xoáy sâu" Giảng viên hay hỏi & Cách trả lời Gọn

| Câu hỏi của Giảng viên | Trả lời ngắn gọn, trúng trọng tâm |
| :--- | :--- |
| **1. Trên máy em đo loopback 20 MB thì TCP vẫn nhanh hơn QUIC, vậy cải tiến nằm ở đâu?** | Loopback Windows có TCP Loopback Fast Path trong kernel, còn Go UDP trên Windows chưa hỗ trợ GSO (`GSO=false`, mỗi gói ~1.2 KB tốn 1 syscall) + giữ mã hóa 2 lớp. Khi test thật trên **2 laptop qua public relay (`--no-local`)**, QUIC P2P đạt **19 MB/s** so với TCP Relay gốc **4.3 MB/s** (**nhanh gấp 4.4×**), cộng thêm 0-RTT tiết kiệm đúng 1 RTT, chạy được offline `--local` (nhẹ hơn Tailcat/DERP) và Hot Connection Migration. |
| **2. Sao không bỏ lớp AES-GCM của `croc` để QUIC nhanh hơn?** | Giữ vì 2 lý do: (1) tương thích 100% tầng `comm`/resume và fallback mượt về TCP Relay; (2) **chống 0-RTT Replay Attack (RFC 9001)** vì mỗi phiên PAKE sinh khóa `c.Key` mới nên gói 0-RTT bị phát lại từ phiên cũ bị hỏng tag AES-GCM ngay lập tức. Bỏ mã hóa trùng sau 1-RTT là hướng cải tiến tiếp theo đã ghi rõ trong báo cáo. |
| **3. Không có CA thì TLS 1.3 của QUIC chống MITM kiểu gì?** | Sender sinh cert ECDSA P-256 tạm trong RAM, nhúng `CertSHA256` vào `CROC-QUIC-1:` rồi ký **HMAC-SHA256 bằng khóa PAKE `c.Key`**. Receiver kiểm tra HMAC bằng `ConstantTimeCompare` trước rồi ghim fingerprint trong `tls.Config.VerifyConnection`. |
| **4. STUN & UDP Hole Punching thất bại khi nào? Nhóm xử lý ra sao?** | Thất bại khi gặp **Symmetric NAT** (NAT đổi port theo từng IP đích) hoặc firewall chặn sạch UDP. Nhóm cài **2-STUN server** (Google + Cloudflare) để phát hiện `symmetric_nat=true`, khi đó `--transport auto-quic` tự siết deadline xuống **1.5s–2s** rồi hạ mượt về TCP Relay (đã chứng minh thực tế giữa 2 nhà mạng `183.80.156.167 ↔ 42.118.148.231`). |
| **5. Đổi từ Wi-Fi sang 4G (khác mạng hẳn) thì QUIC Migration có sống không?** | Theo RFC 9000, QUIC Migration sống 100% nếu đích đến truy cập được từ mạng mới (mô hình Client–Server Public IP, IPv6 mở firewall, hoặc đổi băng tần/NIC cùng router). Nếu cả 2 laptop đều nằm sau **Double Symmetric NAT / CGNAT**, gói UDP từ 4G bị tường lửa router nhà chặn → giải pháp tổng quát là kết hợp QUIC Migration với **UDP Blind Relay / MASQUE** (hướng phát triển tiếp theo vì public relay mặc định của `croc` chỉ mở TCP). |
| **6. Kênh điều khiển của `croc` có dùng QUIC không?** | Có — sau khi gửi `TypeTransportSelect("quic")`, cả 2 đầu chuyển kênh điều khiển `c.conn[0]` sang **QUIC Control Stream riêng (`[0x43, 0]`)** và tách khỏi socket TCP `:9009`, kèm graceful drain để đảm bảo gói `TypeFinished` không bị cắt sớm bởi `CONNECTION_CLOSE`. |
| **7. Em làm sao giảm thời gian setup từ 261 ms xuống 124 ms?** | Nhờ **Overlapped Pre-Preparation (`PrepareSocket`)**: Sender bind Dual-Stack UDP + hỏi 2 STUN + sinh cert ECDSA ngay khi gọi `Send()`; Receiver chạy nền ngay khi nhận `TypePAKE`. Đồng thời ưu tiên IP LAN/IPv6 trước card ảo và xử lý `Accept()` đồng thời chống treo dial-race. |
| **8. Mục WAN 2% loss có đo so sánh trực tiếp với `croc` TCP gốc không?** | Nói thẳng trung thực: `--quic-sim-*` là bộ giả lập user-space nằm trong tầng UDP của `quictransport` (dùng min-heap 0% CPU spin + Gilbert-Elliott burst loss) nên đo độ bền bỉ & 10/10 Hot Migration của QUIC; muốn bóp cả TCP gốc lẫn QUIC ngang nhau ở tầng HĐH cần `tc netem` (Linux) hoặc `clumsy` (Windows). |
| **9. Nếu peer đầu kia chạy `croc` gốc chưa cài bản cải tiến thì sao?** | Nhờ cơ chế đàm phán `quicFeature` trong PAKE, khi dùng `--transport auto-quic` (hoặc `--quic-fallback`), Sender thấy peer thiếu `quicFeature` sẽ **fallback tức thời trong 0 ms** sang TCP Relay mà không chờ timeout, bảo toàn tương thích ngược 100%. |
