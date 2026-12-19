# LAN Chat & File Sharing (`udp_tcp_socket`)

Ứng dụng chat và truyền file P2P trong mạng LAN qua **UDP & TCP Sockets** (viết bằng Rust với `std::net` + `std::thread`), tích hợp **Terminal Dashboard (`ratatui`)** và lưu trữ lịch sử **JSON Lines (`.jsonl`)**.

---

## Tính năng chính

- **UDP Peer Discovery (`port 9999`)**:
  - Tự động broadcast gói presence mỗi **3 giây** và lắng nghe peer cùng mạng.
  - Tự động xóa peer quá hạn **10 giây** không phản hồi, thông báo online/offline/đổi trạng thái (`online` / `away`).
  - Hỗ trợ chạy nhiều instance trên cùng 1 máy nhờ `SO_REUSEADDR` (và `SO_REUSEPORT` trên Unix).
- **TCP Chat (`port 5000+`)**:
  - Thiết kế **Binary Frame** (header 9 byte: `Magic "LC"`, `Version`, `Flags`, `MsgType`, `PayloadLen`) xử lý TCP byte stream bằng `read_exact`.
  - Hỗ trợ nhắn tin 2 chiều thời gian thực với nhiều peer; tin nhắn từ peer khác được đếm `unread` và thông báo ngay.
- **Concurrent File Transfer (`/send <file>`)**:
  - Gửi file theo chunk **64 KiB** trên luồng TCP riêng (`file-sender`), không chặn luồng chat.
  - Kiểm tra toàn vẹn từng chunk & toàn file bằng **BLAKE3**, lưu trạng thái `.part` + `.state.json` để **truyền lại thông minh (Smart Resume)** khi rớt mạng và tự động retry chunk lỗi (`ACK/NACK`).
- **Bảo mật đầu cuối E2EE (Giai đoạn 2)**:
  - Định danh **Ed25519** (TOFU `known_peers.json`), trao đổi khóa **X25519 + HKDF-SHA256**, mã hóa mọi frame bằng **ChaCha20-Poly1305**.
- **Terminal Dashboard (`ratatui` + `crossterm`)**:
  - Gõ tin nhắn không bị vỡ dòng khi có tin mới hoặc thông báo đến.
  - Tự động cập nhật **tiêu đề cửa sổ terminal** theo tên người dùng và đối tác đang chat.
  - Gợi ý & tự động điền lệnh (`Tab`) ngay khi gõ `/`.
- **Lịch sử chat JSON Lines (`.jsonl`)**:
  - Tự động lưu và tải lại lịch sử trò chuyện theo từng peer trong `data/<tên>_<port>/history/`.

---

## Yêu cầu & Cài đặt

- **Rust** (stable toolchain, edition 2024): cài qua [rustup](https://rustup.rs/).
- Trên Windows: cần mở quyền **Windows Firewall** cho `udp_tcp_socket.exe` khi chạy trên 2 máy khác nhau qua Wi-Fi/LAN.

Kiểm tra biên dịch & chạy unit test:
```bash
cargo test
```

---

## Hướng dẫn chạy thử

### 1. Chạy nhiều cửa sổ trên cùng 1 máy
Mở 2 hoặc nhiều cửa sổ Terminal/PowerShell:

**Cửa sổ 1 (Quan):**
```bash
cargo run -- --name Quan --port 5000
```

**Cửa sổ 2 (Minh):**
```bash
cargo run -- --name Minh --port 5001
```

*(Tùy chọn: thêm `--udp-port <port>`, `--data-dir <dir>`, `--downloads-dir <dir>`, `--local` trên Linux/macOS khi offline).*

### 2. Chạy trên 2 máy tính cùng Wi-Fi/LAN
Trên mỗi máy, chạy:
```bash
cargo run -- --name <TenCuaBan> --port 5000
```

### 3. Chạy khác mạng (WAN — Wi-Fi trường ↔ 4G) qua Cloudflare Tunnel
**Trên máy Windows (đã cài `cloudflared`):**
1. Chạy WebSocket Relay Server (mặc định port `8080`):
   ```powershell
   cargo run --bin relay_server -- --port 8080
   ```
2. Mở Cloudflare Tunnel trỏ vào `http://localhost:8080` (hoặc dùng tên miền Cloudflare cố định của bạn):
   ```powershell
   cloudflared tunnel --url http://localhost:8080
   ```
   *(Lấy URL dạng `https://xxxx.trycloudflare.com`, đổi `https://` thành `wss://`)*.
3. Chạy app chat trên Windows:
   ```powershell
   cargo run -- --name WinPeer --port 5000 --relay wss://xxxx.trycloudflare.com --room nhom1
   ```

**Trên máy Ubuntu (không cần cài `cloudflared`):**
```bash
cargo run -- --name UbuntuPeer --port 5000 --relay wss://xxxx.trycloudflare.com --room nhom1
```
*(Mọi tin nhắn chat và file truyền qua Relay vẫn được mã hóa E2EE `ChaCha20-Poly1305` và kiểm tra toàn vẹn `BLAKE3`)*.

---

## Lệnh & Phím tắt

| Lệnh | Mô tả |
|---|---|
| `/list` | Hiển thị danh sách người dùng đang online |
| `/chat <tên\|số>` | Mở hội thoại TCP với peer |
| `<nội dung>` | Gửi tin nhắn tới đối tác đang chat |
| `/send <đường_dẫn>` | Gửi file tới đối tác đang chat |
| `/leave` | Rời cuộc trò chuyện hiện tại |
| `/status <online\|away>` | Đổi trạng thái hiển thị trên mạng |
| `/help` | Xem danh sách lệnh |
| `/quit` | Thoát chương trình |

- **Gõ `/`**: Hiện bảng gợi ý lệnh; nhấn `↑`/`↓` chọn và `Tab` để tự động điền.
- **`Tab`** (khi không gõ `/`): Chuyển vùng chọn giữa ô nhập liệu và danh sách **Online Peers** (dùng `↑`/`↓` + `Enter` để mở chat nhanh).
- **`PgUp` / `PgDn`**: Cuộn xem lịch sử chat.

---

## Cấu trúc thư mục mã nguồn

- `src/config.rs`: Cấu hình tham số CLI & hằng số giao thức.
- `src/protocol/`: Định nghĩa Binary TCP Frame (`frame.rs`) và UDP Presence Packet (`udp.rs`).
- `src/state.rs`: Trạng thái dùng chung (`PeerRegistry`, `ChatState`, `AppEvent`).
- `src/net/discovery.rs`: Luồng `udp-broadcaster` và `udp-listener`.
- `src/net/tcp.rs`: Luồng `tcp-acceptor`, `tcp-receiver`, và `file-sender`.
- `src/storage/history.rs`: Lưu và đọc lịch sử JSON Lines (`.jsonl`).
- `src/ui.rs`, `src/ui/layout.rs`, `src/ui/input.rs`: Terminal Dashboard, gợi ý lệnh `/`, và buffer nhập liệu UTF-8.

---

## Kiểm tra bằng Wireshark (phục vụ báo cáo)

- **Lọc gói UDP Discovery**: `udp.port == 9999` (quan sát payload bắt đầu bằng magic bytes `LC` gửi mỗi 3 giây).
- **Lọc kết nối TCP Chat & File**: `tcp.port == 5000` (quan sát TCP 3-way handshake `SYN -> SYN-ACK -> ACK` và các frame nhị phân `LC`).
