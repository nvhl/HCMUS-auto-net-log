# AutoLogNet — Tự động đăng nhập Wi-Fi HCMUS

[![CI](https://github.com/nvhl/HCMUS-auto-net-log/actions/workflows/ci.yml/badge.svg)](https://github.com/nvhl/HCMUS-auto-net-log/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nvhl/HCMUS-auto-net-log?label=Download)](https://github.com/nvhl/HCMUS-auto-net-log/releases/latest)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4)](#tải-về-và-sử-dụng-ngay)
[![Size: ~230 KB](https://img.shields.io/badge/Binary-~230%20KB-22C55E)](#điểm-nổi-bật)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

Công cụ chạy ngầm ở khay hệ thống (System Tray) siêu nhẹ viết bằng **Rust + Native Win32 API**, tự động đăng nhập và duy trì phiên Wi-Fi tại **Trường Đại học Khoa học Tự nhiên, ĐHQG-HCM (HCMUS)** — hỗ trợ cả CS1 (Nguyễn Văn Cừ) và CS2 (Linh Trung) cho mọi mạng dùng cổng OPNsense Captive Portal (`HCMUS-STUDENT`, `HCMUS-PUBLIC`, `HCMUS-Phonghoc`, `HCMUS-HoiTruong`, `FIT@HCMUS`, `HCMUS-TEACHER`…).

> Không còn cảnh đang học hay đang họp thì bị văng Wi-Fi, phải mở lại trình duyệt tick điều khoản hay gõ lại tài khoản liên tục.

---

## Điểm nổi bật

- **Siêu nhẹ, 1 file `.exe` duy nhất (~230 KB)**: Không cần cài thêm Python, .NET hay trình duyệt ẩn; chỉ tốn khoảng **2–3 MB Private RAM**, **0% CPU** khi ở nhà hay quán cà phê (tự ngủ đông hoàn toàn khi SSID không khớp từ khóa).
- **Tự phân biệt Sinh viên và Giảng viên**: Tự động hỏi cổng OPNsense của trường (`/api/captiveportal/access/status/`):
  - Mạng ẩn danh (`HCMUS-STUDENT`, `HCMUS-PUBLIC`, `HCMUS-Phonghoc`, `HCMUS-HoiTruong`…): tự động gửi yêu cầu đồng ý và kết nối ngay.
  - Mạng cần tài khoản (`HCMUS-TEACHER`…): tự động điền tài khoản đã lưu an toàn trong Windows.
- **Tự bắt sóng & roaming tức thì**: Lắng nghe sự kiện hệ thống `WlanRegisterNotification` & `NotifyIpInterfaceChange` của Windows khi vừa kết nối hoặc di chuyển giữa các phòng/tòa nhà, kèm nhịp kiểm tra nhẹ 25 giây khi đang ở mạng trường để phát hiện hết hạn phiên ngầm.
- **Không bị VPN / Proxy chặn**: Gọi trực tiếp `WinHTTP` với chế độ `WINHTTP_ACCESS_TYPE_NO_PROXY` nên vẫn đăng nhập được Wi-Fi trường ngay cả khi máy đang bật proxy hệ thống.
- **Chống khóa tài khoản**: Nếu mạng `HCMUS-TEACHER` báo sai ID/mật khẩu, ứng dụng lập tức dừng tự thử lại và hiện thông báo để tránh bị khóa tài khoản RADIUS.

---

## Tải về và sử dụng ngay

1. Vào mục **[Releases mới nhất](../../releases/latest)** và tải file **`AutoLogNet.exe`**.
   - *(Lưu ý Windows SmartScreen: vì đây là dự án mã nguồn mở phi lợi nhuận không mua chứng chỉ EV Code Signing, lần đầu chạy Windows có thể hiện cảnh báo "Windows protected your PC" — bạn chọn **More info** → **Run anyway**, hoặc đối chiếu mã băm `SHA-256` trong `AutoLogNet.exe.sha256` được tự động biên dịch từ mã nguồn trên [GitHub Actions](../../actions)).*
2. Đặt `AutoLogNet.exe` vào một thư mục cố định (ví dụ `C:\Tools\AutoLogNet\AutoLogNet.exe`) rồi mở chạy.
3. Lần đầu chạy, cửa sổ **Cài đặt** sẽ tự động mở:
   - **Dành cho Sinh viên** (`HCMUS-STUDENT`, `HCMUS-PUBLIC`, `HCMUS-Phonghoc`…): **bỏ trống** 2 ô Tên đăng nhập & Mật khẩu, tích chọn **Khởi động cùng Windows** nếu muốn, rồi bấm **Lưu & Thử ngay** là xong!
   - **Dành cho Giảng viên / Cán bộ** (`HCMUS-TEACHER`…): nhập **Tên đăng nhập** và **Mật khẩu** 1 lần, tích **Khởi động cùng Windows** nếu muốn, rồi bấm **Lưu & Thử ngay**.

### Biểu tượng System Tray & Menu chuột phải

| Màu icon | Trạng thái |
| :--- | :--- |
| **Xanh lá** | Đang ở Wi-Fi trường và đã thông mạng Internet |
| **Vàng cam** | Đang đăng nhập, đang dò portal, cần nhập tài khoản hoặc sai mật khẩu |
| **Xám** | Ngoài mạng trường (đang ngủ đông 0% CPU) hoặc đang tạm tắt tự động |

- **Bấm đúp** icon ở khay hệ thống (hoặc mở lại `AutoLogNet.exe`) để mở nhanh cửa sổ **Cài đặt**.
- **Chuột phải** vào icon để:
  - Xem tên Wi-Fi & trạng thái kết nối hiện tại
  - **Kiểm tra & Đăng nhập ngay**
  - **Mở trang Portal trên trình duyệt** (tiện khi cần xem phiên hoặc bấm Đăng xuất thủ công)
  - Bật/tắt **Tự động đăng nhập** và **Khởi động cùng Windows**
  - Mở **Cài đặt tài khoản & mạng...** hoặc **Thoát**

---

## Cam kết Bảo mật & Quyền riêng tư

Mình hiểu việc nhập tài khoản trường vào một công cụ bên thứ ba cần sự minh bạch tuyệt đối:

- **Không lưu mật khẩu dạng rõ ra file**: Tài khoản & mật khẩu được lưu trực tiếp trong **Windows Credential Manager** (`AutoLogNet/HCMUS-Portal`) do chính Windows mã hóa theo người dùng hiện tại. File cấu hình `%APPDATA%\AutoLogNet\config.ini` chỉ chứa từ khóa SSID, cờ bật/tắt thông báo và cổng portal gần nhất.
- **Không thu thập dữ liệu (Zero Telemetry)**: Ứng dụng **không** gửi bất kỳ thông tin nào ra ngoài máy chủ thứ ba — chỉ gửi yêu cầu kiểm tra kết nối tiêu chuẩn tới `http://www.msftconnecttest.com/connecttest.txt` (giống cơ chế NCSI có sẵn của Windows) và gọi API cục bộ tới cổng Wi-Fi trường.
- **100% mã nguồn mở & bản dựng minh bạch**: Toàn bộ mã nguồn chỉ gồm 6 file Rust thuần và 1 phụ thuộc duy nhất là `windows-sys`. Các bản `.exe` phát hành trên GitHub Releases được build tự động trực tiếp từ mã nguồn bởi [GitHub Actions](.github/workflows/release.yml).

---

## Gỡ cài đặt sạch

Nếu bạn không muốn dùng nữa và muốn xóa sạch mọi dấu vết (khóa Registry khởi động cùng Windows, mật khẩu trong Windows Credential Manager và thư mục `%APPDATA%\AutoLogNet`), chỉ cần mở PowerShell hoặc `Win + R` và chạy:

```powershell
.\AutoLogNet.exe --uninstall
```

Sau khi hiện thông báo gỡ hoàn tất, bạn chỉ cần xóa file `AutoLogNet.exe` là sạch 100%.

---

## Tự biên dịch từ mã nguồn

Yêu cầu: **Windows 10/11 (x64)** và [Rust toolchain (MSVC)](https://rustup.rs/).

```powershell
# Kiểm tra định dạng, lint và chạy toàn bộ test
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --locked

# Biên dịch bản release siêu nhẹ (~210 KB)
cargo build --release --locked
Copy-Item .\target\release\AutoLogNet.exe .\AutoLogNet.exe -Force
```

*(Dành cho người duy trì repo: khi tạo tag mới như `git tag v1.0.0 && git push origin v1.0.0`, GitHub Actions sẽ tự động test, build `AutoLogNet.exe`, tạo `AutoLogNet.exe.sha256` và đăng lên trang GitHub Releases.)*

---

## Giấy phép

Phát hành theo giấy phép [MIT License](LICENSE). Mọi đóng góp (PR / báo lỗi tên Wi-Fi mới trong trường) đều được hoan nghênh!
