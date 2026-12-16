# AutoLogNet

[![CI](https://github.com/nvhl/HCMUS-auto-net-log/actions/workflows/ci.yml/badge.svg)](https://github.com/nvhl/HCMUS-auto-net-log/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/nvhl/HCMUS-auto-net-log?label=Download)](https://github.com/nvhl/HCMUS-auto-net-log/releases/latest)
[![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11%20x64-0078D4)](#cách-tải-và-dùng-trên-windows)
[![Mobile: Android & iOS](https://img.shields.io/badge/Mobile-Android%20%26%20iOS-3DDC84)](#bản-cho-điện-thoại-android--ios)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

Ai hay dùng Wi-Fi ở trường KHTN (cả Nguyễn Văn Cừ lẫn Linh Trung) chắc đều thấy khá phiền vụ mỗi lần mở máy, đổi phòng học hoặc lâu lâu bị rớt phiên là phải mở trình duyệt tick lại điều khoản (mạng Student/Public) hoặc gõ lại ID với mật khẩu (mạng Teacher). Mình làm công cụ nhỏ này để nó nằm gọn dưới khay hệ thống (góc dưới bên phải màn hình) và tự đăng nhập lại giúp mỗi khi cần.

Tool viết bằng Rust gọi thẳng Win32 API nên chỉ có đúng 1 file `AutoLogNet.exe` khoảng 260 KB, không cần cài thêm môi trường gì, chạy ngầm ăn dưới 1 MB RAM và không mở trình duyệt ngầm.

## Cách tải và dùng trên Windows

1. Tải file `AutoLogNet.exe` mới nhất ở mục [Releases](https://github.com/nvhl/HCMUS-auto-net-log/releases/latest) rồi cất vào một thư mục cố định trên máy (ví dụ `D:\Tools\AutoLogNet.exe`).

   *Lần đầu mở có thể Windows Defender SmartScreen sẽ hiện bảng cảnh báo vì file `.exe` mã nguồn mở không mua chứng chỉ ký số trả phí. Bạn cứ bấm **More info** -> **Run anyway**, hoặc nếu kỹ hơn có thể kiểm tra lại mã `SHA-256` đi kèm bản build tự động trên [GitHub Actions](https://github.com/nvhl/HCMUS-auto-net-log/actions).*

2. Mở `AutoLogNet.exe`, lần đầu tiên cửa sổ Cài đặt sẽ hiện ra:
   - Nếu bạn là sinh viên chỉ dùng `HCMUS-STUDENT`, `HCMUS-PUBLIC`, `HCMUS-Phonghoc`, `HCMUS-HoiTruong`... thì cứ **để trống** 2 ô tên đăng nhập và mật khẩu, tick thêm **Khởi động cùng Windows** nếu muốn rồi bấm **Lưu & Thử ngay** là xong.
   - Nếu dùng mạng cần tài khoản như `HCMUS-TEACHER` thì điền ID và mật khẩu vào 1 lần rồi bấm **Lưu & Thử ngay**.

## Bản cho điện thoại (Android & iOS)

Nếu bạn muốn tự động đăng nhập Wi-Fi trường trên điện thoại hay máy tính bảng thì có thể ghé qua dùng bản mobile do bạn mình phát triển tại [Nongg24/HCMUS-auto-net-log-mobile](https://github.com/Nongg24/HCMUS-auto-net-log-mobile):

- Trên **Android**: cài trực tiếp file `.apk`, tự đăng nhập được kể cả khi đang bật sẵn 4G/5G, không đòi quyền vị trí (GPS) và có nút bấm nhanh ngay trên thanh thông báo.
- Trên **iPhone / iPad (iOS)**: chạy miễn phí qua Scriptable kết hợp Phím tắt (Shortcuts Automation) nên không lo hết hạn chứng chỉ sau 7 ngày, có hỗ trợ thêm Widget ngoài màn hình chính.

## Cách hoạt động & vài lưu ý nhỏ

- Thay vì mở trình duyệt ngầm click tự động, tool gọi trực tiếp API của cổng OPNsense trường (dùng `WinHTTP` đi thẳng không qua proxy/VPN) nên đăng nhập rất nhanh và tự biết mạng hiện tại thuộc loại ẩn danh hay cần mật khẩu.
- Khi bạn di chuyển giữa các phòng hoặc mới bắt sóng Wi-Fi, Windows sẽ báo sự kiện sang để tool xử lý ngay. Trong lúc đang ở mạng trường, cứ 25 giây nó kiểm tra nhẹ một lần để phát hiện trường hợp hết hạn phiên ngầm.
- Lúc mang máy về nhà hay ra quán cà phê (tên Wi-Fi không chứa từ khóa `HCMUS`, bạn có thể thêm bớt trong Cài đặt), tool tự chuyển sang chế độ ngủ hẳn, không chạy quét hay tốn CPU.
- Nếu mạng Teacher báo sai tài khoản/mật khẩu (ví dụ lúc mới đổi mật khẩu mà quên cập nhật), tool sẽ dừng hẳn việc thử lại và báo cho bạn biết để tránh bị khóa tài khoản.
- Màu icon dưới góc màn hình: **xanh lá** là đã thông mạng trường, **vàng** là đang đăng nhập hoặc cần kiểm tra lại tài khoản, **xám** là đang ở ngoài mạng trường hoặc đang tạm tắt tự động. Bấm đúp vào icon để mở lại Cài đặt; chuột phải để kiểm tra ngay, mở trang portal trên trình duyệt, bật/tắt tự khởi động hoặc thoát.

## Mật khẩu lưu ở đâu & cách gỡ

Mật khẩu của bạn không bị lưu dạng text ra file mà được cất trực tiếp trong **Windows Credential Manager** (`AutoLogNet/HCMUS-Portal`) do Windows tự mã hóa. Các tùy chọn khác (từ khóa SSID, bật/tắt thông báo...) nằm ở `%APPDATA%\AutoLogNet\config.ini`. Tool chỉ gửi request tới cổng Wi-Fi trường và trang kiểm tra kết nối mặc định của Windows (`msftconnecttest.com`), không thu thập hay gửi dữ liệu gì ra ngoài.

Khi nào không muốn dùng nữa, bạn mở PowerShell (hoặc `Win + R`) chạy lệnh dưới đây để xóa sạch mục khởi động cùng Windows, mật khẩu đã lưu và file cấu hình, xong xóa file `AutoLogNet.exe` là hết:

```powershell
.\AutoLogNet.exe --uninstall
```

## Tự build từ mã nguồn

Cần Windows 10/11 (x64) và bộ công cụ [Rust (MSVC)](https://rustup.rs/):

```powershell
cargo test --locked
cargo build --release --locked
```

File thành phẩm nằm ở `target\release\AutoLogNet.exe`. Dự án dùng giấy phép [MIT](LICENSE), bạn nào thấy thiếu tên mạng ở cơ sở/khoa mình hoặc có góp ý gì cứ mở Issue/PR thoải mái.
