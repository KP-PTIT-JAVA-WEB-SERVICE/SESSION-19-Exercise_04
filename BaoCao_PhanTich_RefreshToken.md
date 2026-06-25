# BÁO CÁO PHÂN TÍCH RỦI RO VÀ CHIẾN LƯỢC BẢO VỆ REFRESH TOKEN

> **Dự án:** Ứng dụng Tài chính Ngân hàng – Rikkei Academy  
> **Vai trò:** Chuyên gia Bảo mật  
> **Ngày lập:** 23/06/2026  
> **Phiên bản:** 1.0

---

## MỤC LỤC

1. [Tổng quan & Bối cảnh](#1-tổng-quan--bối-cảnh)
2. [Phần 1 – Phân tích logic](#phần-1--phân-tích-logic)
   - [1.1. Kịch bản tấn công](#11-kịch-bản-tấn-công)
   - [1.2. Hậu quả khi Refresh Token bị lộ](#12-hậu-quả-khi-refresh-token-bị-lộ)
   - [1.3. Đánh giá cơ chế Revoke Token hiện tại](#13-đánh-giá-cơ-chế-revoke-token-hiện-tại)
   - [1.4. Đề xuất chiến lược bảo vệ nâng cao](#14-đề-xuất-chiến-lược-bảo-vệ-nâng-cao)
3. [Phần 2 – Báo cáo thực thi tổng hợp](#phần-2--báo-cáo-thực-thi-tổng-hợp)
4. [Kết luận](#kết-luận)
5. [Tài liệu tham khảo](#tài-liệu-tham-khảo)

---

## 1. Tổng quan & Bối cảnh

### 1.1. Kiến trúc xác thực hiện tại

Ứng dụng tài chính ngân hàng sử dụng mô hình xác thực dựa trên **hai loại token**:

| Token | Đặc điểm | Thời gian sống | Vai trò |
|-------|-----------|-----------------|---------|
| **Access Token** | Ngắn hạn, chứa thông tin phân quyền | 5 – 15 phút | Xác thực mỗi request API |
| **Refresh Token** | Dài hạn, dùng để gia hạn Access Token | 7 – 30 ngày | Duy trì phiên đăng nhập mà không yêu cầu người dùng nhập lại mật khẩu |

### 1.2. Luồng hoạt động (Authentication Flow)

```
┌──────────┐         ┌──────────────┐         ┌──────────────┐
│  Client  │──(1)──▶│  Auth Server │         │  Resource    │
│  (SPA/   │        │  (Spring     │         │  Server      │
│  Mobile) │◀──(2)──│   Boot)      │         │              │
│          │        └──────────────┘         │              │
│          │──(3) Access Token──────────────▶│              │
│          │◀──(4) Protected Resource───────│              │
│          │                                 └──────────────┘
│          │──(5) Access Token hết hạn ──▶ Auth Server
│          │◀──(6) Dùng Refresh Token ──▶ Cấp Access Token mới
└──────────┘
```

**Vấn đề cốt lõi:** Refresh Token có thời gian tồn tại dài và có thể được sử dụng để tạo ra Access Token mới bất cứ lúc nào → nếu bị đánh cắp, kẻ tấn công có thể duy trì quyền truy cập trong thời gian rất dài mà không bị phát hiện.

---

# PHẦN 1 – PHÂN TÍCH LOGIC

---

## 1.1. Kịch bản tấn công

### Kịch bản 1: Tấn công Cross-Site Scripting (XSS)

| Yếu tố | Chi tiết |
|---------|----------|
| **Điều kiện tiên quyết** | Refresh Token được lưu trong `LocalStorage` hoặc `SessionStorage` trên trình duyệt |
| **Phương thức tấn công** | Kẻ tấn công chèn mã JavaScript độc hại vào ứng dụng web (qua input không được sanitize, thư viện bên thứ 3 bị xâm nhập, hoặc quảng cáo bên thứ ba) |
| **Cơ chế khai thác** | Mã JavaScript độc chạy trong context trình duyệt nạn nhân, truy cập `localStorage.getItem('refresh_token')` hoặc `sessionStorage.getItem('refresh_token')` và gửi giá trị token về server do kẻ tấn công kiểm soát |
| **Mức độ nguy hiểm** | **Rất cao** – LocalStorage/SessionStorage hoàn toàn có thể truy cập từ JavaScript, không có cơ chế bảo vệ nào ngăn cản mã JS đọc dữ liệu |

**Minh họa luồng tấn công:**

```
Kẻ tấn công                   Ứng dụng Web                  Nạn nhân
     │                              │                            │
     │──(1) Chèn mã XSS ──────────▶│                            │
     │                              │◀──(2) Nạn nhân truy cập──│
     │                              │──(3) Thực thi mã XSS ────▶│
     │                              │       trong trình duyệt    │
     │◀──(4) Gửi Refresh Token ────│       nạn nhân              │
     │                              │                            │
     │──(5) Dùng RT để lấy AT mới──▶│                            │
     │◀──(6) Access Token mới ─────│                            │
     │──(7) Truy cập tài khoản ────▶│                            │
```

---

### Kịch bản 2: Tấn công Man-in-the-Middle (MITM)

| Yếu tố | Chi tiết |
|---------|----------|
| **Điều kiện tiên quyết** | Kênh truyền tải không được mã hóa đúng cách hoặc chứng chỉ SSL/TLS bị giả mạo |
| **Phương thức tấn công** | Kẻ tấn công can thiệp vào đường truyền mạng giữa client và server (qua WiFi công cộng, ARP spoofing, DNS spoofing, hoặc proxy giả mạo) |
| **Cơ chế khai thác** | Chặn bắt (intercept) các HTTP request/response chứa Refresh Token khi token được gửi qua header `Authorization` hoặc trong body request đến endpoint `/api/auth/refresh` |
| **Mức độ nguy hiểm** | **Cao** – Đặc biệt nguy hiểm trong môi trường mạng công cộng (quán cà phê, sân bay, khách sạn) nơi người dùng ứng dụng ngân hàng thường sử dụng |

**Các biến thể MITM nguy hiểm trong ngữ cảnh ngân hàng:**

1. **SSL Stripping:** Hạ cấp kết nối từ HTTPS xuống HTTP, cho phép đọc toàn bộ nội dung truyền tải bao gồm Refresh Token.
2. **Rogue WiFi Hotspot:** Thiết lập điểm truy cập WiFi giả mạo tên tương tự WiFi hợp lệ (ví dụ: "BankApp_FreeWiFi"), thu hút người dùng kết nối và chặn bắt toàn bộ traffic.
3. **Certificate Pinning Bypass (Mobile):** Trên ứng dụng mobile, nếu không triển khai certificate pinning đúng cách, kẻ tấn công có thể cài chứng chỉ gốc (root CA) giả mạo để giải mã traffic HTTPS.

---

### Kịch bản 3: Lưu trữ không an toàn trên phía Client

| Yếu tố | Chi tiết |
|---------|----------|
| **Điều kiện tiên quyết** | Refresh Token được lưu tại `LocalStorage`, `SessionStorage`, hoặc Cookie không có flag bảo mật |
| **Phương thức tấn công** | Truy cập vật lý vào thiết bị, malware, hoặc browser extension độc hại |
| **Cơ chế khai thác** | Đọc trực tiếp giá trị Refresh Token từ nơi lưu trữ trên client |
| **Mức độ nguy hiểm** | **Cao** – Đặc biệt nghiêm trọng với ứng dụng tài chính khi người dùng sử dụng thiết bị dùng chung hoặc cài đặt extension không đáng tin cậy |

**So sánh mức độ rủi ro của các phương thức lưu trữ:**

| Phương thức lưu trữ | Khả năng bị XSS đọc | Khả năng bị CSRF | Tồn tại sau khi đóng tab | Đánh giá rủi ro |
|---------------------|---------------------|-------------------|--------------------------|-----------------|
| **LocalStorage** | ✅ Có – Dễ dàng | ❌ Không | ✅ Có – Vĩnh viễn | 🔴 **Rất cao** |
| **SessionStorage** | ✅ Có – Dễ dàng | ❌ Không | ❌ Không | 🟠 **Cao** |
| **Cookie (thường)** | ✅ Có (nếu không HttpOnly) | ✅ Có | ✅ Có (tùy cấu hình) | 🟠 **Cao** |
| **Cookie (HttpOnly + Secure + SameSite)** | ❌ Không | ❌ Không (SameSite=Strict) | ✅ Có (tùy cấu hình) | 🟢 **Thấp** |

---

### Kịch bản 4: Tấn công Cross-Site Request Forgery (CSRF) kết hợp Token Leakage

| Yếu tố | Chi tiết |
|---------|----------|
| **Điều kiện tiên quyết** | Refresh Token lưu trong Cookie không có flag `SameSite`, endpoint refresh không yêu cầu CSRF token |
| **Phương thức tấn công** | Kẻ tấn công tạo một trang web hoặc email chứa request tự động đến endpoint `/api/auth/refresh` |
| **Cơ chế khai thác** | Trình duyệt tự động gửi cookie chứa Refresh Token theo request giả mạo; response chứa Access Token mới bị kẻ tấn công bắt lại thông qua CORS misconfiguration hoặc redirect |
| **Mức độ nguy hiểm** | **Trung bình đến Cao** – Phụ thuộc vào cấu hình CORS và SameSite policy |

---

## 1.2. Hậu quả khi Refresh Token bị lộ

### 1.2.1. Chuỗi tác động theo thời gian

```
Thời điểm T₀: Refresh Token bị đánh cắp
       │
       ▼
Thời điểm T₁ (vài giây sau): Kẻ tấn công sử dụng RT để yêu cầu Access Token mới
       │
       ▼
Thời điểm T₂ (vài phút sau): Kẻ tấn công truy cập dữ liệu tài khoản,
       │                        xem số dư, lịch sử giao dịch
       ▼
Thời điểm T₃ (vài giờ sau): Kẻ tấn công thực hiện giao dịch trái phép,
       │                      chuyển tiền, thay đổi thông tin
       ▼
Thời điểm T₄ (vài ngày sau): Kẻ tấn công duy trì quyền truy cập liên tục
       │                       bằng cách liên tục refresh token
       ▼
Thời điểm T₅: Phát hiện sự cố (nếu không có hệ thống giám sát)
              → Thiệt hại đã lớn, khó truy vết
```

### 1.2.2. Phân tích hậu quả chi tiết

#### A. Chiếm đoạt phiên đăng nhập (Session Hijacking) hoàn toàn

- Kẻ tấn công có khả năng **tạo ra Access Token mới liên tục** mà không cần biết mật khẩu người dùng.
- Kể cả khi người dùng **đổi mật khẩu**, nếu hệ thống không thu hồi (revoke) tất cả Refresh Token cũ, kẻ tấn công vẫn duy trì quyền truy cập.
- Trong ứng dụng ngân hàng, điều này đồng nghĩa với việc kẻ tấn công có toàn quyền xem số dư, lịch sử giao dịch, thông tin cá nhân và thực hiện các thao tác nhạy cảm.

#### B. Giao dịch tài chính trái phép

- Kẻ tấn công có thể thực hiện **chuyển tiền**, **thanh toán hóa đơn**, hoặc **mua hàng** bằng tài khoản nạn nhân.
- Trong hệ thống không yêu cầu xác thực bổ sung (MFA/OTP) cho giao dịch, thiệt hại tài chính có thể rất lớn và khó hoàn tác.

#### C. Rò rỉ dữ liệu cá nhân & tài chính

- **Thông tin cá nhân:** Họ tên, CMND/CCCD, địa chỉ, số điện thoại, email.
- **Thông tin tài chính:** Số tài khoản, số dư, lịch sử giao dịch, thông tin thẻ tín dụng/debit.
- Các dữ liệu này có thể bị sử dụng cho các cuộc tấn công tiếp theo (identity theft, social engineering) hoặc bán trên dark web.

#### D. Vi phạm quy định pháp luật & Tổn thất uy tín

- Vi phạm các quy định bảo vệ dữ liệu cá nhân (Luật An ninh mạng Việt Nam, GDPR nếu phục vụ khách hàng quốc tế).
- Ngân hàng/tổ chức tài chính có thể bị phạt nặng, mất giấy phép hoạt động.
- Mất niềm tin của khách hàng – hậu quả lâu dài và khó khắc phục nhất.

#### E. Leo thang đặc quyền (Privilege Escalation)

- Nếu Refresh Token của tài khoản admin hoặc tài khoản có quyền cao bị lộ, kẻ tấn công có thể:
  - Truy cập dữ liệu của **tất cả người dùng** trong hệ thống.
  - Thay đổi cấu hình bảo mật.
  - Tạo backdoor để duy trì quyền truy cập sau khi sự cố được phát hiện.

---

## 1.3. Đánh giá cơ chế Revoke Token hiện tại

### 1.3.1. Mô tả cơ chế Revoke Token

Cơ chế Revoke Token hoạt động bằng cách **vô hiệu hóa** (invalidate) một Refresh Token đã cấp, thường thông qua:

- Xóa token khỏi database/blacklist.
- Đánh dấu token là "revoked" trong bảng lưu trữ.
- Khi có request sử dụng token đã bị revoke, server từ chối cấp Access Token mới.

### 1.3.2. Ưu điểm

| Ưu điểm | Mô tả |
|----------|--------|
| **Đơn giản để triển khai** | Chỉ cần thêm trường `is_revoked` hoặc bảng blacklist trong database |
| **Hành động ngay lập tức** | Khi phát hiện sự cố, có thể revoke token ngay lập tức |
| **Hỗ trợ logout** | Cho phép triển khai chức năng đăng xuất thực sự (true logout) thay vì chờ token hết hạn |
| **Kiểm soát phiên** | Cho phép người dùng xem và thu hồi các phiên đăng nhập đang hoạt động trên các thiết bị khác |

### 1.3.3. Hạn chế và điểm yếu nghiêm trọng

#### Hạn chế 1: Race Condition – Kẻ tấn công nhanh hơn hệ thống

Đây là **hạn chế nghiêm trọng nhất**. Xét kịch bản:

```
Thời điểm T₀: Refresh Token (RT₁) bị đánh cắp
Thời điểm T₁: Kẻ tấn công gửi RT₁ đến endpoint /auth/refresh
Thời điểm T₂: Server cấp Access Token mới (AT₂) + Refresh Token mới (RT₂) cho kẻ tấn công
              → RT₁ bị vô hiệu hóa (đã sử dụng)
Thời điểm T₃: Hệ thống phát hiện RT₁ bị lộ → Revoke RT₁
              → NHƯNG RT₁ ĐÃ BỊ VÔ HIỆU HÓA TỪ T₂!
              → RT₂ (token mới) KHÔNG BỊ REVOKE vì hệ thống không biết RT₂ liên quan đến sự cố
Thời điểm T₄: Kẻ tấn công tiếp tục sử dụng RT₂ một cách hợp lệ
```

**Kết luận:** Nếu kẻ tấn công sử dụng Refresh Token bị lộ **trước khi** hệ thống kịp revoke, việc revoke token gốc trở nên **vô nghĩa**. Kẻ tấn công đã có token mới và tiếp tục hoạt động bình thường.

#### Hạn chế 2: Phụ thuộc vào phát hiện sự cố

- Cơ chế Revoke Token là **biện pháp phản ứng** (reactive), không phải **phòng ngừa** (proactive).
- Hiệu quả hoàn toàn phụ thuộc vào khả năng **phát hiện nhanh** sự cố bảo mật.
- Nếu không có hệ thống giám sát hành vi bất thường, token bị lộ có thể bị sử dụng trong nhiều ngày hoặc tuần mà không ai biết.

#### Hạn chế 3: Không thể revoke Access Token đã cấp

- Kể cả khi revoke Refresh Token thành công, các **Access Token đã được cấp trước đó vẫn còn hiệu lực** cho đến khi hết hạn (5 – 15 phút).
- Trong khoảng thời gian này, kẻ tấn công vẫn có thể thực hiện các hành động trái phép.

#### Hạn chế 4: Chi phí hiệu năng

- Mỗi lần xác thực Access Token, server cần kiểm tra blacklist/database để xác nhận token chưa bị revoke.
- Trong hệ thống ngân hàng có hàng triệu request/giây, điều này tạo ra **bottleneck hiệu năng** đáng kể nếu không được tối ưu hóa bằng cache (Redis, Memcached).

---

## 1.4. Đề xuất chiến lược bảo vệ nâng cao

### Chiến lược 1: Lưu trữ an toàn trên Client – HTTP-Only Secure SameSite Cookies

#### Mô tả

Thay vì lưu Refresh Token trong `LocalStorage` hoặc `SessionStorage`, sử dụng **HTTP-Only Cookie** với đầy đủ các flag bảo mật.

#### Cấu hình Cookie được khuyến nghị

```
Set-Cookie: refresh_token=<token_value>;
            HttpOnly;
            Secure;
            SameSite=Strict;
            Path=/api/auth/refresh;
            Max-Age=604800;
            Domain=.bankapp.com
```

| Flag | Tác dụng |
|------|----------|
| `HttpOnly` | Ngăn JavaScript truy cập cookie → **chống XSS** hoàn toàn |
| `Secure` | Cookie chỉ gửi qua HTTPS → **chống MITM** |
| `SameSite=Strict` | Cookie không gửi trong cross-origin request → **chống CSRF** |
| `Path=/api/auth/refresh` | Cookie chỉ gửi đến endpoint refresh → **giảm attack surface** |
| `Domain=.bankapp.com` | Giới hạn phạm vi domain nhận cookie |

#### Ưu điểm

- **Miễn nhiễm hoàn toàn với XSS:** JavaScript không thể đọc cookie HttpOnly, ngay cả khi trang web bị XSS.
- **Tự động gửi:** Trình duyệt tự động quản lý và gửi cookie, không cần code xử lý phía frontend.
- **Bảo vệ đa lớp:** Kết hợp `HttpOnly + Secure + SameSite` tạo ra 3 lớp bảo vệ đồng thời.

#### Lưu ý triển khai

- Cần thiết lập CSRF token bổ sung nếu dùng `SameSite=Lax` thay vì `Strict`.
- Trong ứng dụng cross-domain (ví dụ: `api.bankapp.com` và `app.bankapp.com`), cần cấu hình `SameSite=None; Secure` và bổ sung CSRF protection riêng.

---

### Chiến lược 2: Rotating Refresh Token (Luân chuyển Refresh Token)

#### Mô tả

Mỗi lần Refresh Token được sử dụng để lấy Access Token mới, server sẽ:
1. **Vô hiệu hóa** Refresh Token cũ.
2. **Cấp phát** một Refresh Token mới hoàn toàn.
3. **Liên kết** token mới với token cũ trong một "chuỗi token" (token family/chain).

#### Luồng hoạt động

```
Lần refresh thứ 1:
  Client gửi RT₁ → Server cấp AT₂ + RT₂ → RT₁ bị vô hiệu hóa

Lần refresh thứ 2:
  Client gửi RT₂ → Server cấp AT₃ + RT₃ → RT₂ bị vô hiệu hóa

Phát hiện tấn công (Reuse Detection):
  Kẻ tấn công gửi RT₁ (đã bị vô hiệu hóa)
  → Server phát hiện RT₁ đã được sử dụng
  → Server VÔ HIỆU HÓA TOÀN BỘ TOKEN FAMILY (RT₂, RT₃,...)
  → Cả người dùng hợp lệ lẫn kẻ tấn công đều bị buộc đăng nhập lại
  → Gửi cảnh báo bảo mật cho người dùng
```

#### Tại sao chiến lược này hiệu quả?

- **Giải quyết vấn đề Race Condition:** Khi kẻ tấn công cố sử dụng Refresh Token cũ (đã bị thay thế bởi token mới mà người dùng hợp lệ đang giữ), server phát hiện ngay hành vi bất thường.
- **Cơ chế phát hiện tự động:** Không phụ thuộc vào hệ thống giám sát bên ngoài – việc tái sử dụng token cũ chính là tín hiệu cảnh báo.
- **Giảm cửa sổ tấn công:** Mỗi Refresh Token chỉ sử dụng được **một lần duy nhất**, thời gian kẻ tấn công có thể lợi dụng token bị lộ bị rút ngắn đáng kể.

#### Thiết kế database cho Token Family

```
Bảng: refresh_tokens
┌──────────┬──────────────┬────────────┬────────────┬───────────┬──────────┐
│ token_id │ token_hash   │ family_id  │ user_id    │ is_used   │ created  │
├──────────┼──────────────┼────────────┼────────────┼───────────┼──────────┤
│ 1        │ hash(RT₁)    │ family_001 │ user_123   │ true      │ T₀       │
│ 2        │ hash(RT₂)    │ family_001 │ user_123   │ true      │ T₁       │
│ 3        │ hash(RT₃)    │ family_001 │ user_123   │ false     │ T₂       │
└──────────┴──────────────┴────────────┴────────────┴───────────┴──────────┘

→ Nếu RT₁ bị sử dụng lại → Đánh dấu toàn bộ family_001 là revoked
```

---

### Chiến lược 3: Bảo vệ khi truyền tải (Transport Security) – Phòng thủ chuyên sâu

#### A. Bắt buộc HTTPS với HSTS

```
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
```

- **HSTS (HTTP Strict Transport Security):** Buộc trình duyệt chỉ sử dụng HTTPS, ngăn chặn SSL Stripping attack.
- **Preload:** Đăng ký domain vào HSTS Preload List của trình duyệt, bảo vệ ngay từ lần truy cập đầu tiên.
- **`includeSubDomains`:** Áp dụng cho tất cả subdomain (api.bankapp.com, cdn.bankapp.com,...).

#### B. Certificate Pinning (cho ứng dụng Mobile)

- Nhúng (pin) chứng chỉ SSL/TLS hoặc public key của server vào mã nguồn ứng dụng mobile.
- Ứng dụng sẽ từ chối kết nối nếu chứng chỉ server không khớp với pin → ngăn chặn MITM ngay cả khi kẻ tấn công có chứng chỉ CA giả mạo.

#### C. Mutual TLS (mTLS) cho API nội bộ

- Trong kiến trúc microservices, sử dụng mTLS để xác thực hai chiều giữa các service.
- Đảm bảo chỉ các service được ủy quyền mới có thể gọi đến Auth Service để refresh token.

---

### Chiến lược 4: Phát hiện hành vi bất thường & Giám sát chủ động

#### A. Phát hiện bất thường dựa trên ngữ cảnh (Context-Based Anomaly Detection)

Khi nhận request refresh token, server kiểm tra các yếu tố ngữ cảnh:

| Yếu tố kiểm tra | Hành vi bình thường | Hành vi bất thường (nghi ngờ) |
|------------------|---------------------|-------------------------------|
| **Địa chỉ IP** | Cùng IP hoặc dải IP quen thuộc | IP từ quốc gia/vùng khác lạ |
| **User-Agent** | Trình duyệt/thiết bị quen thuộc | User-Agent thay đổi đột ngột |
| **Tần suất refresh** | Mỗi 5-15 phút (theo TTL của AT) | Refresh liên tục, bất thường |
| **Geolocation** | Vị trí nhất quán | Nhảy vị trí bất hợp lý (impossible travel) |
| **Device Fingerprint** | Fingerprint quen thuộc | Fingerprint mới hoàn toàn |

#### B. Hành động khi phát hiện bất thường

1. **Mức 1 – Cảnh báo:** Log sự kiện, gửi thông báo cho team bảo mật.
2. **Mức 2 – Xác thực bổ sung:** Yêu cầu OTP/MFA trước khi cấp Access Token mới.
3. **Mức 3 – Chặn:** Revoke toàn bộ token family, buộc đăng nhập lại, khóa tài khoản tạm thời, gửi email/SMS cảnh báo cho người dùng.

---

### Chiến lược 5: Token Binding & Device Fingerprinting

#### Mô tả

Gắn (bind) Refresh Token với một thiết bị hoặc phiên cụ thể, đảm bảo token chỉ có thể sử dụng từ chính thiết bị/phiên được cấp phát ban đầu.

#### Cơ chế

```
Khi cấp Refresh Token:
  device_fingerprint = hash(User-Agent + Screen Resolution + Timezone + 
                            Installed Plugins + Canvas Fingerprint + ...)
  
  Lưu trong database: { token: RT₁, bound_device: device_fingerprint, bound_ip_range: "192.168.1.0/24" }

Khi sử dụng Refresh Token:
  current_fingerprint = tính toán fingerprint từ request hiện tại
  
  if (current_fingerprint != stored_fingerprint) {
    → REJECT request
    → Revoke token
    → Cảnh báo bảo mật
  }
```

#### Ưu điểm

- Token bị đánh cắp **không thể sử dụng từ thiết bị khác**.
- Tăng cường bảo mật mà không ảnh hưởng đến trải nghiệm người dùng (transparent security).

---

# PHẦN 2 – BÁO CÁO THỰC THI TỔNG HỢP

---

## 2.1. Tóm tắt tình hình rủi ro

Qua phân tích ở Phần 1, hệ thống xác thực dựa trên Refresh Token trong ứng dụng tài chính ngân hàng đang đối mặt với **4 vector tấn công chính** và **nhiều hậu quả nghiêm trọng**. Dưới đây là ma trận rủi ro tổng hợp:

### Ma trận Rủi ro (Risk Matrix)

| Kịch bản tấn công | Xác suất xảy ra | Mức độ ảnh hưởng | Mức độ rủi ro tổng thể |
|--------------------|------------------|-------------------|------------------------|
| XSS → Đánh cắp RT từ LocalStorage | 🔴 Cao | 🔴 Rất nghiêm trọng | 🔴 **CRITICAL** |
| MITM → Chặn bắt RT trên đường truyền | 🟠 Trung bình | 🔴 Rất nghiêm trọng | 🔴 **HIGH** |
| Lưu trữ không an toàn → Truy cập vật lý/malware | 🟠 Trung bình | 🟠 Nghiêm trọng | 🟠 **HIGH** |
| CSRF → Lợi dụng cookie thiếu SameSite | 🟡 Thấp-TB | 🟠 Nghiêm trọng | 🟡 **MEDIUM** |

---

## 2.2. Đánh giá tổng thể cơ chế Revoke Token

### Kết luận đánh giá

Cơ chế **Revoke Token** là một thành phần **cần thiết nhưng chưa đủ** (necessary but not sufficient) trong chiến lược bảo mật Refresh Token:

| Khía cạnh | Đánh giá |
|-----------|----------|
| **Khả năng phản ứng sau sự cố** | ✅ Tốt – Có thể vô hiệu hóa token ngay khi phát hiện sự cố |
| **Khả năng phòng ngừa** | ❌ Kém – Không có khả năng ngăn chặn trước khi sự cố xảy ra |
| **Khả năng xử lý Race Condition** | ❌ Kém – Không hiệu quả khi kẻ tấn công đã đổi token mới trước khi revoke |
| **Chi phí hiệu năng** | ⚠️ Trung bình – Cần tối ưu bằng cache để tránh bottleneck |
| **Độ phức tạp triển khai** | ✅ Thấp – Đơn giản để implement |

**Khuyến nghị:** Revoke Token nên được duy trì như **lớp bảo vệ cuối cùng** (last line of defense), nhưng bắt buộc phải kết hợp với các chiến lược phòng ngừa chủ động khác.

---

## 2.3. Chiến lược bảo vệ tổng thể – Mô hình Defense-in-Depth

Áp dụng nguyên tắc **Phòng thủ chiều sâu** (Defense-in-Depth) – triển khai nhiều lớp bảo mật để đảm bảo ngay cả khi một lớp bị phá vỡ, các lớp khác vẫn bảo vệ hệ thống.

```
┌──────────────────────────────────────────────────────────────────┐
│                    LỚP 1: LƯU TRỮ AN TOÀN                      │
│         HTTP-Only + Secure + SameSite Cookies                    │
│         → Ngăn chặn XSS và CSRF đánh cắp token                 │
├──────────────────────────────────────────────────────────────────┤
│                    LỚP 2: TRUYỀN TẢI AN TOÀN                    │
│         HTTPS + HSTS + Certificate Pinning                       │
│         → Ngăn chặn MITM và SSL Stripping                       │
├──────────────────────────────────────────────────────────────────┤
│                    LỚP 3: TOKEN ROTATION                         │
│         Rotating Refresh Token + Token Family                    │
│         → Phát hiện tự động khi token bị tái sử dụng           │
├──────────────────────────────────────────────────────────────────┤
│                    LỚP 4: GIÁM SÁT HÀNH VI                      │
│         Anomaly Detection + Device Fingerprinting                │
│         → Phát hiện chủ động hành vi bất thường                 │
├──────────────────────────────────────────────────────────────────┤
│                    LỚP 5: PHẢN ỨNG SỰ CỐ                       │
│         Revoke Token + Forced Re-authentication                  │
│         → Phản ứng nhanh khi phát hiện xâm nhập                │
└──────────────────────────────────────────────────────────────────┘
```

---

## 2.4. Lộ trình triển khai đề xuất

### Giai đoạn 1: Nền tảng bảo mật (Ưu tiên cao – Triển khai ngay)

| STT | Hành động | Mục đích | Độ phức tạp |
|-----|-----------|----------|-------------|
| 1 | Chuyển lưu trữ Refresh Token sang HTTP-Only Secure SameSite Cookie | Chống XSS, CSRF | Thấp |
| 2 | Bật HSTS với `max-age` tối thiểu 1 năm | Chống SSL Stripping | Thấp |
| 3 | Triển khai Rotating Refresh Token với Token Family | Phát hiện token reuse | Trung bình |
| 4 | Giảm TTL của Refresh Token xuống mức hợp lý (ví dụ: 7 ngày thay vì 30 ngày) | Giảm cửa sổ tấn công | Thấp |

### Giai đoạn 2: Giám sát & Phát hiện (Ưu tiên trung bình – Triển khai trong 1-2 tháng)

| STT | Hành động | Mục đích | Độ phức tạp |
|-----|-----------|----------|-------------|
| 5 | Triển khai logging chi tiết cho tất cả hoạt động refresh token | Truy vết sự cố | Trung bình |
| 6 | Xây dựng hệ thống phát hiện bất thường (IP, User-Agent, tần suất) | Phát hiện chủ động | Cao |
| 7 | Triển khai Device Fingerprinting và Token Binding | Ngăn sử dụng token từ thiết bị khác | Trung bình |

### Giai đoạn 3: Nâng cao (Ưu tiên thấp – Triển khai trong 3-6 tháng)

| STT | Hành động | Mục đích | Độ phức tạp |
|-----|-----------|----------|-------------|
| 8 | Certificate Pinning cho ứng dụng mobile | Chống MITM nâng cao | Trung bình |
| 9 | Mutual TLS cho API nội bộ | Bảo vệ giao tiếp service-to-service | Cao |
| 10 | Yêu cầu MFA/OTP cho các giao dịch nhạy cảm | Lớp bảo vệ bổ sung cho giao dịch tài chính | Trung bình |

---

## 2.5. Tổng kết các biện pháp đối phó theo kịch bản tấn công

| Kịch bản tấn công | Biện pháp phòng ngừa chính | Biện pháp phát hiện | Biện pháp phản ứng |
|--------------------|---------------------------|---------------------|---------------------|
| **XSS** | HttpOnly Cookie, Content Security Policy (CSP), Input sanitization | WAF alert, CSP violation report | Revoke token family, buộc đăng nhập lại |
| **MITM** | HTTPS + HSTS + Certificate Pinning | Certificate Transparency monitoring | Revoke tất cả token của phiên bị ảnh hưởng |
| **Lưu trữ không an toàn** | HttpOnly Cookie (không dùng LocalStorage), Token Binding | Device fingerprint mismatch detection | Revoke token, gửi cảnh báo cho người dùng |
| **CSRF** | SameSite Cookie, CSRF Token, Double Submit Cookie | Log CSRF token mismatch | Block request, log IP |
| **Token Reuse (sau khi bị đánh cắp)** | Rotating Refresh Token | Token reuse detection (sử dụng token đã dùng) | Revoke toàn bộ Token Family, gửi cảnh báo bảo mật |

---

## Kết luận

Refresh Token là một thành phần thiết yếu trong kiến trúc xác thực hiện đại, nhưng bản chất "dài hạn" của nó tạo ra bề mặt tấn công lớn, đặc biệt nghiêm trọng trong lĩnh vực tài chính ngân hàng. 

Qua phân tích, chúng tôi nhận thấy:

1. **Không có giải pháp đơn lẻ nào là đủ.** Mỗi biện pháp bảo mật đều có điểm yếu riêng; chỉ có mô hình phòng thủ chiều sâu (Defense-in-Depth) mới đảm bảo an toàn toàn diện.

2. **Revoke Token là cần thiết nhưng chưa đủ.** Cơ chế này hiệu quả khi kết hợp với Rotating Refresh Token và hệ thống phát hiện bất thường, nhưng không thể tự mình giải quyết vấn đề Race Condition.

3. **Lưu trữ an toàn là lớp bảo vệ đầu tiên và quan trọng nhất.** Việc chuyển từ LocalStorage sang HTTP-Only Secure SameSite Cookie loại bỏ hoàn toàn vector tấn công XSS – kịch bản có rủi ro cao nhất.

4. **Giám sát chủ động** là yếu tố quyết định thời gian phản ứng. Hệ thống phát hiện bất thường giúp rút ngắn cửa sổ tấn công từ **ngày/tuần** xuống **phút/giây**.

5. **Cân bằng giữa bảo mật và trải nghiệm người dùng** là nguyên tắc xuyên suốt. Các biện pháp như Token Rotation và Device Fingerprinting hoạt động "trong suốt" (transparent) với người dùng, đảm bảo trải nghiệm mượt mà trong khi vẫn nâng cao bảo mật.

---

## Tài liệu tham khảo

1. **Lesson 01** – Giới thiệu về Authentication & Authorization trong ứng dụng web.
2. **Lesson 03** – Access Token, Refresh Token và cơ chế JWT.
3. **Lesson 04** – Token Revocation và quản lý phiên đăng nhập.
4. **OWASP** – Token Best Practices: https://cheatsheetseries.owasp.org/
5. **RFC 6749** – The OAuth 2.0 Authorization Framework.
6. **RFC 6819** – OAuth 2.0 Threat Model and Security Considerations.
7. **Auth0 Documentation** – Refresh Token Rotation: https://auth0.com/docs/secure/tokens/refresh-tokens/refresh-token-rotation

---

> **Người lập báo cáo:** Chuyên gia Bảo mật – Rikkei Academy  
> **Ngày hoàn thành:** 23/06/2026  
> **Phân loại:** TÀI LIỆU BẢO MẬT – NỘI BỘ
