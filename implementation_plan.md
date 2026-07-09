# Implementation Plan: Authentication Microservice

Mục tiêu là triển khai hệ thống xác thực microservice bao gồm `auth-service`, `api-gateway`, cùng với Redis và PostgreSQL thông qua Docker Compose, dựa trên tài liệu thiết kế bảo mật đã thống nhất (Spring Boot 3.5.14, JDK 17, Gradle, YAML, Docker).

## User Review Required

> [!IMPORTANT]  
> Xin vui lòng kiểm tra và xác nhận kế hoạch dưới đây. Việc triển khai sẽ mất thời gian khá lâu vì cần tạo nhiều cấu trúc file, code backend và cấu hình Docker.

## Open Questions

> [!WARNING]  
> 1. Spring Boot 3.5.14 hiện chưa được phát hành chính thức (Spring Boot hiện tại đang ở branch 3.3.x/3.4.x). Bạn có muốn sử dụng phiên bản ổn định mới nhất hiện tại (ví dụ 3.4.x) và đổi property thành 3.5.14 trong Gradle, hay vẫn ép buộc sử dụng 3.5.14 (có thể gây lỗi tải thư viện)? Để an toàn, tôi sẽ setup version là `3.4.0` (mới nhất hiện tại) hoặc `3.3.5`, bạn có đồng ý không?
> 2. `api-gateway` có cần build image chung vào `docker-compose.yml` luôn không, hay chỉ cần triển khai `auth-service`, Redis, và Postgres như trong file thiết kế? (Tôi đề xuất thêm `api-gateway` vào `docker-compose.yml` để hệ thống chạy trọn vẹn).

## Proposed Changes

### 1. Cấu trúc thư mục (Root: `d:\Agents\authentication`)

Sẽ tạo cấu trúc cho 2 service riêng biệt:
- `/auth-service`: Backend xử lý xác thực (Spring Boot).
- `/api-gateway`: Spring Cloud Gateway.
- `/docker-compose.yml`: Cấu hình Docker để chạy các dịch vụ, database và cache.

---

### 2. Khởi tạo `docker-compose.yml`

#### [NEW] `docker-compose.yml`
Thiết lập các container:
- `postgres:15-alpine`
- `redis:7-alpine`
- `auth-service` (Build từ Dockerfile)
- `api-gateway` (Build từ Dockerfile)

---

### 3. Auth Service (`/auth-service`)

Khởi tạo project Spring Boot với Gradle.

#### [NEW] `auth-service/build.gradle` & `auth-service/settings.gradle`
Cấu hình Spring Boot, dependencies: Spring Web, Spring Security, Spring Data JPA, PostgreSQL Driver, Spring Data Redis, JJWT (dành cho JWT RS256).

#### [NEW] Cấu hình YAML (`auth-service/src/main/resources/application.yml`)
Cấu hình kết nối DB, Redis, và port `8081`.

#### [NEW] Cấu trúc Code Java
- **Entity & Repository:** `User`, `Role`, `UserRepository`.
- **Security Config:** `SecurityConfig`, `JwtAuthenticationFilter`, `RateLimitingFilter`.
- **JWT Provider:** `JwtService` (quản lý RSA Key Pair và tạo/kiểm tra token).
- **Controllers:** `AuthController` (/auth/login, /auth/register, /auth/refresh, /auth/logout).
- **Services:** `AuthService`, `TokenBlacklistService`.

#### [NEW] `auth-service/Dockerfile`
Tạo multi-stage build cho Auth Service theo thiết kế.

---

### 4. API Gateway (`/api-gateway`)

Khởi tạo project Spring Cloud Gateway.

#### [NEW] `api-gateway/build.gradle`
Dependencies: Spring Cloud Gateway, Spring Boot Actuator, Spring Data Redis Reactive (cho Rate Limiting).

#### [NEW] Cấu hình YAML (`api-gateway/src/main/resources/application.yml`)
Cấu hình routes điều hướng đến `auth-service`, thiết lập Rate Limiter và cấu hình JWT validation pre-filter.

#### [NEW] Cấu trúc Code Java
- **Gateway Filters:** `JwtAuthFilter` (kiểm tra Authorization header trước khi đi vào nội bộ).

#### [NEW] `api-gateway/Dockerfile`
Tạo image chạy Gateway.

---

## Verification Plan

### Automated Tests
Sử dụng `gradle build` để đảm bảo code Java không có lỗi cú pháp và tải đủ các thư viện.

### Manual Verification
1. Chạy `docker-compose build` và `docker-compose up -d`.
2. Gửi request POST tới `http://localhost:8080/auth/register` (qua API Gateway) để tạo tài khoản mới.
3. Gửi request POST tới `http://localhost:8080/auth/login` để nhận Access Token và Refresh Token.
4. Gửi request truy cập các API yêu cầu quyền.
5. Kiểm tra tính năng làm mới Token và đăng xuất.
