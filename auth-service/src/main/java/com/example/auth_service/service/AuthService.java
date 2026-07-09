package com.example.auth_service.service;

import com.example.auth_service.dto.AuthResponse;
import com.example.auth_service.dto.LoginRequest;
import com.example.auth_service.dto.RegisterRequest;
import com.example.auth_service.entity.RefreshToken;
import com.example.auth_service.entity.Role;
import com.example.auth_service.entity.User;
import com.example.auth_service.repository.RefreshTokenRepository;
import com.example.auth_service.repository.RoleRepository;
import com.example.auth_service.repository.UserRepository;
import com.example.auth_service.security.JwtService;
import com.example.auth_service.security.TokenBlacklistService;
import com.example.auth_service.security.UserDetailsImpl;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collections;
import java.util.Date;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuthenticationManager authenticationManager;
    private final TokenBlacklistService blacklistService;
    private final RefreshTokenRepository refreshTokenRepository;

    @Transactional
    public void register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email already in use");
        }
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username already in use");
        }

        Role userRole = roleRepository.findByName("USER")
                .orElseGet(() -> roleRepository.save(new Role(null, "USER")));

        User user = User.builder()
                .email(request.getEmail())
                .username(request.getUsername())
                .password(passwordEncoder.encode(request.getPassword()))
                .failedLoginAttempts(0)
                .roles(Collections.singleton(userRole))
                .build();

        userRepository.save(user);
    }

    public ResponseEntity<AuthResponse> login(LoginRequest request) {
        // Authenticate using AuthenticationManager
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword())
        );

        User user = userRepository.findByEmail(request.getEmail())
                .orElseThrow(() -> new RuntimeException("User not found"));

        // Reset failed login attempts on success
        if (user.getFailedLoginAttempts() > 0) {
            user.setFailedLoginAttempts(0);
            userRepository.save(user);
        }

        UserDetailsImpl userDetails = new UserDetailsImpl(user);
        String sessionId = UUID.randomUUID().toString();
        String accessToken = jwtService.generateAccessToken(userDetails, sessionId);

        // Normally we'd generate a refresh token and store in Redis here
        // String refreshToken = generateAndStoreRefreshToken(user, sessionId);
        String refreshToken = jwtService.generateRefreshToken(userDetails, sessionId);
        // lưu lại vào DB
        RefreshToken refresh = new RefreshToken();
        refresh.setToken(refreshToken);
        refresh.setExpiryDate(new Date(System.currentTimeMillis() + 7 * 24 * 60 * 60 * 1000)); // sau 7 ngày
        refresh.setUser(user);
        refresh.setRevoked(false);
        refreshTokenRepository.save(refresh);
        // Trả refresh vào cookie
        ResponseCookie cookie = ResponseCookie.from("refreshToken", refreshToken)
                .maxAge(7 * 24 * 60 * 60) // 7 days
                .httpOnly(true) // chống tấn công XSS
                .secure(false)
                .path("/") // tự động thêm cookie vào request khi match với path này
                .build();

        AuthResponse auth = AuthResponse.builder()
                .accessToken(accessToken)
                .message("Login successful")
                .build();
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, cookie.toString()) // lưu chuỗi
                .body(auth);
    }

    public ResponseEntity<?> refresh(String refreshToken) {
        try {
            Claims claims = jwtService.validateAndExtractClaims(refreshToken);
            
            RefreshToken dbToken = refreshTokenRepository.findByToken(refreshToken)
                    .orElseThrow(() -> new RuntimeException("Refresh token not found"));
                    
            if (dbToken.getExpiryDate().before(new Date())) {
                throw new RuntimeException("Refresh token is expired");
            }
            
            if (dbToken.isRevoked()) {
                throw new RuntimeException("Refresh token is revoked");
            }
            
            User user = dbToken.getUser();
            UserDetailsImpl userDetails = new UserDetailsImpl(user);
            
            if (!userDetails.isAccountNonLocked()) {
                throw new RuntimeException("User account is locked");
            }
            
            if (!userDetails.isEnabled()) {
                throw new RuntimeException("User account is disabled");
            }

            String sessionId = claims.getId();
            String newAccessToken = jwtService.generateAccessToken(userDetails, sessionId);
            
            AuthResponse auth = AuthResponse.builder()
                    .accessToken(newAccessToken)
                    .message("Token refreshed successfully")
                    .build();
            return ResponseEntity.ok(auth);
            
        } catch (Exception e) {
            return ResponseEntity.status(org.springframework.http.HttpStatus.UNAUTHORIZED)
                    .body("{\"message\": \"Invalid or expired refresh token: " + e.getMessage() + "\"}");
        }
    }

    public void logout(String authHeader, String refresh) {
        // thu hồi cả refreshtoken
        RefreshToken refreshToken = refreshTokenRepository.findByToken(refresh)
        .orElseThrow(()-> new RuntimeException("Refresh token not found"));
        // nếu tồn tại thì thu hồi bằng cách set lại revoked = true
        refreshToken.setRevoked(true);
        refreshTokenRepository.save(refreshToken);
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            try {
                Claims claims = jwtService.validateAndExtractClaims(token);
                String jti = claims.getId();
                Date expiration = claims.getExpiration();
                long remainingTime = expiration.getTime() - System.currentTimeMillis();
                if (remainingTime > 0) {
                    blacklistService.blacklistToken(jti, remainingTime);
                }
            } catch (Exception e) {
                // Token already expired or invalid, ignore
            }
        }
    }
}
