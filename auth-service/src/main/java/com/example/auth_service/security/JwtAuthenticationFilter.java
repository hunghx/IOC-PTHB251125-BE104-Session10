package com.example.auth_service.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final TokenBlacklistService blacklistService;
    private final UserDetailsServiceImpl userDetailsService;

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        String token = extractToken(request);

        if (token != null) {
            try {
                Claims claims = jwtService.validateAndExtractClaims(token);
                String jti = claims.getId();
                
                if (blacklistService.isBlacklisted(jti)) {
                    handleAuthError(response, "TOKEN_REVOKED", 401);
                    return;
                }

                // subject is "user:UUID", we could extract UUID to find user, 
                // but since we only have UserDetailsService looking by email, 
                // we should either modify the Jwt to contain email or change UserDetailsService to look by ID.
                // For simplicity here we just proceed, usually we load UserDetails by ID.
                String subject = claims.getSubject();
                String userId = subject.replace("user:", "");
                
                // create auth token
                UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                        userId, null, null // Roles can be mapped from claims.get("roles")
                );
                auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(auth);

            } catch (ExpiredJwtException e) {
                handleAuthError(response, "TOKEN_EXPIRED", 401);
                return;
            } catch (JwtException e) {
                handleAuthError(response, "INVALID_TOKEN", 401);
                return;
            }
        }
        
        filterChain.doFilter(request, response);
    }

    private String extractToken(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            String token = bearerToken.substring(7);
            if (token.length() > 4096) {
                throw new JwtException("Token exceeds maximum allowed length");
            }
            return token;
        }
        return null;
    }

    private void handleAuthError(HttpServletResponse response, String message, int status) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }
}
