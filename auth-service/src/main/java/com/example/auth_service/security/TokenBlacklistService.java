package com.example.auth_service.security;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;
import lombok.RequiredArgsConstructor;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
public class TokenBlacklistService {

    private final StringRedisTemplate redisTemplate;

    public void blacklistToken(String jti, long remainingTimeInMillis) {
        String key = "bl:" + jti;
        redisTemplate.opsForValue().set(key, "1", remainingTimeInMillis, TimeUnit.MILLISECONDS);
    }

    public boolean isBlacklisted(String jti) {
        String key = "bl:" + jti;
        return Boolean.TRUE.equals(redisTemplate.hasKey(key));
    }
}
