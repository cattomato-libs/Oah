package com.github.catomat0.oauthhelper.jwt;

import org.springframework.data.redis.core.RedisTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;

/**
 * 로그아웃한 access token 을 만료 시각까지 거부한다. {@code jwt.access-token-blacklist.enabled=true} 일 때 등록.
 * <p>로그아웃 시 {@link #revoke(String)} 를 호출하면 {@link OahJwtAuthenticationFilter} 가 이후 요청을 막는다.
 */
public class OahAccessTokenBlacklist {

    private final RedisTemplate<String, String> redisTemplate;
    private final OahJwtProvider jwtProvider;
    private final OahJwtProperties properties;

    public OahAccessTokenBlacklist(RedisTemplate<String, String> redisTemplate,
                                   OahJwtProvider jwtProvider,
                                   OahJwtProperties properties) {
        this.redisTemplate = redisTemplate;
        this.jwtProvider = jwtProvider;
        this.properties = properties;
    }

    /** 이미 만료됐거나 유효하지 않은 토큰은 어차피 거부되므로 저장하지 않는다. */
    public void revoke(String accessToken) {
        if (!jwtProvider.validateAccess(accessToken)) return;
        Duration remaining = jwtProvider.remainingAccessLifetime(accessToken);
        if (remaining.toMillis() <= 0) return;
        redisTemplate.opsForValue().set(key(accessToken), "1", remaining);
    }

    public boolean isRevoked(String accessToken) {
        return Boolean.TRUE.equals(redisTemplate.hasKey(key(accessToken)));
    }

    /**
     * 서명을 뺀 {@code header.payload} 만 해시한다. 서명의 마지막 글자는 다른 글자로 바꿔도 같은 값으로
     * 디코딩될 수 있어, 토큰 전체를 키로 쓰면 폐기한 토큰을 살짝 바꿔 우회할 수 있다.
     */
    private String key(String token) {
        String signedPart = token.substring(0, Math.max(token.lastIndexOf('.'), 0));
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(signedPart.getBytes(StandardCharsets.UTF_8));
            return properties.getAccessTokenBlacklist().getRedisKeyPrefix() + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available (JDK is broken)", e);
        }
    }
}
