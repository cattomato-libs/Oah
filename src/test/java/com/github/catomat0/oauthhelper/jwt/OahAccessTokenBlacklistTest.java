package com.github.catomat0.oauthhelper.jwt;

import com.github.catomat0.oauthhelper.autoconfigure.OauthHelperAutoConfiguration;
import com.github.catomat0.oauthhelper.jwt.autoconfigure.JwtAutoConfiguration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class OahAccessTokenBlacklistTest {

    private final OahJwtProperties properties = properties();
    private final OahJwtProvider provider = new OahJwtProvider(properties);
    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    private final Map<String, Duration> stored = new HashMap<>();
    private final OahAccessTokenBlacklist blacklist = new OahAccessTokenBlacklist(redis, provider, properties);

    private static OahJwtProperties properties() {
        OahJwtProperties p = new OahJwtProperties();
        p.setSecretKey("test-only-jwt-secret-0123456789-0123456789");
        return p;
    }

    @SuppressWarnings("unchecked")
    OahAccessTokenBlacklistTest() {
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        doAnswer(i -> stored.put(i.getArgument(0), i.getArgument(2))).when(ops).set(anyString(), anyString(), any(Duration.class));
        when(redis.hasKey(anyString())).thenAnswer(i -> stored.containsKey(i.<String>getArgument(0)));
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void storesOnlyAHashUntilTheTokenExpires() {
        String token = provider.generateAccessToken("42", "USER");
        blacklist.revoke(token);
        assertThat(blacklist.isRevoked(token)).isTrue();
        assertThat(stored).hasSize(1).allSatisfy((key, ttl) -> {
            assertThat(key).matches("BL:[0-9a-f]{64}");
            assertThat(ttl).isBetween(Duration.ofMinutes(29), Duration.ofMinutes(30));
        });
        assertThat(blacklist.isRevoked(provider.generateAccessToken("42", "USER"))).isFalse();
    }

    @Test
    void rewritingTheSignatureEncodingDoesNotBypassRevocation() {
        String token = provider.generateAccessToken("42", "USER");
        blacklist.revoke(token);
        char last = token.charAt(token.length() - 1);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        // HS256 서명의 마지막 글자는 하위 2비트가 쓰이지 않아 다른 글자로도 같은 서명이 된다
        String variant = token.substring(0, token.length() - 1) + alphabet.charAt(alphabet.indexOf(last) + 1);
        assertThat(provider.validateAccess(variant)).isTrue(); // 서명 검증은 통과한다
        assertThat(blacklist.isRevoked(variant)).isTrue();
    }

    @Test
    void ignoresInvalidTokens() {
        blacklist.revoke("garbage");
        blacklist.revoke(null);
        blacklist.revoke(provider.generateRefreshToken("42"));
        assertThat(stored).isEmpty();
    }

    @Test
    void redisFailureDoesNotLetTheRequestThrough() throws Exception {
        when(redis.hasKey(anyString())).thenThrow(new RedisConnectionFailureException("down"));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + provider.generateAccessToken("42", "USER"));
        MockFilterChain chain = new MockFilterChain();

        new OahJwtAuthenticationFilter(provider, blacklist).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull(); // 500 이 아니라 미인증으로 진행
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(JwtAutoConfiguration.class, OauthHelperAutoConfiguration.class))
            .withPropertyValues("jwt.secret-key=test-only-jwt-secret-0123456789-0123456789");

    @Test
    void isOptIn() {
        runner.withBean(StringRedisTemplate.class, () -> redis).run(context -> assertThat(context)
                .hasNotFailed().hasSingleBean(OahJwtAuthenticationFilter.class)
                .doesNotHaveBean(OahAccessTokenBlacklist.class));
    }

    @Test
    void failsFastWithoutRedis() {
        runner.withPropertyValues("jwt.access-token-blacklist.enabled=true").run(context ->
                assertThat(context.getStartupFailure()).rootCause()
                        .isInstanceOfSatisfying(OahJwtException.class, e ->
                                assertThat(e.code()).isEqualTo(OahJwtErrorCode.BLACKLIST_REQUIRES_REDIS)));
    }

    @Test
    void failsFastOnPrefixCollision() {
        runner.withBean(StringRedisTemplate.class, () -> redis)
                .withPropertyValues("jwt.access-token-blacklist.enabled=true", "jwt.access-token-blacklist.redis-key-prefix=RT:")
                .run(context -> assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("RT:"));
    }
}
