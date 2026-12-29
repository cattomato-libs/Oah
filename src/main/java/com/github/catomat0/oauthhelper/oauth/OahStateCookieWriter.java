package com.github.catomat0.oauthhelper.oauth;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;

/**
 * OAuth state 를 로그인을 시작한 브라우저에 묶는다 (로그인 CSRF 방어).
 * <p>Redis 의 state 만으로는 "우리 서버가 발급했다" 까지만 알 수 있다. 공격자가 자기 계정으로 받은 콜백 URL 을
 * 피해자에게 열게 하면 피해자가 공격자 계정으로 로그인되므로, 같은 브라우저인지 쿠키로 확인해야 한다.
 */
public class OahStateCookieWriter {

    private final OahProperties properties;

    public OahStateCookieWriter(OahProperties properties) {
        this.properties = properties;
    }

    /** authorize 단계에서 호출. */
    public void write(HttpServletResponse response, OahAuthorizeParams params) {
        addCookie(response, params.state(), Duration.ofSeconds(properties.getStateTtlSeconds()));
    }

    /** 콜백 단계에서 {@link OahStateService#validateAndConsume} 보다 먼저 호출. false 면 요청을 거부한다. */
    public boolean matches(HttpServletRequest request, String state) {
        if (state == null || state.isBlank() || request.getCookies() == null) return false;
        for (Cookie cookie : request.getCookies()) {
            if (properties.getStateCookie().getName().equals(cookie.getName())) {
                return cookie.getValue() != null && MessageDigest.isEqual(
                        cookie.getValue().getBytes(StandardCharsets.UTF_8),
                        state.getBytes(StandardCharsets.UTF_8));
            }
        }
        return false;
    }

    public void clear(HttpServletResponse response) {
        addCookie(response, "", Duration.ZERO);
    }

    private void addCookie(HttpServletResponse response, String value, Duration maxAge) {
        OahProperties.StateCookie c = properties.getStateCookie();
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from(c.getName(), value)
                .httpOnly(true)
                .secure(c.isSecure())
                .sameSite(c.getSameSite())
                .path(c.getPath())
                .maxAge(maxAge);
        if (c.getDomain() != null && !c.getDomain().isBlank()) {
            builder.domain(c.getDomain());
        }
        response.addHeader(HttpHeaders.SET_COOKIE, builder.build().toString());
    }
}
