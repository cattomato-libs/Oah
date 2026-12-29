package com.example.login;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.http.client.MockClientHttpRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.util.MultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest(classes = LoginApp.class, properties = {
        "oauth.kakao.client-id=kakao-id", "oauth.kakao.client-secret=kakao-secret",
        "oauth.kakao.redirect-uri=https://app.example.com/api/auth/oauth2/kakao/callback",
        "oauth.google.client-id=google-id", "oauth.google.client-secret=google-secret",
        "oauth.google.redirect-uri=https://app.example.com/api/auth/oauth2/google/callback",
        "jwt.secret-key=test-only-jwt-secret-0123456789-0123456789",
        "jwt.access-token-blacklist.enabled=true",
        "signup-token.secret-key=test-only-signup-secret-0123456789-012345"
})
@AutoConfigureMockMvc
class SocialLoginFlowTest {

    @Autowired MockMvc mvc;
    @Autowired MockRestServiceServer provider;

    private final String providerId = String.valueOf(UUID.randomUUID().getMostSignificantBits() >>> 1);

    @AfterEach
    void reset() {
        provider.reset();
    }

    private record Started(String state, String challenge, Cookie cookie) {}

    private MockHttpServletResponse call(org.springframework.test.web.servlet.RequestBuilder request) throws Exception {
        return mvc.perform(request).andReturn().getResponse();
    }

    private Started start(String name) throws Exception {
        MockHttpServletResponse res = call(get("/api/auth/oauth2/{p}/authorize", name));
        assertThat(res.getStatus()).isEqualTo(302);
        MultiValueMap<String, String> q = UriComponentsBuilder.fromUriString(res.getRedirectedUrl()).build().getQueryParams();
        assertThat(res.getRedirectedUrl()).startsWith(name.equals("kakao")
                ? "https://kauth.kakao.com/oauth/authorize?" : "https://accounts.google.com/o/oauth2/v2/auth?");
        assertThat(q.getFirst("client_id")).isEqualTo(name + "-id");
        assertThat(q.getFirst("code_challenge_method")).isEqualTo("S256");
        Cookie cookie = res.getCookie("oauth_state");
        assertThat(cookie.isHttpOnly()).isTrue();
        assertThat(cookie.getSecure()).isTrue();
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
        return new Started(q.getFirst("state"), q.getFirst("code_challenge"), cookie);
    }

    /** provider 는 받은 code_verifier 가 authorize 때의 code_challenge 와 맞을 때만 토큰을 준다. */
    private void providerAccepts(String name, String challenge) {
        boolean kakao = name.equals("kakao");
        provider.expect(requestTo(kakao ? "https://kauth.kakao.com/oauth/token" : "https://oauth2.googleapis.com/token"))
                .andExpect(method(HttpMethod.POST))
                .andExpect(request -> {
                    String body = ((MockClientHttpRequest) request).getBodyAsString();
                    MultiValueMap<String, String> form = UriComponentsBuilder.fromUriString("?" + body).build().getQueryParams();
                    assertThat(form.getFirst("grant_type")).isEqualTo("authorization_code");
                    assertThat(form.getFirst("code")).isEqualTo("the-code");
                    assertThat(form.getFirst("client_secret")).isEqualTo(name + "-secret");
                    assertThat(URLDecoder.decode(form.getFirst("redirect_uri"), StandardCharsets.UTF_8))
                            .isEqualTo("https://app.example.com/api/auth/oauth2/" + name + "/callback");
                    assertThat(s256(form.getFirst("code_verifier"))).isEqualTo(challenge);
                })
                .andRespond(withSuccess("{\"access_token\":\"provider-token\",\"token_type\":\"bearer\"}", MediaType.APPLICATION_JSON));
        provider.expect(requestTo(kakao ? "https://kapi.kakao.com/v2/user/me" : "https://www.googleapis.com/oauth2/v3/userinfo"))
                .andExpect(header(HttpHeaders.AUTHORIZATION, "Bearer provider-token"))
                .andRespond(withSuccess(kakao
                        ? "{\"id\":" + providerId + ",\"kakao_account\":{\"email\":\"a@example.com\",\"is_email_valid\":true,"
                                + "\"is_email_verified\":true,\"profile\":{\"nickname\":\"neo\"}}}"
                        : "{\"sub\":\"" + providerId + "\",\"email\":\"a@example.com\",\"email_verified\":true,\"name\":\"neo\"}",
                        MediaType.APPLICATION_JSON));
    }

    private static String s256(String verifier) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(
                    MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private MockHttpServletResponse callback(String name, Started s, Cookie... cookies) throws Exception {
        var request = get("/api/auth/oauth2/{p}/callback", name).param("code", "the-code").param("state", s.state());
        return call(cookies.length == 0 ? request : request.cookie(cookies));
    }

    /** 로그인 → 가입 완료까지 진행하고 가입 응답을 돌려준다. */
    private MockHttpServletResponse register(String name) throws Exception {
        Started s = start(name);
        providerAccepts(name, s.challenge());
        MockHttpServletResponse login = callback(name, s, s.cookie());
        assertThat(login.getStatus()).isEqualTo(200);
        assertThat(login.getContentAsString()).contains("\"registered\":false", "\"emailVerified\":true");
        assertThat(login.getHeader(HttpHeaders.AUTHORIZATION)).isNull();
        assertThat(login.getCookie("oauth_state").getMaxAge()).isZero();
        MockHttpServletResponse signup = call(post("/api/auth/signup").cookie(login.getCookie("signup_token")));
        assertThat(signup.getStatus()).isEqualTo(200);
        assertThat(signup.getContentAsString()).isEqualTo("a@example.com/neo");
        // 가입 토큰은 한 번만 쓸 수 있다
        assertThat(call(post("/api/auth/signup").cookie(login.getCookie("signup_token"))).getStatus()).isEqualTo(401);
        provider.verify();
        provider.reset();
        return signup;
    }

    private int me(String authorization) throws Exception {
        return call(get("/api/me").header(HttpHeaders.AUTHORIZATION, authorization)).getStatus();
    }

    @ParameterizedTest
    @ValueSource(strings = {"kakao", "google"})
    void newUserSignsUpThenLogsInAgain(String name) throws Exception {
        MockHttpServletResponse signup = register(name);
        assertThat(me(signup.getHeader(HttpHeaders.AUTHORIZATION))).isEqualTo(200);

        Started s = start(name);
        providerAccepts(name, s.challenge());
        MockHttpServletResponse login = callback(name, s, s.cookie());
        assertThat(login.getContentAsString()).contains("\"registered\":true");
        assertThat(me(login.getHeader(HttpHeaders.AUTHORIZATION))).isEqualTo(200);
        Cookie refresh = login.getCookie("refresh_token");
        assertThat(refresh.isHttpOnly()).isTrue();
        assertThat(refresh.getSecure()).isTrue();
    }

    @Test
    void loginCsrfIsRejected() throws Exception {
        Started attacker = start("kakao");
        Started victim = start("kakao");
        // 공격자가 자기 콜백 URL 을 피해자 브라우저에서 열게 한 경우. provider 호출까지 가지 않는다.
        assertThat(callback("kakao", attacker).getStatus()).isEqualTo(401);
        assertThat(callback("kakao", attacker, victim.cookie()).getStatus()).isEqualTo(401);
    }

    @Test
    void stateIsSingleUseAndBoundToProvider() throws Exception {
        Started s = start("kakao");
        providerAccepts("kakao", s.challenge());
        assertThat(callback("kakao", s, s.cookie()).getStatus()).isEqualTo(200);
        assertThat(callback("kakao", s, s.cookie()).getStatus()).isEqualTo(401);

        Started other = start("kakao");
        assertThat(callback("google", other, other.cookie()).getStatus()).isEqualTo(401);
    }

    @Test
    void refreshRotatesAndRejectsReuse() throws Exception {
        Cookie first = register("kakao").getCookie("refresh_token");
        MockHttpServletResponse rotated = call(post("/api/auth/refresh").cookie(first));
        Cookie second = rotated.getCookie("refresh_token");
        assertThat(rotated.getStatus()).isEqualTo(200);
        assertThat(second.getValue()).isNotEqualTo(first.getValue()); // 같은 초에 발급해도 달라야 한다
        assertThat(me(rotated.getHeader(HttpHeaders.AUTHORIZATION))).isEqualTo(200);

        assertThat(call(post("/api/auth/refresh").cookie(first)).getStatus()).isEqualTo(401);
        // 이미 쓴 토큰이 다시 오면 탈취로 보고 현재 세션도 끊는다
        assertThat(call(post("/api/auth/refresh").cookie(second)).getStatus()).isEqualTo(401);
    }

    @Test
    void logoutRevokesBothTokens() throws Exception {
        MockHttpServletResponse session = register("google");
        String access = session.getHeader(HttpHeaders.AUTHORIZATION);
        assertThat(me(access)).isEqualTo(200);

        assertThat(call(post("/api/auth/logout").header(HttpHeaders.AUTHORIZATION, access)).getStatus()).isEqualTo(200);

        assertThat(me(access)).isEqualTo(401);
        assertThat(call(post("/api/auth/refresh").cookie(session.getCookie("refresh_token"))).getStatus()).isEqualTo(401);
    }

    @Test
    void refreshTokenCannotBeUsedAsAccessToken() throws Exception {
        MockHttpServletResponse session = register("kakao");
        assertThat(me("Bearer " + session.getCookie("refresh_token").getValue())).isEqualTo(401);
        assertThat(call(get("/api/me")).getStatus()).isEqualTo(401);
    }
}
