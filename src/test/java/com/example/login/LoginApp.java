package com.example.login;

import com.github.catomat0.oauthhelper.jwt.OahAccessTokenBlacklist;
import com.github.catomat0.oauthhelper.jwt.OahJwt;
import com.github.catomat0.oauthhelper.jwt.OahJwtAuthenticationFilter;
import com.github.catomat0.oauthhelper.oauth.OahAuthorizeParams;
import com.github.catomat0.oauthhelper.oauth.OahOAuth;
import com.github.catomat0.oauthhelper.oauth.OahUserInfo;
import com.github.catomat0.oauthhelper.signuptoken.OahSignup;
import com.github.catomat0.oauthhelper.signuptoken.OahSignupTokenPayload;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;

/** README 의 예시 컨트롤러와 SecurityConfig 를 그대로 쓰는 소비자 앱. */
@SpringBootApplication
class LoginApp {

    /** 카카오/구글 서버 역할. */
    @Bean
    RestClient.Builder providerClientBuilder() {
        return RestClient.builder();
    }

    @Bean
    MockRestServiceServer providerServer(RestClient.Builder providerClientBuilder) {
        return MockRestServiceServer.bindTo(providerClientBuilder).build();
    }

    @Bean("oauthRestClient")
    RestClient oauthRestClient(RestClient.Builder providerClientBuilder, MockRestServiceServer providerServer) {
        return providerClientBuilder.build();
    }

    /** 기본은 메모리 저장소. SPRING_PROFILES_ACTIVE=real-redis 면 실제 Redis 로 같은 테스트를 돌린다. */
    @Bean
    @Profile("!real-redis")
    @SuppressWarnings("unchecked")
    StringRedisTemplate stringRedisTemplate() {
        Map<String, String> store = new ConcurrentHashMap<>();
        ValueOperations<String, String> ops = Mockito.mock(ValueOperations.class);
        Mockito.doAnswer(i -> store.put(i.getArgument(0), i.getArgument(1)))
                .when(ops).set(anyString(), anyString(), anyLong(), any());
        Mockito.doAnswer(i -> store.put(i.getArgument(0), i.getArgument(1)))
                .when(ops).set(anyString(), anyString(), any(Duration.class));
        Mockito.when(ops.get(any())).thenAnswer(i -> store.get(i.<String>getArgument(0)));
        Mockito.when(ops.getAndDelete(any())).thenAnswer(i -> store.remove(i.<String>getArgument(0)));
        StringRedisTemplate template = Mockito.mock(StringRedisTemplate.class);
        Mockito.when(template.opsForValue()).thenReturn(ops);
        Mockito.when(template.delete(anyString())).thenAnswer(i -> store.remove(i.<String>getArgument(0)) != null);
        Mockito.when(template.hasKey(anyString())).thenAnswer(i -> store.containsKey(i.<String>getArgument(0)));
        return template;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, OahJwtAuthenticationFilter jwtFilter) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/api/auth/**").permitAll()
                        .anyRequest().authenticated())
                .exceptionHandling(e -> e.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
                .build();
    }

    @RestController
    static class MeController {
        @GetMapping("/api/me")
        String me(@AuthenticationPrincipal String userId) {
            return userId;
        }
    }

    @RestController
    @RequestMapping("/api/auth")
    static class AuthController {

        private final OahOAuth oauth;
        private final OahJwt jwt;
        private final OahSignup signup;
        private final OahAccessTokenBlacklist blacklist;
        /** provider:providerId → userId */
        private final Map<String, String> users = new ConcurrentHashMap<>();

        AuthController(OahOAuth oauth, OahJwt jwt, OahSignup signup, OahAccessTokenBlacklist blacklist) {
            this.oauth = oauth;
            this.jwt = jwt;
            this.signup = signup;
            this.blacklist = blacklist;
        }

        @GetMapping("/oauth2/{provider}/authorize")
        void authorize(@PathVariable String provider, HttpServletResponse response) throws IOException {
            OahAuthorizeParams params = oauth.state().issue(provider);
            oauth.stateCookie().write(response, params);
            response.sendRedirect(oauth.authorize().build(provider, params));
        }

        @GetMapping("/oauth2/{provider}/callback")
        Map<String, Object> callback(@PathVariable String provider, @RequestParam String code,
                                     @RequestParam String state,
                                     HttpServletRequest request, HttpServletResponse response) {
            boolean sameBrowser = oauth.stateCookie().matches(request, state);
            String verifier = sameBrowser ? oauth.state().validateAndConsume(state, provider) : null;
            if (verifier == null) throw unauthorized();
            oauth.stateCookie().clear(response);

            OahUserInfo info = oauth.login().fetchUserInfo(provider, code, verifier);
            String userId = users.get(info.provider() + ":" + info.providerId());
            if (userId != null) {
                issueJwt(userId, response);
                return Map.of("registered", true);
            }
            String token = signup.provider().builder(info.provider(), info.providerId(), info.email())
                    .claim("nickname", info.nickname()).build();
            signup.service().save(info.provider(), info.providerId(), token);
            signup.cookie().write(response, token);
            return Map.of("registered", false, "emailVerified", info.emailVerified());
        }

        @PostMapping("/signup")
        String signup(HttpServletRequest request, HttpServletResponse response) {
            String token = signup.cookie().read(request);
            if (!signup.provider().validate(token)) throw unauthorized();
            OahSignupTokenPayload p = signup.provider().parse(token);
            if (!signup.service().validateAndConsume(p.provider(), p.providerId(), token)) throw unauthorized();
            String userId = String.valueOf(users.size() + 1);
            users.put(p.provider() + ":" + p.providerId(), userId);
            signup.cookie().clear(response);
            issueJwt(userId, response);
            return p.email() + "/" + p.extra("nickname");
        }

        @PostMapping("/refresh")
        void refresh(HttpServletRequest request, HttpServletResponse response) {
            String old = jwt.cookie().read(request);
            if (!jwt.provider().validateRefresh(old)) throw unauthorized();
            String userId = jwt.provider().parseRefresh(old).userId();
            if (!jwt.refresh().validateAndConsume(userId, old)) throw unauthorized();
            issueJwt(userId, response);
        }

        @PostMapping("/logout")
        void logout(@RequestHeader(HttpHeaders.AUTHORIZATION) String authorization, HttpServletResponse response) {
            String access = authorization.substring("Bearer ".length());
            if (!jwt.provider().validateAccess(access)) throw unauthorized();
            jwt.refresh().delete(jwt.provider().parseAccess(access).userId());
            blacklist.revoke(access);
            jwt.cookie().clear(response);
        }

        private void issueJwt(String userId, HttpServletResponse response) {
            String refresh = jwt.provider().generateRefreshToken(userId);
            jwt.refresh().save(userId, refresh);
            jwt.cookie().write(response, refresh);
            response.setHeader(HttpHeaders.AUTHORIZATION,
                    "Bearer " + jwt.provider().generateAccessToken(userId, "USER"));
        }

        private static ResponseStatusException unauthorized() {
            return new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
    }
}
