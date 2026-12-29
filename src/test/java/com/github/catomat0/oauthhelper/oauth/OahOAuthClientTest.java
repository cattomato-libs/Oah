package com.github.catomat0.oauthhelper.oauth;

import com.github.catomat0.oauthhelper.oauth.dto.OahTokenResponse;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.anything;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class OahOAuthClientTest {

    private final RestClient.Builder builder = RestClient.builder();
    private final MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
    private final OahProperties properties = new OahProperties();

    OahOAuthClientTest() {
        for (OahProperties.Provider p : new OahProperties.Provider[]{properties.getKakao(), properties.getGoogle()}) {
            p.setClientId("id");
            p.setClientSecret("very-secret");
            p.setRedirectUri("https://app.example.com/cb");
        }
        properties.validate();
    }

    private OahUserInfo fetch(OahProvider provider, String json) {
        server.expect(anything()).andRespond(withSuccess(json, MediaType.APPLICATION_JSON));
        return new OahUserInfoClient(builder.build(), properties).fetch(provider, "token");
    }

    @Test
    void kakaoEmailNeedsBothFlagsToCountAsVerified() {
        assertThat(fetch(OahProvider.KAKAO,
                "{\"id\":1,\"kakao_account\":{\"email\":\"a@b.com\",\"is_email_valid\":false,\"is_email_verified\":true}}")
                .emailVerified()).isFalse();
    }

    @Test
    void missingVerificationFlagIsNotTrusted() {
        assertThat(fetch(OahProvider.GOOGLE, "{\"sub\":\"1\",\"email\":\"a@b.com\"}").emailVerified()).isFalse();
    }

    @Test
    void missingEmailIsRejected() {
        assertThatThrownBy(() -> fetch(OahProvider.KAKAO, "{\"id\":1}"))
                .isInstanceOfSatisfying(OahException.class, e -> assertThat(e.code()).isEqualTo(OahErrorCode.EMAIL_MISSING));
    }

    @Test
    void failedExchangeDoesNotLeakRequestSecrets() {
        server.expect(anything()).andRespond(withStatus(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_JSON).body("{\"error\":\"invalid_grant\"}"));
        assertThatThrownBy(() -> new OahTokenClient(builder.build(), properties)
                .exchange(OahProvider.GOOGLE, "auth-code", "the-verifier"))
                .isInstanceOfSatisfying(OahException.class, e -> assertThat(e.code()).isEqualTo(OahErrorCode.TOKEN_EXCHANGE_FAILED))
                .hasMessageContaining("invalid_grant")
                .hasMessageNotContainingAny("very-secret", "auth-code", "the-verifier");
    }

    @Test
    void tokenResponseHidesTokensInToString() {
        assertThat(new OahTokenResponse("aaa-token", "bearer", 10L, "rrr-token", "email").toString())
                .doesNotContain("aaa-token", "rrr-token");
    }

    @Test
    void rejectsStateCookieSettingsThatCannotWork() {
        properties.getStateCookie().setSameSite("Strict");
        assertThatThrownBy(properties::validate).isInstanceOf(OahException.class);
        properties.getStateCookie().setSameSite("None");
        properties.getStateCookie().setSecure(false);
        assertThatThrownBy(properties::validate).isInstanceOf(OahException.class);
    }
}
