package com.github.catomat0.oauthhelper.oauth;

/**
 * @param emailVerified provider 가 이메일 소유를 확인했다고 응답한 경우에만 true.
 *                      false 인 이메일로 기존 계정을 찾거나 연결하면 계정 탈취로 이어질 수 있다.
 */
public record OahUserInfo(
        String provider,
        String providerId,
        String email,
        String nickname,
        String profileImage,
        boolean emailVerified
) {
    public OahUserInfo(String provider, String providerId, String email, String nickname, String profileImage) {
        this(provider, providerId, email, nickname, profileImage, false);
    }
}
