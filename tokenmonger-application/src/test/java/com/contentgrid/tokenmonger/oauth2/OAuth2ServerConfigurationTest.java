package com.contentgrid.tokenmonger.oauth2;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.List;
import java.time.temporal.ChronoUnit;
import java.util.Set;
import java.util.stream.Stream;
import lombok.SneakyThrows;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;

class OAuth2ServerConfigurationTest {

    private static final String ISSUER = "https://issuer.example/";

    @SneakyThrows
    private static JWK rsaKey() {
        return new RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE).keyIDFromThumbprint(true).generate();
    }

    @SneakyThrows
    private static JWK ecKey(Curve curve) {
        return new ECKeyGenerator(curve).keyUse(KeyUse.SIGNATURE).keyIDFromThumbprint(true).generate();
    }

    private static OAuth2ServerConfiguration configuration(SignatureAlgorithm signingAlgorithm, List<JWK> keys) {
        return OAuth2ServerConfiguration.builder()
                .issuer(ISSUER)
                .jwsAlgorithms(Set.of(signingAlgorithm))
                .signingAlgorithm(signingAlgorithm)
                .jwkSource(new ImmutableJWKSet<SecurityContext>(new JWKSet(keys)))
                .build();
    }

    private static Jwt encode(OAuth2ServerConfiguration configuration) {
        var now = Instant.now();
        return configuration.getJwtEncoder().encode(JwtEncoderParameters.from(JwtClaimsSet.builder()
                .subject("subject")
                .issuedAt(now)
                .expiresAt(now.plus(5, ChronoUnit.MINUTES))
                .build()));
    }

    @SneakyThrows
    private static void assertVerifies(Jwt jwt, JWK key, SignatureAlgorithm algorithm) {
        var signedJwt = SignedJWT.parse(jwt.getTokenValue());
        assertThat(signedJwt.getHeader().getAlgorithm()).isEqualTo(JWSAlgorithm.parse(algorithm.getName()));
        var verifier = switch (key.getKeyType().getValue()) {
            case "RSA" -> new RSASSAVerifier(key.toRSAKey());
            case "EC" -> new ECDSAVerifier(key.toECKey());
            default -> throw new IllegalArgumentException(key.getKeyType().getValue());
        };
        assertThat(signedJwt.verify(verifier)).isTrue();
        assertThat(signedJwt.getJWTClaimsSet().getSubject()).isEqualTo("subject");
    }

    static Stream<SignatureAlgorithm> rsa_algorithms() {
        return Stream.of(
                SignatureAlgorithm.RS256, SignatureAlgorithm.RS384, SignatureAlgorithm.RS512,
                SignatureAlgorithm.PS256, SignatureAlgorithm.PS384, SignatureAlgorithm.PS512
        );
    }

    static Stream<SignatureAlgorithm> ec_algorithms() {
        return Stream.of(SignatureAlgorithm.ES256, SignatureAlgorithm.ES384, SignatureAlgorithm.ES512);
    }

    @ParameterizedTest
    @MethodSource("rsa_algorithms")
    void signs_with_configured_rsa_algorithm(SignatureAlgorithm algorithm) {
        var key = rsaKey();
        var jwt = encode(configuration(algorithm, List.of(key)));

        assertThat(jwt.getHeaders()).containsEntry("alg", algorithm)
                .containsEntry("kid", key.getKeyID());
        assertThat(jwt.getClaimAsString("iss")).isEqualTo(ISSUER);
        assertVerifies(jwt, key, algorithm);
    }

    @ParameterizedTest
    @MethodSource("ec_algorithms")
    void signs_with_configured_ec_algorithm(SignatureAlgorithm algorithm) {
        var curve = Curve.forJWSAlgorithm(JWSAlgorithm.parse(algorithm.getName())).iterator().next();
        var key = ecKey(curve);
        var jwt = encode(configuration(algorithm, List.of(key)));

        assertThat(jwt.getHeaders()).containsEntry("alg", algorithm)
                .containsEntry("kid", key.getKeyID());
        assertThat(jwt.getClaimAsString("iss")).isEqualTo(ISSUER);
        assertVerifies(jwt, key, algorithm);
    }

    @ParameterizedTest
    @MethodSource("ec_algorithms")
    void selects_only_keys_matching_signing_algorithm(SignatureAlgorithm algorithm) {
        var rsa1 = rsaKey();
        var rsa2 = rsaKey();
        var curve = Curve.forJWSAlgorithm(JWSAlgorithm.parse(algorithm.getName())).iterator().next();
        var ec = ecKey(curve);
        var configuration = configuration(algorithm, List.of(rsa1, ec, rsa2));

        var jwt = encode(configuration);

        assertThat(jwt.getHeaders()).containsEntry("alg", algorithm)
                .containsEntry("kid", ec.getKeyID());
        assertVerifies(jwt, ec, algorithm);
    }

    @ParameterizedTest
    @MethodSource("rsa_algorithms")
    void selects_randomly_among_multiple_matching_keys(SignatureAlgorithm algorithm) {
        var rsa1 = rsaKey();
        var rsa2 = rsaKey();
        var configuration = configuration(algorithm, List.of(rsa1, ecKey(Curve.P_256), rsa2));

        var jwt = encode(configuration);

        assertThat(jwt.getHeaders()).containsEntry("alg", algorithm);
        assertThat(List.of(rsa1, rsa2)).anySatisfy(key -> {
            assertThat(jwt.getHeaders()).containsEntry("kid", key.getKeyID());
            assertVerifies(jwt, key, algorithm);
        });
    }

    @SneakyThrows
    @Test
    void does_not_use_key_pinned_to_other_algorithm() {
        var rsaPinnedToRs256 = new RSAKeyGenerator(2048).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256)
                .keyIDFromThumbprint(true).generate();
        var configuration = configuration(SignatureAlgorithm.PS256, List.of(rsaPinnedToRs256));

        assertThatThrownBy(() -> encode(configuration)).isInstanceOf(JwtEncodingException.class);
    }

    @Test
    void fails_when_no_key_for_signing_algorithm() {
        var configuration = configuration(SignatureAlgorithm.ES256, List.of(rsaKey()));

        assertThatThrownBy(() -> encode(configuration)).isInstanceOf(JwtEncodingException.class);
    }
}
