package com.contentgrid.tokenmonger;

import com.contentgrid.tokenmonger.validation.IssuerOrJwkSetUriNotEmpty;
import com.nimbusds.jose.JWSAlgorithm;
import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.Set;
import lombok.Data;
import lombok.EqualsAndHashCode;
import org.hibernate.validator.constraints.URL;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.validation.annotation.Validated;

@ConfigurationProperties("contentgrid.tokenmonger")
@Data
@Validated
public class TokenmongerProperties {

    @Data
    public abstract static class IssuerProperties {
        Set<JWSAlgorithm> jwsAlgorithms = Set.of(JWSAlgorithm.RS256);
        public abstract String getIssuer();
    }

    @EqualsAndHashCode(callSuper = true)
    @Data
    public static class TokenEncoderProperties extends IssuerProperties {
        @NotEmpty
        @URL(regexp = "^[^?#]+$")
        private String issuer;
        @NotEmpty
        private String activeSigningKeys;
        private String retiredSigningKeys;

        /**
         * Algorithm used to sign issued tokens. Must be an asymmetric algorithm that is also listed in
         * {@link #getJwsAlgorithms()}. Defaults to RS256 for compatibility with existing deployments.
         */
        @NotNull
        private JWSAlgorithm signingAlgorithm = JWSAlgorithm.RS256;

        @AssertTrue(message = "signing-algorithm must be an asymmetric (RSA or EC) JWS algorithm")
        public boolean isSigningAlgorithmSupported() {
            return signingAlgorithm == null || SignatureAlgorithm.from(signingAlgorithm.getName()) != null;
        }

        @AssertTrue(message = "signing-algorithm must be one of the configured jws-algorithms")
        public boolean isSigningAlgorithmAllowed() {
            return signingAlgorithm == null || getJwsAlgorithms().contains(signingAlgorithm);
        }

    }

    @Data
    @EqualsAndHashCode(callSuper = true)
    @IssuerOrJwkSetUriNotEmpty
    public static class TokenDecoderProperties extends IssuerProperties {
        @URL(regexp = "^[^?#]+$")
        private String issuer;

        @URL
        private String jwkSetUri;

        private List<String> audience;

    }

    @Valid
    @NotNull
    private TokenDecoderProperties userApplicationAccess;
    @Valid
    @NotNull
    private TokenDecoderProperties extensionIdentity;

    @Valid
    @NotNull
    private TokenmongerProperties.TokenEncoderProperties extensionApplicationAccess;
    @Valid
    @NotNull
    private TokenmongerProperties.TokenEncoderProperties userExtensionAccess;
    @Valid
    @NotNull
    private TokenmongerProperties.TokenEncoderProperties extensionDelegatedApplicationAccess;


}
