package com.contentgrid.tokenmonger.oauth2.jwt;

import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtEncodingException;

/**
 * Applies a default JWS header (and thus signing algorithm) when the caller does not provide one.
 */
@RequiredArgsConstructor
public class DefaultJwsHeaderJwtEncoder implements JwtEncoder {

    @NonNull
    private final JwsHeader defaultJwsHeader;

    @NonNull
    private final JwtEncoder delegate;

    @Override
    public Jwt encode(JwtEncoderParameters parameters) throws JwtEncodingException {
        if (parameters.getJwsHeader() != null) {
            return delegate.encode(parameters);
        }
        return delegate.encode(JwtEncoderParameters.from(defaultJwsHeader, parameters.getClaims()));
    }
}
