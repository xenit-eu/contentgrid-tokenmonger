package com.contentgrid.tokenmonger.jwk.source;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.util.Set;
import java.util.function.Function;
import java.util.function.UnaryOperator;
import lombok.RequiredArgsConstructor;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;


@RequiredArgsConstructor(staticName = "from")
public class JWKSourceWrapperBuilder<C extends SecurityContext> {
    private final JWKSource<C> jwkSource;
    private Function<JWKSource<C>, JWKSource<C>> wrapper = UnaryOperator.identity();

    public JWKSourceWrapperBuilder<C> wrap(UnaryOperator<JWKSource<C>> wrapper) {
        this.wrapper = this.wrapper.andThen(wrapper);
        return this;
    }

    public JWKSourceWrapperBuilder<C> filterExpired() {
        return wrap(ExpiredJWKFilteringJWKSource::new);
    }

    public JWKSourceWrapperBuilder<C> selectOneRandom() {
        return wrap(RandomJWKSelectionJWKSource::new);
    }

    public JWKSourceWrapperBuilder<C> filterByAlgorithms(Set<SignatureAlgorithm> signatureAlgorithms) {
        return wrap(source -> new AlgorithmBasedJWKFilteringJWKSource<>(source, signatureAlgorithms));
    }

    public JWKSource<C> build() {
        return wrapper.apply(jwkSource);
    }
}
