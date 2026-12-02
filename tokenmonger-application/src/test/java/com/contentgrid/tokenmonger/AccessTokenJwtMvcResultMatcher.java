package com.contentgrid.tokenmonger;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.function.Function;
import lombok.RequiredArgsConstructor;
import org.assertj.core.api.ThrowingConsumer;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultMatcher;
import tools.jackson.databind.json.JsonMapper;

@RequiredArgsConstructor
public class AccessTokenJwtMvcResultMatcher implements ResultMatcher, Function<MvcResult, Jwt> {
    private final JwtDecoder jwtDecoder;
    private final ThrowingConsumer<? super Jwt> jwtMatcher;

    @Override
    public void match(MvcResult result) {
        apply(result);
    }

    @Override
    public Jwt apply(MvcResult result) {
        var tokenResponse = JsonMapper.shared().readTree(result.getResponse().getContentAsByteArray());

        assertThat(tokenResponse.get("access_token"))
                .as("returned access token")
                .isNotNull();

        var jwt = jwtDecoder.decode(tokenResponse.get("access_token").asString());
        assertThat(jwt).satisfies(jwtMatcher);

        return jwt;
    }
}
