package com.contentgrid.tokenmonger.oauth2.web;

import com.contentgrid.tokenmonger.oauth2.grants.GrantRequest;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.convert.support.GenericConversionService;
import org.springframework.http.converter.HttpMessageConverters.ServerBuilder;
import org.springframework.stereotype.Component;
import org.springframework.util.MultiValueMap;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@RequiredArgsConstructor
@Component
public class OAuth2WebMvcConfigurer implements WebMvcConfigurer {
    private final List<Converter<MultiValueMap<String, String>, ? extends GrantRequest>> converters;

    @Override
    public void configureMessageConverters(ServerBuilder builder) {
        var conversionService = new GenericConversionService();
        converters.forEach(conversionService::addConverter);
        builder.configureMessageConvertersList(httpMessageConverters -> {
            httpMessageConverters.addFirst(new GrantRequestHttpMessageConverter(conversionService));
            httpMessageConverters.addFirst(new GrantResponseHttpMessageConverter());
        });
    }
}
