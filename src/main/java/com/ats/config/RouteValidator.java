package com.ats.config;

import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import java.util.List;
import java.util.function.Predicate;

@Component
public class RouteValidator {

    /**
     * Public endpoints that DO NOT require JWT.
     */
    public static final List<String> openApiEndpoints = List.of(
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/refresh-token",
            "/auth/graphql"
    );

    public Predicate<ServerWebExchange> isSecured = exchange -> {

        String path = exchange.getRequest().getURI().getPath();

        return openApiEndpoints.stream()
                .noneMatch(path::equals);
    };
}