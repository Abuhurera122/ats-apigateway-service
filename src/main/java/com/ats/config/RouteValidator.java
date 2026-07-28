package com.ats.config;


import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;

import java.util.List;
import java.util.function.Predicate;

@Component
public class RouteValidator {

    public static final List<String> openApiEndpoints = List.of(
            "/api/auth/login",
            "/api/auth/register",
            "/api/auth/refresh-token",
            "/graphql",
            "/graphiql"
    );

    public Predicate<ServerWebExchange> isSecured =
            exchange -> openApiEndpoints.stream()
                    .noneMatch(uri ->
                            exchange.getRequest().getURI().getPath().contains(uri));
}
