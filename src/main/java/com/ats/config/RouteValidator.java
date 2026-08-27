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

    /**
     * Public path prefixes that DO NOT require JWT.
     *
     * "/user/rest/" used to be listed here as a stopgap while real auth was being
     * wired up, but that made every ats-user REST endpoint - including organization
     * suspend/activate/deactivate and all candidate/job/interview data - reachable
     * with no token at all, which would let a suspended organization's users (or
     * anyone) bypass organization-status enforcement entirely by calling this
     * route instead of the GraphQL one. Left empty; add specific paths here only
     * for endpoints that must genuinely be public.
     */
    public static final List<String> openApiPrefixes = List.of();

    public Predicate<ServerWebExchange> isSecured = exchange -> {

        String path = exchange.getRequest()
                .getURI()
                .getPath();

        // Exact public endpoints
        boolean isPublicEndpoint = openApiEndpoints.stream()
                .anyMatch(path::equals);

        // Public prefix endpoints
        boolean isPublicPrefix = openApiPrefixes.stream()
                .anyMatch(path::startsWith);

        // Secured only when it is NOT public
        return !isPublicEndpoint && !isPublicPrefix;
    };
}