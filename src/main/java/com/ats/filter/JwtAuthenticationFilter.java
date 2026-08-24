package com.ats.filter;

import com.ats.config.RouteValidator;
import com.ats.util.JwtUtil;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private final RouteValidator validator;
    private final JwtUtil jwtUtil;

    @Override
    public Mono<Void> filter(ServerWebExchange exchange,
                             GatewayFilterChain chain) {

        // Never block CORS preflight - browsers never attach Authorization to OPTIONS
        if (exchange.getRequest().getMethod() == HttpMethod.OPTIONS) {
            return chain.filter(exchange);
        }

        String path = exchange.getRequest().getURI().getPath();

        if (!validator.isSecured.test(exchange)) {
            log.debug("Public path, skipping JWT check: {}", path);
            return chain.filter(exchange);
        }

        String authHeader = exchange.getRequest()
                .getHeaders()
                .getFirst(HttpHeaders.AUTHORIZATION);

        if (authHeader == null || !authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            log.warn("Missing/malformed Authorization header for {}. Header was: {}", path, authHeader);
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        try {

            String token = authHeader.substring(7).trim();

            Claims claims = jwtUtil.validateToken(token);

            String roles = extractRoles(claims);

            ServerHttpRequest request = exchange.getRequest()
                    .mutate()
                    .header("X-User-Id", claims.getSubject())
                    .header("X-Username", claims.get("username", String.class))
                    .header("X-Roles", roles)
                    .build();

            return chain.filter(exchange.mutate().request(request).build());

        } catch (Exception ex) {
            // THIS is the line you need right now - it will tell you the real cause
            // (expired token, bad signature, weak key, claim cast error, etc.)
            log.error("JWT validation failed for path {}: {}", path, ex.toString(), ex);
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }
    }

    // Handles roles being stored either as a String or as a List<String> in the token,
    // instead of throwing a ClassCastException that used to get swallowed as a plain 401.
    // JwtServiceImpl puts a single "role" claim (singular) - reading "roles" here always
    // returned null, so X-Roles was silently empty for every request through the gateway.
    @SuppressWarnings("unchecked")
    private String extractRoles(Claims claims) {
        Object rawRoles = claims.get("role");
        if (rawRoles instanceof String s) {
            return s;
        }
        if (rawRoles instanceof List<?> list) {
            return String.join(",", (List<String>) list);
        }
        return rawRoles == null ? "" : rawRoles.toString();
    }

    @Override
    public int getOrder() {
        return -1;
    }
}