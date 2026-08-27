package com.ats.filter;

import com.ats.config.RouteValidator;
import com.ats.service.OrganizationAccessService;
import com.ats.util.JwtUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
@RequiredArgsConstructor
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private final RouteValidator validator;
    private final JwtUtil jwtUtil;
    private final OrganizationAccessService organizationAccessService;
    private final ObjectMapper objectMapper;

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

        Claims claims;
        try {
            String token = authHeader.substring(7).trim();
            claims = jwtUtil.validateToken(token);
        } catch (Exception ex) {
            // THIS is the line you need right now - it will tell you the real cause
            // (expired token, bad signature, weak key, claim cast error, etc.)
            log.error("JWT validation failed for path {}: {}", path, ex.toString(), ex);
            exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse().setComplete();
        }

        String organizationId = claims.get("organizationId", String.class);

        if (organizationId == null || organizationId.isBlank()) {
            // No organization claim (e.g. a self-registered candidate) - not subject
            // to organization-status gating, forward as before.
            return forward(exchange, chain, claims, null);
        }

        long tokenVersion = extractTokenVersion(claims);

        return organizationAccessService.check(organizationId, tokenVersion)
                .flatMap(decision -> switch (decision) {
                    case ALLOW -> forward(exchange, chain, claims, organizationId);
                    case SUSPENDED -> forbidden(exchange, "Organisation is suspended. Access denied.");
                    case INACTIVE -> forbidden(exchange, "Organisation is deactivated. Access denied.");
                    case TOKEN_VERSION_MISMATCH -> forbidden(exchange,
                            "Your session has been invalidated because your organisation's access changed. Please log in again.");
                    case ORG_NOT_FOUND -> forbidden(exchange, "Organisation not found. Access denied.");
                });
    }

    private Mono<Void> forward(ServerWebExchange exchange, GatewayFilterChain chain, Claims claims, String organizationId) {
        String roles = extractRoles(claims);

        ServerHttpRequest.Builder requestBuilder = exchange.getRequest()
                .mutate()
                .header("X-User-Id", claims.getSubject())
                .header("X-Username", claims.get("username", String.class))
                .header("X-Roles", roles);

        if (organizationId != null) {
            requestBuilder.header("X-Organization-Id", organizationId);
        }

        return chain.filter(exchange.mutate().request(requestBuilder.build()).build());
    }

    private Mono<Void> forbidden(ServerWebExchange exchange, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.FORBIDDEN);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("timestamp", LocalDateTime.now().toString());
        body.put("status", HttpStatus.FORBIDDEN.value());
        body.put("error", HttpStatus.FORBIDDEN.getReasonPhrase());
        body.put("message", message);

        byte[] bytes;
        try {
            bytes = objectMapper.writeValueAsBytes(body);
        } catch (Exception e) {
            bytes = ("{\"status\":403,\"message\":\"" + message + "\"}").getBytes(StandardCharsets.UTF_8);
        }

        DataBuffer buffer = response.bufferFactory().wrap(bytes);
        return response.writeWith(Mono.just(buffer));
    }

    private long extractTokenVersion(Claims claims) {
        Object raw = claims.get("tokenVersion");
        if (raw instanceof Number number) {
            return number.longValue();
        }
        if (raw instanceof String s) {
            try {
                return Long.parseLong(s);
            } catch (NumberFormatException ignored) {
                // fall through
            }
        }
        return 0L;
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
