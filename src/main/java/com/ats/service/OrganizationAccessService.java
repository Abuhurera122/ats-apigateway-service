package com.ats.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * Reads the organization status/tokenVersion cache written by ats-user
 * (OrganizationCacheService) on every suspend/activate/deactivate/create,
 * so the gateway can gate requests without querying MongoDB per request.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OrganizationAccessService {

    private static final String KEY_PREFIX = "org:security:";

    private final ReactiveStringRedisTemplate redisTemplate;

    public enum Decision { ALLOW, ORG_NOT_FOUND, SUSPENDED, INACTIVE, TOKEN_VERSION_MISMATCH }

    /**
     * @param organizationId  from the verified JWT's "organizationId" claim
     * @param tokenTokenVersion from the verified JWT's "tokenVersion" claim
     */
    public Mono<Decision> check(String organizationId, long tokenTokenVersion) {
        // Mono.defer wraps the whole lookup, including any synchronous exception the
        // Redis client might throw while building the call (not just an async error
        // signal), so onErrorResume below is guaranteed to see it either way.
        return Mono.defer(() -> redisTemplate.<String, String>opsForHash()
                        .entries(KEY_PREFIX + organizationId)
                        .collectMap(Map.Entry::getKey, Map.Entry::getValue)
                        .map(fields -> evaluate(fields, tokenTokenVersion)))
                // Redis unreachable: fail-open rather than blocking every request across
                // every organization because of a cache-only outage. A genuinely missing
                // key (org never cached / doesn't exist) still fails closed via evaluate().
                .onErrorResume(ex -> {
                    log.error("Organization security cache lookup failed for org {}: {}", organizationId, ex.getMessage(), ex);
                    return Mono.just(Decision.ALLOW);
                });
    }

    private Decision evaluate(Map<String, String> fields, long tokenTokenVersion) {
        if (fields == null || fields.isEmpty()) {
            return Decision.ORG_NOT_FOUND;
        }

        String status = fields.get("status");
        if ("SUSPENDED".equals(status)) {
            return Decision.SUSPENDED;
        }
        if ("INACTIVE".equals(status)) {
            return Decision.INACTIVE;
        }

        long cachedTokenVersion = parseLong(fields.get("tokenVersion"));
        if (cachedTokenVersion != tokenTokenVersion) {
            return Decision.TOKEN_VERSION_MISMATCH;
        }

        return Decision.ALLOW;
    }

    private long parseLong(String value) {
        try {
            return value != null ? Long.parseLong(value) : 0L;
        } catch (NumberFormatException e) {
            return 0L;
        }
    }
}
