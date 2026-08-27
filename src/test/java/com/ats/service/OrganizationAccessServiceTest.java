package com.ats.service;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.ReactiveHashOperations;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

import java.util.AbstractMap;
import java.util.Map;

import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class OrganizationAccessServiceTest {

    private static final String ORG_ID = "org-1";

    @Mock
    private ReactiveStringRedisTemplate redisTemplate;

    @Mock
    private ReactiveHashOperations<String, Object, Object> hashOperations;

    @InjectMocks
    private OrganizationAccessService organizationAccessService;

    @SuppressWarnings("unchecked")
    private void stubCacheEntry(Map<String, String> fields) {
        when(redisTemplate.opsForHash()).thenReturn((ReactiveHashOperations) hashOperations);
        Flux<Map.Entry<String, String>> entries = Flux.fromIterable(fields.entrySet())
                .map(e -> new AbstractMap.SimpleEntry<>(e.getKey(), e.getValue()));
        when(hashOperations.entries("org:security:" + ORG_ID)).thenReturn((Flux) entries);
    }

    @Test
    void activeOrg_matchingTokenVersion_allows() {
        stubCacheEntry(Map.of("status", "ACTIVE", "tokenVersion", "5"));

        StepVerifier.create(organizationAccessService.check(ORG_ID, 5L))
                .expectNext(OrganizationAccessService.Decision.ALLOW)
                .verifyComplete();
    }

    @Test
    void activeOrg_staleTokenVersion_isRejected() {
        stubCacheEntry(Map.of("status", "ACTIVE", "tokenVersion", "6"));

        StepVerifier.create(organizationAccessService.check(ORG_ID, 5L))
                .expectNext(OrganizationAccessService.Decision.TOKEN_VERSION_MISMATCH)
                .verifyComplete();
    }

    @Test
    void suspendedOrg_isRejected_regardlessOfTokenVersion() {
        stubCacheEntry(Map.of("status", "SUSPENDED", "tokenVersion", "5"));

        StepVerifier.create(organizationAccessService.check(ORG_ID, 5L))
                .expectNext(OrganizationAccessService.Decision.SUSPENDED)
                .verifyComplete();
    }

    @Test
    void inactiveOrg_isRejected() {
        stubCacheEntry(Map.of("status", "INACTIVE", "tokenVersion", "5"));

        StepVerifier.create(organizationAccessService.check(ORG_ID, 5L))
                .expectNext(OrganizationAccessService.Decision.INACTIVE)
                .verifyComplete();
    }

    @Test
    void missingCacheEntry_isRejected() {
        stubCacheEntry(Map.of());

        StepVerifier.create(organizationAccessService.check(ORG_ID, 5L))
                .expectNext(OrganizationAccessService.Decision.ORG_NOT_FOUND)
                .verifyComplete();
    }

    @Test
    void redisError_failsOpen() {
        when(redisTemplate.opsForHash()).thenThrow(new RuntimeException("connection refused"));

        StepVerifier.create(organizationAccessService.check(ORG_ID, 5L))
                .expectNext(OrganizationAccessService.Decision.ALLOW)
                .verifyComplete();
    }
}
