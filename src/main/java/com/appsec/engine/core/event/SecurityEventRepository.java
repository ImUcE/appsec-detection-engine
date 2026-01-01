package com.appsec.engine.core.event;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, String> {

    @Query(value = "SELECT COUNT(*) FROM security_events e WHERE e.timestamp >= :startTime AND e.event_type = :eventType AND (:principalId IS NULL OR e.principal_id = :principalId) AND (:sourceIp IS NULL OR e.source_ip = :sourceIp)", nativeQuery = true)
    long countEvents(@Param("startTime") Instant startTime,
                     @Param("eventType") String eventType,
                     @Param("principalId") String principalId,
                     @Param("sourceIp") String sourceIp);

    // Dynamic query implementation might be better for complex GroupBy, 
    // but for now we can rely on specific queries or CriteriaBuilder in Service if needed.
    // For MVP, user asked for: groupBy (ip, principal.id, service)
    // We can add specific count methods.

    long countByTimestampAfterAndEventTypeAndSourceIp(Instant timestamp, String eventType, String sourceIp);
    long countByTimestampAfterAndEventTypeAndPrincipalId(Instant timestamp, String eventType, String principalId);
}
