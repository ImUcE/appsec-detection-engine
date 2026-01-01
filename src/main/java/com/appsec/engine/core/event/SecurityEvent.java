package com.appsec.engine.core.event;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.Map;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "security_events", indexes = {
        @Index(name = "idx_event_timestamp", columnList = "timestamp"),
        @Index(name = "idx_event_type", columnList = "eventType"),
        @Index(name = "idx_principal_id", columnList = "principalId"),
        @Index(name = "idx_source_ip", columnList = "sourceIp")
})
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class SecurityEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private String id;

    @Column(nullable = false)
    private Instant timestamp;

    @Column(nullable = false)
    private String eventType;

    // Flattened Principal
    private String principalId;
    private String principalType;

    // Flattened Source
    private String sourceIp;
    private String userAgent;

    // Flattened Resource (optional)
    private String resourceType;
    private String resourceId;
    private String resourceOwnerId;

    // Action
    private String action;

    // Metadata as JSON
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "json") // H2 supports JSON type (or leave empty for auto)
    private Map<String, Object> metadata;
}
