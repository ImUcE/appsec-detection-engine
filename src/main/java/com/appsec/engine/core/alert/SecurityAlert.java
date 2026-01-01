package com.appsec.engine.core.alert;

import com.appsec.engine.core.rule.DetectionRule.Severity;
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
@Table(name = "security_alerts")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class SecurityAlert {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private String id;

    @Column(nullable = false)
    private String ruleName;

    @Enumerated(EnumType.STRING)
    private Severity severity;

    private String status; // NEW, ACKNOWLEDGED, RESOLVED

    @Column(nullable = false)
    private Instant createdAt;

    // Snapshot of the data that triggered the alert
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "json")
    private Map<String, Object> context;
}
