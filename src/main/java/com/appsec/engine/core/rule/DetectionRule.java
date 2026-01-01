package com.appsec.engine.core.rule;

import jakarta.persistence.*;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "detection_rules")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class DetectionRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String name;

    @Column(columnDefinition = "TEXT")
    private String description;

    private boolean enabled;

    @Enumerated(EnumType.STRING)
    private Severity severity;

    // Filters
    private String eventType; // apply to specific event type

    // Aggregation Logic
    private int windowSeconds; // 0 = stateless

    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "json")
    private List<String> groupByFields; // e.g. ["sourceIp", "principalId"]

    // Conditions
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "json")
    private List<RuleCondition> conditions;

    public enum Severity {
        LOW, MEDIUM, HIGH, CRITICAL
    }
}
