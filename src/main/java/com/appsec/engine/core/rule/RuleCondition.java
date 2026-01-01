package com.appsec.engine.core.rule;

import lombok.Data;

@Data
public class RuleCondition {
    private String field;    // e.g. "metadata.risk_score", "resource.id" (for Distinct)
    private String operator; // >, >=, ==, CONTAINS
    private String value;    // Threshold or expected value
    private String metric;   // COUNT, DISTINCT_COUNT, VALUE (for stateless)
}
