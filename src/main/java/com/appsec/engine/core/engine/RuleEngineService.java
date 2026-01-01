package com.appsec.engine.core.engine;

import com.appsec.engine.core.alert.SecurityAlert;
import com.appsec.engine.core.alert.SecurityAlertRepository;
import com.appsec.engine.core.event.SecurityEvent;
import com.appsec.engine.core.event.SecurityEventRepository;
import com.appsec.engine.core.rule.DetectionRule;
import com.appsec.engine.core.rule.DetectionRuleRepository;
import com.appsec.engine.core.rule.RuleCondition;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
@Slf4j
public class RuleEngineService {

    private final DetectionRuleRepository ruleRepository;
    private final SecurityEventRepository eventRepository;
    private final SecurityAlertRepository alertRepository;

    @Transactional
    public void evaluate(SecurityEvent event) {
        // 1. Fetch enabled rules for this event type
        List<DetectionRule> rules = ruleRepository.findByEnabledTrueAndEventType(event.getEventType());

        for (DetectionRule rule : rules) {
            try {
                if (matches(rule, event)) {
                    createAlert(rule, event);
                }
            } catch (Exception e) {
                log.error("Error evaluating rule {}: {}", rule.getName(), e.getMessage());
            }
        }
    }

    private boolean matches(DetectionRule rule, SecurityEvent event) {
        if (rule.getWindowSeconds() <= 0) {
            return true; // No stateless rules, always pass
        } else {
            return checkAggregation(rule, event);
        }
    }

    private boolean checkAggregation(DetectionRule rule, SecurityEvent currentEvent) {
        Instant startTime = currentEvent.getTimestamp().minus(rule.getWindowSeconds(), ChronoUnit.SECONDS);

        // MVP: Only support logic: Count > Threshold grouped by IP or Principal
        // We assume conditions[0] holds the threshold info
        if (rule.getConditions() == null || rule.getConditions().isEmpty())
            return false;

        RuleCondition cond = rule.getConditions().get(0);
        String groupBy = rule.getGroupByFields() != null && !rule.getGroupByFields().isEmpty()
                ? rule.getGroupByFields().get(0)
                : null;

        long count = 0;
        if ("sourceIp".equals(groupBy)) {
            count = eventRepository.countByTimestampAfterAndEventTypeAndSourceIp(
                    startTime, currentEvent.getEventType(), currentEvent.getSourceIp());
        } else if ("principalId".equals(groupBy)) {
            count = eventRepository.countByTimestampAfterAndEventTypeAndPrincipalId(
                    startTime, currentEvent.getEventType(), currentEvent.getPrincipalId());
        } else {
            // fallback or global count
            // Using custom count with nulls for flexibility if we implemented a rigid
            // custom query
            count = eventRepository.countEvents(startTime, currentEvent.getEventType(), null, null);
        }

        // Check operator
        double threshold = Double.parseDouble(cond.getValue());
        if (">".equals(cond.getOperator())) {
            return count > threshold;
        } else if (">=".equals(cond.getOperator())) {
            return count >= threshold;
        }

        return false;
    }

    private void createAlert(DetectionRule rule, SecurityEvent event) {
        SecurityAlert alert = SecurityAlert.builder()
                .ruleName(rule.getName())
                .severity(rule.getSeverity())
                .status("NEW")
                .createdAt(Instant.now())
                .context(Map.of(
                        "triggerEventId", event.getId(),
                        "sourceIp", event.getSourceIp() != null ? event.getSourceIp() : "unknown",
                        "principalId", event.getPrincipalId() != null ? event.getPrincipalId() : "unknown"))
                .build();

        alertRepository.save(alert);
        log.info("ALERT GENERATED: Rule='{}' Severity='{}'", rule.getName(), rule.getSeverity());
    }
}
