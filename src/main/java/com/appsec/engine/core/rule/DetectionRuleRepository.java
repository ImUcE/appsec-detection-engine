package com.appsec.engine.core.rule;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface DetectionRuleRepository extends JpaRepository<DetectionRule, Long> {
    List<DetectionRule> findByEnabledTrueAndEventType(String eventType);
}
