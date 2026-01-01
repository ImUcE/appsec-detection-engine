package com.appsec.engine.config;

import java.util.List;
import org.springframework.context.annotation.Configuration;
import com.appsec.engine.core.rule.DetectionRule;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import com.appsec.engine.core.rule.RuleCondition;
import org.springframework.context.annotation.Bean;
import com.appsec.engine.core.rule.DetectionRuleRepository;
import com.appsec.engine.core.rule.DetectionRule.Severity;

@Configuration
@RequiredArgsConstructor
public class DataLoader {

        private final DetectionRuleRepository ruleRepository;

        @Bean
        public CommandLineRunner initRules() {
                return args -> {
                        if (ruleRepository.count() == 0) {
                                // Rule 1: Brute Force Detection (5 login failures in 5 minutes from same IP)
                                DetectionRule bruteForceRule = DetectionRule.builder()
                                                .name("Brute Force Detection")
                                                .description("Detects 5 or more login failures from the same IP within 5 minutes")
                                                .enabled(true)
                                                .severity(Severity.HIGH)
                                                .eventType("LOGIN_FAILED")
                                                .windowSeconds(300)
                                                .groupByFields(List.of("sourceIp"))
                                                .conditions(List.of(
                                                                createCondition(null, ">", "5", "COUNT")))
                                                .build();

                                // Rule 2: High Volume of Auth Denials (Probing)
                                DetectionRule probingRule = DetectionRule.builder()
                                                .name("Authorization Probing")
                                                .description("Detects 10 or more authorization denials from the same Principal within 1 minute")
                                                .enabled(true)
                                                .severity(Severity.MEDIUM)
                                                .eventType("AUTHORIZATION_DENIED")
                                                .windowSeconds(60)
                                                .groupByFields(List.of("principalId"))
                                                .conditions(List.of(
                                                                createCondition(null, ">", "10", "COUNT")))
                                                .build();

                                // Rule 3: Rapid Login Success (Account Sharing Detection)
                                DetectionRule rapidLoginRule = DetectionRule.builder()
                                                .name("Rapid Login Success")
                                                .description("Detects 15 or more successful logins from the same user within 2 minutes (possible account sharing)")
                                                .enabled(true)
                                                .severity(Severity.MEDIUM)
                                                .eventType("LOGIN_SUCCESS")
                                                .windowSeconds(120)
                                                .groupByFields(List.of("principalId"))
                                                .conditions(List.of(
                                                                createCondition(null, ">", "15", "COUNT")))
                                                .build();

                                // Rule 4: Multiple Failed Access Attempts
                                DetectionRule failedAccessRule = DetectionRule.builder()
                                                .name("Multiple Failed Access Attempts")
                                                .description("Detects 20 or more failed privileged actions from the same IP within 10 minutes")
                                                .enabled(true)
                                                .severity(Severity.HIGH)
                                                .eventType("PRIVILEGED_ACTION")
                                                .windowSeconds(600)
                                                .groupByFields(List.of("sourceIp"))
                                                .conditions(List.of(
                                                                createCondition(null, ">", "20", "COUNT")))
                                                .build();

                                ruleRepository.saveAll(List.of(bruteForceRule, probingRule, rapidLoginRule,
                                                failedAccessRule));
                                System.out.println("Seed data: Created 4 detection rules.");
                        }
                };
        }

        private RuleCondition createCondition(String field, String operator, String value, String metric) {
                RuleCondition c = new RuleCondition();
                c.setField(field);
                c.setOperator(operator);
                c.setValue(value);
                c.setMetric(metric);
                return c;
        }
}
