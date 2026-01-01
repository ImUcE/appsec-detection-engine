package com.appsec.engine.web.controller;

import org.springframework.web.bind.annotation.RestController;
import java.util.List;
import com.appsec.engine.core.rule.DetectionRuleRepository;
import org.springframework.security.access.prepost.PreAuthorize;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.PostMapping;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import com.appsec.engine.core.rule.DetectionRule;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.http.ResponseEntity;
import io.swagger.v3.oas.annotations.Operation;

@RestController
@RequestMapping("/api/rules")
@RequiredArgsConstructor
@Tag(name = "Rules", description = "Manage detection rules (Admin only)")
public class DetectionRuleController {

    private final DetectionRuleRepository ruleRepository;

    @GetMapping
    @Operation(summary = "List all rules")
    public List<DetectionRule> getAllRules() {
        return ruleRepository.findAll();
    }

    @PostMapping("/{id}/enable")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> enableRule(@PathVariable Long id) {
        return ruleRepository.findById(id)
                .map(rule -> {
                    rule.setEnabled(true);
                    ruleRepository.save(rule);
                    return ResponseEntity.ok().<Void>build();
                })
                .orElse(ResponseEntity.notFound().build());
    }

    @PostMapping("/{id}/disable")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Void> disableRule(@PathVariable Long id) {
        return ruleRepository.findById(id)
                .map(rule -> {
                    rule.setEnabled(false);
                    ruleRepository.save(rule);
                    return ResponseEntity.ok().<Void>build();
                })
                .orElse(ResponseEntity.notFound().build());
    }
}
