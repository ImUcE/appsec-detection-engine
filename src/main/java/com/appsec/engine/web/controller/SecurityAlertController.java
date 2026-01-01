package com.appsec.engine.web.controller;

import com.appsec.engine.core.alert.SecurityAlert;
import com.appsec.engine.core.alert.SecurityAlertRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/alerts")
@RequiredArgsConstructor
@Tag(name = "Alerts", description = "View security alerts")
public class SecurityAlertController {

    private final SecurityAlertRepository alertRepository;

    @GetMapping
    @Operation(summary = "Get all alerts")
    public List<SecurityAlert> getAllAlerts() {
        return alertRepository.findAll();
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get alert by ID")
    public ResponseEntity<SecurityAlert> getAlert(@PathVariable String id) {
        return alertRepository.findById(id)
                .map(ResponseEntity::ok)
                .orElse(ResponseEntity.notFound().build());
    }
}
